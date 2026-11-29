"""Platform completion recovery: finish a Main platform apply that stopped after its initializers ran, without repeating them.

The existing platform recoveries do not cover this state. `recover_platform_before_initialization` needs all three Main initializers still uncreated; a plain
`recover` only re-verifies (and, with the no-op-only rule, refuses a plan with anything left to create); the MOSIP completion recovery is MOSIP's. This is the
platform equivalent, deliberately narrow, with every initializer kept out of reach.

What it applies: only what the fresh plan still creates from ordinary resources (releases, namespaces, secrets, config maps). Gated by: the review flag and the
interrupted record's binding (checked by `initialize_stage`), the three Main initializers `no-op` in the fresh plan, their Jobs completed in the cluster, the
database outcome verifying now, creates only (no update, no delete), no initializer in the creates, a type allowlist, and no deployed Helm release or unowned object
in a planned name. Never repeated: PostgreSQL initialization, Keycloak initialization, the Keycloak release.

REAL: reference_first_run.FirstRun.complete_platform_after_initializer (the method itself, on an instance built without its heavy constructor), reference_stages.
run_stages, initialize_stage, InitializationRecord, Commands. SIMULATED: the kubectl collector (a recording fake cluster), the schema verifier, terraform (the plan),
the record store. Not proven: any live cluster behaviour, in particular how Terraform and Helm behave over the leftovers of a real interrupted install."""
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import reference_first_run as rfr
import reference_stages
import test_recovery_flag_matrix as matrix
import test_reference_inspect_after_deploy as base

POSTGRES = 'module.reference[0].module.external[0].module.postgres_init.helm_release.external'
KEYCLOAK_INIT = 'module.reference[0].module.external[0].module.keycloak_init.helm_release.external'
KEYCLOAK = 'module.reference[0].module.external[0].module.keycloak.helm_release.external'
KAFKA = 'module.reference[0].module.external[0].module.kafka.helm_release.external'
COPY = 'module.reference[0].module.external[0].module.bootstrap.kubernetes_config_map_v1.external["msg/c"]'


def row(address, kind, actions, after=None):
    return {'address': address, 'mode': 'managed', 'type': kind, 'change': {'actions': list(actions), 'before': None, 'after': after or {}}}


def release(address, name, namespace, actions):
    return row(address, 'helm_release', actions, {'name': name, 'namespace': namespace, 'version': '1'})


def plan(*extra, initializers=('no-op', 'no-op', 'no-op')):
    rows = [release(POSTGRES, 'postgres-init', 'postgres', [initializers[0]]), release(KEYCLOAK_INIT, 'keycloak-init', 'keycloak', [initializers[1]]),
            release(KEYCLOAK, 'keycloak', 'keycloak', [initializers[2]])]
    return {'variables': {'reference': {'value': {'stage': 'complete'}}}, 'resource_changes': rows + list(extra)}


class Cluster:
    """A recording stand-in for the kubectl collector (`obj` reads JSON, `call` runs a command)."""
    def __init__(self):
        self.calls, self.deleted = [], []
        self.jobs = [{'metadata': {'namespace': 'postgres', 'name': 'init-1'}, 'status': {'succeeded': 1}},
                     {'metadata': {'namespace': 'keycloak', 'name': 'init-2'}, 'status': {'succeeded': 1}}]
        self.helm_secrets = {}                     # (namespace, name) -> [{'name', 'status', 'type'}]
        self.helm_jobs = {}                        # (namespace, name) -> [job names]
        self.objects = {}                          # (kind, namespace, name) -> labels

    def obj(self, cluster, args):
        self.calls.append(('obj', cluster, tuple(args)))
        if args[:3] == ['get', 'jobs', '-A']:
            return {'items': self.jobs}
        if args[:2] == ['get', 'secrets']:
            namespace = args[args.index('-n') + 1]
            name = args[-1].split('name=')[1]
            return {'items': [{'metadata': {'name': r['name'], 'labels': {'status': r['status']}}, 'type': r['type']} for r in self.helm_secrets.get((namespace, name), [])]}
        if args[:2] == ['get', 'jobs']:
            namespace = args[args.index('-n') + 1]
            return {'items': [{'metadata': {'name': j, 'annotations': {'meta.helm.sh/release-name': n, 'meta.helm.sh/release-namespace': namespace}}}
                              for (ns, n), jobs in self.helm_jobs.items() if ns == namespace for j in jobs]}
        if args[:2] == ['get', 'namespace']:
            return {'metadata': {'uid': 'uid-' + cluster}}
        raise AssertionError('unmodelled read %r' % (args,))

    def call(self, cluster, args):
        self.calls.append(('call', cluster, tuple(args)))
        if args[0] == 'delete':
            self.deleted.append(tuple(args[1:]))
            return b''
        if args[0] == 'get':                                                  # a copy
            kind, namespace, name = args[1], args[args.index('-n') + 1], args[args.index('-n') + 2]
            labels = self.objects.get((kind, namespace, name))
            return json.dumps({'metadata': {'labels': labels}}) if labels is not None else ''
        raise AssertionError('unmodelled call %r' % (args,))


class FakePlan:
    def __init__(self, decoded):
        self.decoded, self.applied, self.phases = decoded, [], []

    def verify_binary(self, phase):
        self.phases.append(phase)
        return self.decoded

    def apply(self, phase):
        self.applied.append(phase)


class Schemas:
    ok = True

    def verify(self):
        if not Schemas.ok:
            raise RuntimeError('schema verification failed')
        return b'{}'


class Method(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        Schemas.ok = True
        self.cluster = Cluster()
        adapter = object.__new__(rfr.FirstRun)
        adapter.stage, adapter.kube, adapter.schemas = 'platform', self.cluster, Schemas()
        adapter.identity = lambda: self.cluster.calls.append(('identity',))
        adapter.commands = type('C', (), {'work': Path(self.tmp.name)})()
        self.adapter = adapter

    def run_method(self, decoded):
        fake = FakePlan(decoded)
        self.adapter.complete_platform_after_initializer(fake)
        return fake

    def refuses(self, text, decoded):
        fake = FakePlan(decoded)
        with self.assertRaisesRegex(ValueError, text):
            self.adapter.complete_platform_after_initializer(fake)
        self.assertEqual(fake.applied, [])                                              # nothing is ever applied on a refusal
        self.assertEqual(self.cluster.deleted, [])                                      # and nothing is deleted

    def test_it_applies_only_the_ordinary_creates_once_when_every_gate_passes(self):
        fake = self.run_method(plan(release(KAFKA, 'kafka', 'kafka', ['create']), row(COPY, 'kubernetes_config_map_v1', ['create'],
                                                                                    {'metadata': [{'namespace': 'msg', 'name': 'c'}]})))
        self.assertEqual(fake.applied, ['platform-completion'])
        self.assertEqual(fake.phases, ['platform-completion-review'])
        self.assertEqual(json.loads((Path(self.tmp.name) / 'platform-completion-removed.json').read_text()), [])

    def test_a_platform_whose_initializers_have_not_run_is_not_this_recovery(self):
        for index in range(3):
            actions = ['no-op'] * 3
            actions[index] = 'create'
            self.refuses('created and unchanged', plan(release(KAFKA, 'kafka', 'kafka', ['create']), initializers=tuple(actions)))

    def test_an_initializer_that_would_change_or_be_replaced_never_runs_again(self):
        for actions in (['update'], ['delete', 'create'], ['delete']):
            for index in range(3):
                values = ['no-op'] * 3
                values[index] = actions
                decoded = plan(release(KAFKA, 'kafka', 'kafka', ['create']))
                decoded['resource_changes'][index]['change']['actions'] = actions
                self.refuses('created and unchanged', decoded)

    def test_anything_that_would_be_changed_or_deleted_refuses_the_whole_recovery(self):
        for actions in (['update'], ['delete'], ['delete', 'create'], ['create', 'delete']):
            self.refuses('only creates and no-ops', plan(release(KAFKA, 'kafka', 'kafka', ['create']), row('module.x.kubernetes_namespace_v1.n', 'kubernetes_namespace_v1', actions)))

    def test_a_plan_with_nothing_left_to_create_is_the_verification_only_recovery_not_this_one(self):
        self.refuses('nothing left to create', plan(release(KAFKA, 'kafka', 'kafka', ['no-op'])))

    def test_a_create_inside_an_initializer_or_of_another_kind_is_refused(self):
        self.refuses('never an initializer', plan(row('module.reference[0].module.external[0].module.keycloak_init.kubernetes_secret_v1.x', 'kubernetes_secret_v1', ['create'])))
        self.refuses('Initializer release identity', plan(row('module.reference[0].module.external[0].module.postgres_init.helm_release.extra', 'helm_release', ['create'])))
        for kind in ('aws_instance', 'kubernetes_job_v1', 'kubernetes_persistent_volume_v1', 'null_resource'):
            self.refuses('never an initializer', plan(row('module.reference[0].module.other.%s.x' % kind, kind, ['create'])))

    def test_the_initializer_jobs_must_have_completed_and_the_database_outcome_must_verify_now(self):
        decoded = plan(release(KAFKA, 'kafka', 'kafka', ['create']))
        self.cluster.jobs = [j for j in self.cluster.jobs if j['metadata']['namespace'] != 'postgres']
        self.refuses('initializer Jobs must all have completed', decoded)
        self.cluster.jobs = [{'metadata': {'namespace': 'postgres'}, 'status': {'succeeded': 1}}, {'metadata': {'namespace': 'keycloak'}, 'status': {'active': 1}}]
        self.refuses('initializer Jobs must all have completed', decoded)
        self.setUp()
        Schemas.ok = False
        fake = FakePlan(decoded)
        with self.assertRaisesRegex(RuntimeError, 'schema verification failed'):
            self.adapter.complete_platform_after_initializer(fake)
        self.assertEqual((fake.applied, self.cluster.deleted), ([], []))

    def test_leftovers_of_an_interrupted_install_are_removed_and_a_deployed_release_or_unowned_object_is_not_touched(self):
        decoded = plan(release(KAFKA, 'kafka', 'kafka', ['create']), row(COPY, 'kubernetes_config_map_v1', ['create'], {'metadata': [{'namespace': 'msg', 'name': 'c'}]}))
        self.cluster.helm_secrets[('kafka', 'kafka')] = [{'name': 'sh.helm.release.v1.kafka.v1', 'status': 'pending-install', 'type': 'helm.sh/release.v1'},
                                                         {'name': 'sh.helm.release.v1.kafka.v2', 'status': 'failed', 'type': 'helm.sh/release.v1'}]
        self.cluster.helm_jobs[('kafka', 'kafka')] = ['kafka-hook']
        self.cluster.objects[('configmap', 'msg', 'c')] = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': rfr.REF['label']}
        fake = self.run_method(decoded)
        self.assertEqual(fake.applied, ['platform-completion'])
        self.assertEqual(sorted(self.cluster.deleted), sorted([('secret', '-n', 'kafka', 'sh.helm.release.v1.kafka.v1'), ('secret', '-n', 'kafka', 'sh.helm.release.v1.kafka.v2'),
                                                              ('job', '-n', 'kafka', 'kafka-hook', '--cascade=foreground', '--wait=true', '--timeout=25s'),
                                                              ('configmap', '-n', 'msg', 'c')]))
        self.setUp()
        self.cluster.helm_secrets[('kafka', 'kafka')] = [{'name': 'x', 'status': 'deployed', 'type': 'helm.sh/release.v1'}]
        self.refuses('occupies a planned name', decoded)
        self.setUp()
        self.cluster.objects[('configmap', 'msg', 'c')] = {'owner': 'someone-else'}
        self.refuses('unowned object occupies', decoded)

    def test_no_initializer_namespace_object_or_release_is_ever_touched(self):
        decoded = plan(release(KAFKA, 'kafka', 'kafka', ['create']))
        self.cluster.helm_secrets[('kafka', 'kafka')] = [{'name': 'a', 'status': 'failed', 'type': 'helm.sh/release.v1'}]
        self.run_method(decoded)
        touched = [c for c in self.cluster.calls if c[0] == 'call' and c[2][0] == 'delete']
        self.assertTrue(touched)
        for call in touched:
            self.assertNotIn(call[2][call[2].index('-n') + 1], ('postgres', 'keycloak'))
        reads = [c[2] for c in self.cluster.calls if c[0] == 'obj']
        self.assertFalse([r for r in reads if 'name=postgres-init' in ' '.join(r) or 'name=keycloak' in ' '.join(r)])

    def test_the_method_is_for_the_platform_stage_only(self):
        self.adapter.stage = 'mosip'
        with self.assertRaisesRegex(ValueError, 'Only Main platform'):
            self.adapter.complete_platform_after_initializer(FakePlan(plan()))


class Wiring(base.Case):
    """Through the real run_stages and initialize_stage: the flag, the interrupted record's binding, the verification afterwards."""
    def setUp(self):
        super().setUp()
        matrix.Adapter.ran, matrix.Adapter.binding = [], None

    def start(self):
        matrix.Plan.decoded = matrix.plan(['create'])
        from reference_first_run import InitializationRecord
        factory = lambda commands, name, generation: InitializationRecord(commands, name, generation, run=self.records)
        reference_stages.run_stages('deploy', {'platform': self.review()}, self.commands('first'), lambda c, r, rv: matrix.Plan(c, r, rv), lambda c, n, rv: matrix.Adapter(c), factory)
        stored = json.loads(self.records.stored)
        stored['status'] = 'started'
        stored.pop('report_sha256', None)
        self.records.stored = json.dumps(stored).encode()
        matrix.Adapter.binding = stored['binding']

    def recover(self, directory, flag='platform_completion_recovery', stage='platform', adapter=None):
        from reference_first_run import InitializationRecord
        factory = lambda commands, name, generation: InitializationRecord(commands, name, generation, run=self.records)
        review = dict(self.review(), **({flag: True} if flag else {}))
        return reference_stages.run_stages('recover', {stage: review}, self.commands(directory), lambda c, r, rv: matrix.Plan(c, r, rv), lambda c, n, rv: (adapter or matrix.Adapter)(c), factory)

    def test_the_flag_runs_the_completion_with_changes_in_the_plan_then_verifies_and_records_verified(self):
        self.start()
        matrix.Plan.decoded = matrix.plan(['create'])
        self.recover('r1')
        self.assertEqual(matrix.Adapter.ran, ['platform_completion_recovery'])
        self.assertEqual(json.loads(self.records.stored)['status'], 'verified')

    def test_a_failed_verification_after_the_completion_leaves_the_record_started(self):
        self.start()
        matrix.Plan.decoded = matrix.plan(['create'])
        class Failing(matrix.Adapter):
            def verify(self):
                raise RuntimeError('verification failed')
        with self.assertRaises(RuntimeError):
            self.recover('r2', adapter=Failing)
        self.assertEqual(matrix.Adapter.ran, ['platform_completion_recovery'])       # applied, then verification refused to record it verified
        self.assertEqual(json.loads(self.records.stored)['status'], 'started')

    def test_a_changed_initializer_input_refuses_before_anything_is_applied(self):
        self.start()
        matrix.Plan.decoded = matrix.plan(['create'])
        matrix.Plan.decoded['resource_changes'][0]['change']['after']['version'] = '2'
        with self.assertRaisesRegex(ValueError, 'retain the original environment and initializer inputs'):
            self.recover('r3')
        self.assertEqual(matrix.Adapter.ran, [])
        self.assertEqual(json.loads(self.records.stored)['status'], 'started')

    def test_the_flag_is_refused_on_any_other_stage_or_action(self):
        self.start()
        for stage in ('observation', 'mosip'):
            with self.assertRaisesRegex(ValueError, 'only allowed as platform/recover'):
                self.recover('x-' + stage, stage=stage)
        from reference_first_run import InitializationRecord
        factory = lambda commands, name, generation: InitializationRecord(commands, name, generation, run=self.records)
        with self.assertRaisesRegex(ValueError, 'only allowed as platform/recover'):
            reference_stages.run_stages('deploy', {'platform': dict(self.review(), platform_completion_recovery=True)}, self.commands('d'),
                                        lambda c, r, rv: matrix.Plan(c, r, rv), lambda c, n, rv: matrix.Adapter(c), factory)


if __name__ == '__main__':
    unittest.main()
