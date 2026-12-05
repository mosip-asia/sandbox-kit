"""The generated workload contract, and `verify` failing closed without one."""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import workload_contract as wc
from kit_environments import reference

DIGEST = '@sha256:' + '1' * 64
OTHER = '@sha256:' + '2' * 64


def deployment(name, replicas=2, images=('reg/app' + DIGEST,), init=(), namespace=None):
    pod = {'containers': [{'name': 'c%d' % i, 'image': image} for i, image in enumerate(images)]}
    if init:
        pod['initContainers'] = [{'name': 'i%d' % i, 'image': image} for i, image in enumerate(init)]
    meta = {'name': name}
    if namespace:
        meta['namespace'] = namespace
    spec = {'template': {'spec': pod}}
    if replicas is not None:
        spec['replicas'] = replicas
    return {'kind': 'Deployment', 'metadata': meta, 'spec': spec}


NO_PIN = mock.patch.multiple('pin_manifest_images', pin_images=lambda *a: 0, pin_operator_images=lambda *a: 0)


class Rows(unittest.TestCase):
    def rows(self, objects, namespace='ns'):
        with NO_PIN:
            return wc.rows(objects, namespace, {})

    def test_only_deployments_statefulsets_and_jobs_are_workloads(self):
        objects = [deployment('a'), {'kind': 'Service', 'metadata': {'name': 's'}},
                   {'kind': 'StatefulSet', 'metadata': {'name': 'b'}, 'spec': {'replicas': 3, 'template': {'spec': {'containers': [{'image': 'r/b' + DIGEST}]}}}},
                   {'kind': 'Job', 'metadata': {'name': 'j'}, 'spec': {'template': {'spec': {'containers': [{'image': 'r/j' + DIGEST}]}}}},
                   {'kind': 'CronJob', 'metadata': {'name': 'cj'}, 'spec': {}}]
        found = {(r['kind'], r['name']): r for r in self.rows(objects)}
        self.assertEqual(set(found), {('Deployment', 'a'), ('StatefulSet', 'b'), ('Job', 'j')})
        self.assertEqual(found[('StatefulSet', 'b')]['replicas'], 3)
        self.assertEqual(found[('Job', 'j')]['replicas'], 1)

    def test_daemonset_replicas_are_the_node_count_and_never_guessed(self):
        daemon = {'kind': 'DaemonSet', 'metadata': {'name': 'agent'},
                  'spec': {'template': {'spec': {'containers': [{'image': 'r/d' + DIGEST}]}}}}
        with NO_PIN:
            row, = wc.rows([daemon], 'ns', {}, nodes=3)
            self.assertEqual((row['kind'], row['replicas']), ('DaemonSet', 3))
            for nodes in (None, 0, True, '3'):
                with self.subTest(nodes=nodes), self.assertRaises(ValueError):
                    wc.rows([daemon], 'ns', {}, nodes=nodes)

    def test_replicas_default_to_one_and_images_are_the_sorted_unique_set_including_init_containers(self):
        row, = self.rows([deployment('a', replicas=None, images=('z/a' + DIGEST, 'a/b' + OTHER), init=('a/b' + OTHER,))])
        self.assertEqual(row['replicas'], 1)
        self.assertEqual(row['images'], ['a/b' + OTHER, 'z/a' + DIGEST])

    def test_the_namespace_is_the_manifests_own_or_the_releases(self):
        own, default = self.rows([deployment('a', namespace='other'), deployment('b')])
        self.assertEqual((own['namespace'], default['namespace']), ('other', 'ns'))

    def test_helm_hook_workloads_an_install_does_not_leave_behind_are_not_in_the_contract(self):
        """Found live (chain-45256486141, attempt 12): the Observation verification failed on `jobs.batch "rancher-post-delete" not found`. `helm template` renders the Rancher
        chart's post-delete hook Job, which an install never creates, and the ingress-nginx admission Jobs (pre-install hooks with the `hook-succeeded` delete policy) are
        removed once they succeed. Hooks that are kept, and every ordinary workload, stay."""
        def job(name, hook=None, policy=None):
            annotations = {}
            if hook is not None:
                annotations['helm.sh/hook'] = hook
            if policy is not None:
                annotations['helm.sh/hook-delete-policy'] = policy
            return {'kind': 'Job', 'metadata': {'name': name, 'annotations': annotations}, 'spec': {'template': {'spec': {'containers': [{'image': 'r/j' + DIGEST}]}}}}
        objects = [job('rancher-post-delete', 'post-delete', 'before-hook-creation,hook-succeeded,hook-failed'),
                   job('ingress-nginx-admission-create', 'pre-install,pre-upgrade', 'before-hook-creation,hook-succeeded'),
                   job('ingress-nginx-admission-patch', 'post-install,post-upgrade', 'before-hook-creation,hook-succeeded'),
                   job('pre-delete-only', 'pre-delete'), job('a-test', 'test'), job('rolled-back', 'pre-rollback,post-rollback'),
                   job('kept-by-default', 'pre-install'), job('kept-on-success', 'post-install', 'before-hook-creation'), job('kept-unless-failed', 'pre-install', 'hook-failed'),
                   job('mixed-install-and-delete', 'post-install,post-delete'), job('ordinary'), deployment('web')]
        names = [row['name'] for row in self.rows(objects)]
        self.assertEqual(names, ['kept-by-default', 'kept-on-success', 'kept-unless-failed', 'mixed-install-and-delete', 'ordinary', 'web'])

    def test_a_workload_with_no_or_malformed_annotations_is_kept(self):
        for metadata in ({'name': 'a'}, {'name': 'a', 'annotations': None}, {'name': 'a', 'annotations': {}}, {'name': 'a', 'annotations': {'helm.sh/hook': ''}},
                         {'name': 'a', 'annotations': {'unrelated': 'post-delete'}}):
            with self.subTest(metadata=metadata):
                obj = deployment('a')
                obj['metadata'] = metadata
                self.assertEqual([row['name'] for row in self.rows([obj])], ['a'])

    def test_the_native_artemis_standby_is_marked_passive_and_nothing_else_is(self):
        """Found live (chain-45256486141, MOSIP apply attempt 4): 98 of 99 workloads matched and the verification then waited for the backup broker to be Ready. A backup
        Artemis never opens its acceptor until a failover, so it is Running and never Ready by design. The verifier supports `readiness_mode: artemis-standby` for exactly
        this StatefulSet and checks its backup evidence positively, but the generator never emitted it."""
        def standby(name='activemq-activemq-artemis-slave', namespace='activemq', replicas=1, kind='StatefulSet'):
            return {'kind': kind, 'metadata': {'name': name, 'namespace': namespace}, 'spec': {'replicas': replicas, 'template': {'spec': {'containers': [{'image': 'r/a' + DIGEST}]}}}}
        row, = self.rows([standby()])
        self.assertEqual(row['readiness_mode'], 'artemis-standby')
        for other in (standby(name='activemq-activemq-artemis-master'), standby(namespace='other'), standby(replicas=2), standby(kind='Deployment')):
            with self.subTest(other=other['metadata']['name'], kind=other['kind'], replicas=other['spec']['replicas']):
                self.assertNotIn('readiness_mode', self.rows([other])[0])

    def test_the_generated_standby_row_is_accepted_by_the_release_verifier_contract_check(self):
        """The generator and the verifier must agree on the one reviewed shape: the row is exactly what `ReleaseCollector` accepts."""
        obj = {'kind': 'StatefulSet', 'metadata': {'name': 'activemq-activemq-artemis-slave', 'namespace': 'activemq'},
               'spec': {'replicas': 1, 'template': {'spec': {'containers': [{'image': 'r/a' + DIGEST}]}}}}
        row, = self.rows([obj])
        self.assertEqual(set(row), {'kind', 'namespace', 'name', 'replicas', 'images', 'readiness_mode'})
        self.assertEqual((row['kind'], row['namespace'], row['name'], row['replicas'], row['readiness_mode']),
                         ('StatefulSet', 'activemq', 'activemq-activemq-artemis-slave', 1, 'artemis-standby'))

    def test_the_verifier_waits_forever_for_an_unmarked_backup_and_converges_on_the_marked_one(self):
        """The live status shape of the backup broker (Running, never Ready: no readyReplicas) through the real `observe_workload`."""
        import reference_release as rr
        name = 'activemq-activemq-artemis-slave'
        obj = {'kind': 'StatefulSet', 'metadata': {'name': name, 'namespace': 'activemq'}, 'spec': {'replicas': 1, 'template': {'spec': {'containers': [{'image': 'r/a' + DIGEST}]}}}}
        marked, = self.rows([obj])
        unmarked = {key: value for key, value in marked.items() if key != 'readiness_mode'}
        live = {'kind': 'StatefulSet', 'apiVersion': 'apps/v1', 'metadata': {'name': name, 'namespace': 'activemq', 'generation': 1, 'uid': 'u'},
                'spec': {'replicas': 1, 'template': obj['spec']['template']},
                'status': {'observedGeneration': 1, 'replicas': 1, 'updatedReplicas': 1, 'currentReplicas': 1, 'currentRevision': 'r1', 'updateRevision': 'r1'}}
        collector = object.__new__(rr.ReleaseCollector)
        collector.kubernetes = SimpleNamespace(obj=lambda cluster, args: live)
        collector.verify_pod_images = lambda *args: {'status': 'unavailable', 'difference_count': 0}
        with self.assertRaises(rr.WorkloadPending):
            collector.observe_workload('main', unmarked)
        self.assertEqual(collector.observe_workload('main', marked)['status']['updatedReplicas'], 1)

    def test_exact_owner_reference_is_retained_in_the_contract(self):
        obj = deployment('child')
        obj['metadata']['ownerReferences'] = [{'apiVersion': 'apps/v1', 'kind': 'StatefulSet', 'name': 'parent'}]
        row, = self.rows([obj])
        self.assertEqual(row['owner'], {'kind': 'StatefulSet', 'namespace': 'ns', 'name': 'parent'})


class Contract(unittest.TestCase):
    def fake_helm(self, folder, documents):
        path = Path(folder) / 'helm'
        path.write_text('#!/bin/sh\ncat <<\'EOF\'\n' + documents + '\nEOF\n')
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def release(self, name='app', namespace='ns', **extra):
        return dict({'name': name, 'namespace': namespace, 'chart': 'chart.tgz', 'value': {'values': {}, 'sets': {'a.b': 'true'}}}, **extra)

    def test_a_contract_has_the_cluster_placeholder_and_sorted_workloads(self):
        yaml_text = ('kind: Deployment\nmetadata: {name: web}\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n      - {name: c, image: "reg/web' + DIGEST + '"}\n')
        with tempfile.TemporaryDirectory() as folder, NO_PIN:
            value = wc.contract('v1', [self.release('b', 'zeta'), self.release('a', 'alpha')][:1] + [], {}, self.fake_helm(folder, yaml_text))
        self.assertEqual((value['schema_version'], value['cluster'], value['cluster_uid']), (1, 'main', wc.UID_PLACEHOLDER))
        self.assertEqual(value['resources'], [{'kind': 'Deployment', 'namespace': 'zeta', 'name': 'web', 'replicas': 2, 'images': ['reg/web' + DIGEST]}])

    def test_a_workload_rendered_twice_is_refused(self):
        yaml_text = 'kind: Deployment\nmetadata: {name: web}\nspec:\n  template:\n    spec:\n      containers:\n      - {name: c, image: "r/w' + DIGEST + '"}\n'
        with tempfile.TemporaryDirectory() as folder, NO_PIN:
            with self.assertRaisesRegex(ValueError, 'more than one release'):
                wc.contract('v1', [self.release('a', 'ns'), self.release('b', 'ns')], {}, self.fake_helm(folder, yaml_text))

    def test_a_render_failure_names_the_release(self):
        with tempfile.TemporaryDirectory() as folder:
            failing = Path(folder) / 'helm'
            failing.write_text('#!/bin/sh\necho broken >&2\nexit 1\n')
            failing.chmod(0o700)
            with self.assertRaisesRegex(ValueError, 'could not render app'):
                wc.contract('v1', [self.release()], {}, failing)

    def test_external_sets_are_passed_as_plain_strings_and_application_sets_as_json(self):
        calls = []
        real = wc.subprocess.run

        def run(command, **options):
            if command[0] != 'helm':
                return real(command, **options)  # the YAML fallback parser also goes through subprocess
            calls.append(command)
            return SimpleNamespace(returncode=0, stdout=b'kind: ConfigMap\nmetadata: {name: x}\n', stderr=b'')
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wc.subprocess, 'run', run), NO_PIN:
            wc.contract('v1', [self.release('app'), self.release('ext', plain_sets=True)], {}, 'helm')
        self.assertIn('--set-json', calls[0])
        self.assertIn('a.b="true"', calls[0])
        self.assertIn('a.b=true', calls[1])
        self.assertIn('--set', calls[1])
        self.assertNotIn('--set-json', calls[1])

    def test_an_observation_release_with_values_only_renders_without_any_set_flag(self):
        # The Observation module installs from `values` alone, so its compiled input has no `sets` key.
        calls = []
        real = wc.subprocess.run

        def run(command, **options):
            if command[0] != 'helm':
                return real(command, **options)
            calls.append(command)
            return SimpleNamespace(returncode=0, stdout=b'kind: ConfigMap\nmetadata: {name: x}\n', stderr=b'')
        release = self.release('keycloak')
        release['value'] = {'namespace': 'keycloak', 'version': '1', 'values': {'a': 1}}
        with mock.patch.object(wc.subprocess, 'run', run), NO_PIN:
            wc.contract('v1', [release], {}, 'helm', cluster='observ')
        self.assertNotIn('--set', calls[0])
        self.assertNotIn('--set-json', calls[0])


class HelmBinary(unittest.TestCase):
    def test_only_the_locked_binary_is_accepted(self):
        import hashlib
        with tempfile.TemporaryDirectory() as folder:
            binary = b'locked helm'
            row = {'name': 'helm', 'platform': 'linux-amd64', 'sha256': 'f' * 64, 'binary_sha256': hashlib.sha256(binary).hexdigest(), 'cache_filename': 'x.tgz'}
            lock = {'foundation_artifacts': [row]}
            (Path(folder) / ('f' * 64)).write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'No verified locked Helm'):
                wc.helm_binary(lock, [folder], 'linux-amd64')
            (Path(folder) / ('f' * 64)).write_bytes(binary)
            self.assertEqual(wc.helm_binary(lock, [folder], 'linux-amd64').read_bytes(), binary)

    def test_a_platform_without_a_locked_helm_is_refused(self):
        with self.assertRaisesRegex(ValueError, 'no Helm'):
            wc.helm_binary({'foundation_artifacts': []}, [], 'linux-amd64')


class FailClosed(unittest.TestCase):
    def test_the_reference_mosip_verification_refuses_without_its_contract(self):
        from reference_first_run import FirstRun
        with self.assertRaisesRegex(ValueError, 'needs its reviewed workload contract'):
            FirstRun.verify_mosip(SimpleNamespace(config={}))

    def test_the_reference_mosip_verify_runs_the_workload_check_then_the_master_data(self):
        from reference_first_run import FirstRun
        order = []
        collector = mock.Mock()
        collector.return_value.verify.side_effect = lambda: (order.append('workloads'), json.dumps({'workloads': [1, 2, 3]}))[1]
        observation = {'schema_version': 1, 'version': 'fixture', 'cluster': 'observ',
                       'cluster_uid': 'REPLACE-WITH-LIVE-CLUSTER-UID',
                       'resources': [{'kind': 'Deployment', 'namespace': 'obs', 'name': 'app',
                                      'replicas': 1, 'images': ['r/i@sha256:' + '0' * 64]}]}
        fake = SimpleNamespace(config={'workload_contract': {'path': 'p', 'sha256': 's'},
                                        'observation_workload_contract': {'path': 'obs', 'sha256': 'obs-sha'}},
                               read=lambda record: json.dumps(observation).encode(), kube=object(),
                               uids={'main': 'uid-main', 'observ': 'uid-observ'},
                               commands=SimpleNamespace(work=Path(tempfile.mkdtemp()), environment=reference()['id']), version='v',
                               masterdata=SimpleNamespace(verify=lambda: (order.append('masterdata'), b'm')[1]))
        with mock.patch('reference_release.ReleaseCollector', collector):
            FirstRun.verify_mosip(fake)
        self.assertEqual(order, ['workloads', 'workloads', 'masterdata'])
        self.assertEqual(fake.workload_verification, {'workload_contract_verified': True, 'workloads': 6, 'runtime_accepted': False})

    def test_the_reference_review_builder_refuses_without_a_contract(self):
        import reference_template as rt
        with self.assertRaisesRegex(ValueError, 'needs its generated workload contract'):
            rt.mosip_review(reference()['id'], {}, '.', {}, '.', b'', b'', 'k' * 64, b'', 'abc', None)

    def test_the_selection_verify_already_refuses_without_a_contract(self):
        from profile_verify import verify
        with self.assertRaisesRegex(ValueError, 'workload contract required'):
            verify({'bootstrap': {'kubernetes': {'kubeconfigs': {'main': {}}}}, 'bound_files': []}, None)


RETAINED = KIT / 'private/hackathon-small/workload-contract.pre-esignet.template.json'
WORK = KIT / 'private/2026-11-15-hackathon-chain/work'
HELM = None
try:
    import json as _json
    HELM = wc.helm_binary(_json.loads((KIT / 'upstream-lock.json').read_text()), [KIT / 'private/upstream-artifacts', KIT / 'private/2.6-storage-runner/artifacts'])
except Exception:
    HELM = None


@unittest.skipUnless(RETAINED.is_file() and (WORK / 'mosip/mosip.tfvars.json').is_file() and (WORK / 'platform/main.tfvars.json').is_file() and HELM,
                     'retained contract, a built hackathon chain and a runnable locked Helm required')
class AgainstTheRetainedHackathonContract(unittest.TestCase):
    def test_the_generated_contract_equals_the_retained_one_workload_for_workload(self):
        from kit_environments import environment as declared
        from profile_external_inputs import external_releases
        from profile_selection import for_environment, module_components
        # The retained chain and its contract predate the portals groups, so they are compared in the group state they were built in.
        environment = declared('hackathon-small')
        environment['optional_groups'] = dict(environment['optional_groups'], portals=False, **{'portal-services': False})
        selection = for_environment(environment)
        releases = []
        mosip = json.loads((WORK / 'mosip/mosip.tfvars.json').read_text())['selection']
        for component in module_components(selection):
            name = component['name']
            releases.append({'name': name, 'namespace': component['namespace'], 'chart': WORK / 'mosip/charts' / Path(mosip['chart_paths'][name]).name,
                             'value': json.loads((WORK / 'mosip/inputs' / (name + '.json')).read_text())})
        external = json.loads((WORK / 'platform/main.tfvars.json').read_text())['selection']['external']
        for component in external_releases(selection):
            name = component['name']
            releases.append({'name': name, 'namespace': component['namespace'], 'plain_sets': True,
                             'chart': WORK / 'platform/charts' / Path(external['chart_paths'][name]).name,
                             'value': json.loads((WORK / 'platform/inputs/external' / (name + '.json')).read_text())})
        lock = json.loads((KIT / 'upstream-lock.json').read_text())
        made = wc.contract('x', releases, lock, HELM)
        shape = lambda value: {(r['kind'], r['namespace'], r['name']): (r['replicas'], tuple(r['images'])) for r in value['resources']}
        retained = json.loads(RETAINED.read_text())
        self.assertEqual(len(made['resources']), 48)
        self.assertEqual(shape(made), shape(retained))


if __name__ == '__main__':
    unittest.main()
