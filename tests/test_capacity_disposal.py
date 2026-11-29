"""Tests for disposing of the machines layer alone when no cluster layer holds a resource."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import kit_environments as ke
import profile_capacity
import reference_stages

ENV = next(e for e, v in ke.load()['environments'].items() if v['profile'] == 'hackathon')
REF = next((e for e, v in ke.load()['environments'].items() if v['profile'] == 'rdi-reference'), None)


class Commands:
    def __init__(self, environment=ENV, state=None):
        self.environment, self.calls = environment, []
        self.state = state or {}

    def invoke(self, phase, argv, timeout=None):
        self.calls.append((phase, argv))
        if argv[:4] == ['terraform', '-chdir=' + str(KIT / 'terraform/layers/mosip'), 'state', 'list'] or \
                'state' in argv and 'list' in argv:
            layer = Path(argv[1].split('=', 1)[1]).name
            return ('\n'.join(self.state.get(layer, []))).encode()
        return b''


def review(**edit):
    value = {'disposal': True, 'capacity_only': True, 'approved': True, 'authorization_id': 'chain-1',
             'capacity_apply_allowed': True, 'plan_path': '/p', 'allowed_addresses': []}
    value.update(edit)
    return value


class DisposalTests(unittest.TestCase):
    def run_disposal(self, commands=None, audit=None, **edit):
        commands = commands or Commands()
        applied = []
        with patch.object(profile_capacity.CapacityDisposalPlan, 'apply', lambda self, phase: applied.append(phase)), \
                patch('destroy_guard.survivor_audit', lambda c, roots: audit if audit is not None else {'complete': True, 'owned_survivors': 0}):
            result = profile_capacity.capacity_disposal(review(**edit), commands)
        return result, applied, commands

    def test_an_empty_upper_layer_pair_allows_the_machines_disposal_and_audits_survivors(self):
        result, applied, commands = self.run_disposal()
        self.assertEqual(applied, ['capacity-destroy'])
        self.assertEqual((result['capacity_disposed'], result['survivors']['complete']), (True, True))
        self.assertEqual([c[0] for c in commands.calls if 'state' in c[1]].__len__(), 2)

    def test_in_cluster_resources_are_released_with_the_machines_and_audited(self):
        commands = Commands(state={'mosip': ['helm_release.app["x"]', 'module.m.kubernetes_namespace_v1.n'],
                                   'platform': ['kubectl_manifest.y']})
        result, applied, commands = self.run_disposal(commands=commands)
        self.assertEqual(applied, ['capacity-destroy'])
        releases = {c[0]: c[1] for c in commands.calls if c[0].startswith('release-')}
        self.assertEqual(set(releases), {'release-mosip-state', 'release-platform-state'})
        self.assertEqual(releases['release-mosip-state'][-2:], ['helm_release.app["x"]', 'module.m.kubernetes_namespace_v1.n'])
        self.assertTrue(result['capacity_disposed'])

    def test_an_upper_layer_owning_something_outside_the_cluster_blocks_everything(self):
        for layer in ('mosip', 'platform'):
            commands = Commands(state={layer: ['helm_release.a', 'aws_instance.stray']})
            applied = []
            with self.subTest(layer=layer), self.assertRaises(ValueError), \
                    patch.object(profile_capacity.CapacityDisposalPlan, 'apply', lambda self, phase: applied.append(phase)):
                profile_capacity.capacity_disposal(review(), commands)
            self.assertEqual(applied, [])
            self.assertFalse([c for c in commands.calls if c[0].startswith('release-')])

    def test_data_lookups_alone_do_not_count_as_resources(self):
        result, applied, _ = self.run_disposal(commands=Commands(state={'mosip': ['data.kubernetes_namespace.x'], 'platform': []}))
        self.assertEqual(applied, ['capacity-destroy'])

    def test_a_disposal_lost_between_the_machines_and_the_state_release_is_completed_by_the_next_one(self):
        class Dies(Commands):
            def invoke(self, phase, argv, timeout=None):
                if phase == 'release-platform-state':
                    raise RuntimeError('runner lost')
                if phase == 'release-mosip-state':
                    self.state['mosip'] = []
                return super().invoke(phase, argv, timeout)
        state = {'mosip': ['helm_release.app["x"]'], 'platform': ['kubectl_manifest.y']}
        with self.assertRaisesRegex(RuntimeError, 'runner lost'):
            self.run_disposal(commands=Dies(state=state))
        # the next destroy finds nothing left to delete among the machines and releases only what is still in state
        result, applied, commands = self.run_disposal(commands=Commands(state=state), already_disposed=True)
        self.assertEqual((applied, result['capacity_disposed']), (['capacity-destroy'], True))
        self.assertEqual([c[0] for c in commands.calls if c[0].startswith('release-')], ['release-platform-state'])

    def test_only_a_fully_approved_capacity_only_disposal_review_is_accepted(self):
        for edit in ({'disposal': False}, {'capacity_only': False}, {'approved': False}, {'authorization_id': ''},
                     {'capacity_apply_allowed': False}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.run_disposal(**edit)

    def test_survivors_or_an_incomplete_audit_fail_the_disposal(self):
        with self.assertRaises(ValueError):
            self.run_disposal(audit={'complete': False, 'owned_survivors': 1})

    def run_reference(self, commands=None, **edit):
        import reference_capacity
        commands = commands or Commands(environment=REF)
        applied = []
        with patch.object(reference_capacity.CapacityPlan, 'verify_binary', lambda self, phase: None), \
                patch.object(profile_capacity.CapacityDisposalPlan, 'apply', lambda self, phase: applied.append(('selection', phase))), \
                patch('destroy_guard.survivor_audit', lambda c, roots: {'complete': True, 'owned_survivors': 0}), \
                patch('destroy_guard.validate_disposal_policy', lambda plan: applied.append(('policy', type(plan).__name__))):
            result = profile_capacity.capacity_disposal(review(**edit), commands)
        return result, applied, commands

    def test_the_reference_profile_uses_its_own_reviewed_plan_class_not_the_selection_one(self):
        if REF is None:
            self.skipTest('no reference environment registered')
        import reference_capacity
        cls = profile_capacity.disposal_plan_class(True)
        self.assertTrue(issubclass(cls, reference_capacity.CapacityPlan))
        self.assertFalse(issubclass(cls, profile_capacity.CapacityPlan))
        self.assertIs(profile_capacity.disposal_plan_class(False), profile_capacity.CapacityDisposalPlan)
        commands = Commands(environment=REF)
        with patch.object(reference_capacity.CapacityPlan, 'verify_binary', lambda self, phase: None), \
                patch('destroy_guard.validate_disposal_policy', lambda plan: None), \
                patch('destroy_guard.survivor_audit', lambda c, roots: {'complete': True}):
            result = profile_capacity.capacity_disposal(review(), commands)
        self.assertTrue(result['capacity_disposed'])
        applies = [c for c in commands.calls if c[0] == 'capacity-destroy']
        self.assertEqual(len(applies), 1)
        self.assertEqual(applies[0][1][:4], ['terraform', '-chdir=' + str(KIT / 'terraform/layers/machines'), 'apply', '-input=false'])

    def test_every_other_check_still_applies_to_the_reference_profile(self):
        if REF is None:
            self.skipTest('no reference environment registered')
        for edit in ({'disposal': False}, {'capacity_only': False}, {'approved': False}, {'authorization_id': ''},
                     {'capacity_apply_allowed': False}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                self.run_reference(**edit)
        for layer in ('mosip', 'platform'):
            commands = Commands(environment=REF, state={layer: ['helm_release.a', 'aws_instance.stray']})
            with self.subTest(layer=layer), self.assertRaises(ValueError):
                self.run_reference(commands=commands)
            self.assertFalse([c for c in commands.calls if c[0] in ('capacity-destroy',) or c[0].startswith('release-')])

    def test_a_reference_chain_with_deployed_layers_releases_their_in_cluster_state_only_after_the_machines_are_gone(self):
        """The failure-time cleanup of a reference chain that got as far as observation, platform and MOSIP.

        Observation shares the platform layer's state, so the two state lists cover every reference upper layer."""
        if REF is None:
            self.skipTest('no reference environment registered')
        import reference_capacity
        state = {'platform': ['helm_release.rancher', 'helm_release.keycloak', 'kubernetes_namespace_v1.obs["cattle-system"]',
                              'module.istio.kubectl_manifest.mesh'],
                 'mosip': ['module.selection_applications[0].helm_release.application["ida-otp"]']}
        commands = Commands(environment=REF, state=state)
        with patch.object(reference_capacity.CapacityPlan, 'verify_binary', lambda self, phase: None), \
                patch('destroy_guard.validate_disposal_policy', lambda plan: None), \
                patch('destroy_guard.survivor_audit', lambda c, roots: {'complete': True, 'owned_survivors': 0}):
            result = profile_capacity.capacity_disposal(review(), commands)
        phases = [c[0] for c in commands.calls]
        self.assertTrue(result['capacity_disposed'])
        self.assertLess(phases.index('capacity-destroy'), phases.index('release-platform-state'))
        self.assertLess(phases.index('capacity-destroy'), phases.index('release-mosip-state'))
        released = {c[0]: c[1][-len(state[c[0][8:-6]]):] for c in commands.calls if c[0].startswith('release-')}
        self.assertEqual(released['release-platform-state'], state['platform'])
        self.assertEqual(released['release-mosip-state'], state['mosip'])

    def test_a_failed_reference_destroy_releases_no_state_so_the_next_attempt_still_sees_it(self):
        if REF is None:
            self.skipTest('no reference environment registered')
        import reference_capacity
        commands = Commands(environment=REF, state={'platform': ['helm_release.rancher'], 'mosip': ['helm_release.ida']})

        def failing(self, phase):
            raise RuntimeError('destroy failed')
        with patch.object(profile_capacity.CapacityDisposalPlan, 'apply', failing), \
                patch.object(reference_capacity.CapacityPlan, 'verify_binary', lambda self, phase: None), \
                patch('destroy_guard.survivor_audit', lambda c, roots: {'complete': True}):
            with self.assertRaises(RuntimeError):
                profile_capacity.capacity_disposal(review(), commands)
        self.assertFalse([c for c in commands.calls if c[0].startswith('release-')])

    def test_an_unregistered_environment_is_refused(self):
        with self.assertRaises(ValueError):
            profile_capacity.capacity_disposal(review(), Commands(environment='not-registered'))

    def test_a_reference_disposal_plan_naming_shared_or_foreign_resources_is_refused(self):
        if REF is None:
            self.skipTest('no reference environment registered')
        import json
        import tempfile
        import destroy_guard
        import reference_capacity
        import reference_runtime

        def planned(tags, rtype='aws_instance'):
            return {'resource_changes': [{'mode': 'managed', 'type': rtype, 'address': rtype + '.x',
                                          'change': {'actions': ['delete'], 'before': {'id': 'i-1', 'tags': tags}}}]}
        own = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': REF + '-sandbox-kit', 'KitEnvironment': REF}
        reference_capacity.validate_capacity(planned(own), ['aws_instance.x'], True)
        for tags in ({**own, 'sandbox-kit-environment': 'other-sandbox-kit'}, {'created-by-sandbox-kit': 'true'}, {}):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                reference_capacity.validate_capacity(planned(tags), ['aws_instance.x'], True)
        with self.assertRaises(ValueError):                      # owners must be exactly the reviewed inventory
            reference_capacity.validate_capacity(planned(own), ['aws_instance.y'], True)
        shared = planned({'KitRole': 'wireguard', 'sandbox-kit-environment': 'shared-sandbox-kit'})
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = str(Path(raw_directory).resolve())
            path = Path(directory, 'plan.json')
            raw = json.dumps(shared).encode()
            path.write_bytes(raw)
            path.chmod(0o600)
            Path(directory).chmod(0o700)
            import hashlib

            class P:
                commands = Commands(environment=REF)
                review = {'plan_json_path': str(path), 'plan_json_sha256': hashlib.sha256(raw).hexdigest(),
                          'retained_addresses': [], 'allowed_addresses': ['aws_instance.x']}
            with self.assertRaises(destroy_guard.DestroyBlocked):
                destroy_guard.validate_disposal_policy(P)

    def test_the_stage_dispatcher_routes_a_lone_capacity_destroy_here(self):
        with patch('profile_capacity.capacity_disposal', return_value={'routed': True}) as routed:
            result = reference_stages.run_stages('destroy', {'capacity': review()}, Commands())
        self.assertEqual(result, {'routed': True})
        routed.assert_called_once()


class BundleToolTests(unittest.TestCase):
    def test_a_disposal_review_with_a_null_destroy_guard_restores_without_a_tool(self):
        import hashlib
        import tempfile
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = str(Path(raw_directory).resolve())
            path = Path(directory) / 'machines.tfvars.json'
            path.write_bytes(b'{}')
            path.chmod(0o600)
            Path(directory).chmod(0o700)
            row = {'path': str(path), 'sha256': hashlib.sha256(b'{}').hexdigest(), 'private': True}
            review = {'stages': {'capacity': {'bound_files': [row], 'destroy_guard': None, 'capability': None,
                                              'bootstrap': None}}}
            reference_stages.prepare_bundle_tools(review, directory)   # must not raise


if __name__ == '__main__':
    unittest.main()
