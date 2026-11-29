"""The selected platform uses reviewed Terraform initializers without Rancher."""
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from reference_stages import run_stages


class ProfileStages(unittest.TestCase):
    def test_selection_recover_and_non_mosip_verify_fail_explicitly(self):
        commands = Mock(environment='hackathon-small')
        for action, stage in [('recover', 'platform'), ('verify', 'platform'),
                              ('verify', 'hosts')]:
            with self.subTest(action=action, stage=stage), self.assertRaisesRegex(ValueError, 'Selection'):
                run_stages(action, {stage: {}}, commands)

    def test_first_deploy_allows_initializer_create_but_reapply_does_not(self):
        row = {'address': 'module.selection_external[0].module.postgres_init.helm_release.this',
               'type': 'helm_release', 'mode': 'managed',
               'change': {'actions': ['create'], 'after': {'name': 'postgres-init'}}}
        plans = []
        class Plan:
            def __init__(self, commands, root, review):
                self.review = review
                plans.append(self)
            def verify_binary(self, phase):
                return {'resource_changes': [row]}
            def apply(self, phase):
                return b''
        commands = Mock(environment='hackathon-small')
        review = {'bootstrap': {'kubernetes': {}}, 'capacity_apply_allowed': False}
        result = run_stages('deploy', {'platform': review}, commands,
                            plan_factory=Plan, adapter_factory=lambda *args: self.fail('Rancher adapter used'))
        self.assertEqual(result['stages'], ['platform'])
        self.assertEqual(len(plans), 1)
        with self.assertRaisesRegex(ValueError, 'initialization owner'):
            run_stages('reapply', {'platform': review}, commands, plan_factory=Plan,
                       adapter_factory=lambda *args: self.fail('Rancher adapter used'))
