"""Selected disposal must cover both reviewed hosts without Rancher cleanup."""
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from destroy_guard import disposes_all_machines, release_orphaned_rancher_finalizers
from tests.test_profile_cluster import inventory


class ProfileDestroy(unittest.TestCase):
    def test_full_machine_disposal_requires_both_selected_hosts(self):
        hosts = inventory()
        rows = [{'mode': 'managed', 'type': 'aws_instance',
                 'change': {'actions': ['delete'], 'before': {'id': host['id']}}}
                for host in hosts['hosts'].values()]
        raw = {'resource_changes': rows}
        plan = SimpleNamespace(commands=SimpleNamespace(environment='hackathon-small'),
            review={'plan_json_path': 'plan.json', 'plan_json_sha256': 'a'*64,
                    'destroy_guard': {'inventory': {'path': 'inventory.json', 'sha256': 'b'*64}}})
        def read(path, digest):
            return json.dumps(raw if path == 'plan.json' else hosts).encode()
        with patch('destroy_guard.read_bound', side_effect=read):
            self.assertTrue(disposes_all_machines(plan))
            raw['resource_changes'].pop()
            self.assertFalse(disposes_all_machines(plan))
        self.assertEqual(release_orphaned_rancher_finalizers(plan.commands, {}, {}), {'released': []})
