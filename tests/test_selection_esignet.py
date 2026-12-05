"""The selection eSignet templates carry the single Main cluster and only the contracts each phase takes."""
import base64
import datetime
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
from kit_environments import reference
import selection_esignet as se
import stage_chain

NOW = datetime.datetime(2026, 11, 13, tzinfo=datetime.timezone.utc)
CONTRACTS = {'mosip-workload-contract.json': b'{"a":1}', 'bootstrap-workload-contract.json': b'{"b":2}',
             'bootstrap-capacity-requirements.json': b'{"c":3}', 'esignet-postgres-services.conf': b'[x]\n'}
HTTP = {'record.json': b'{}', 'one.whl': b'wheel'}


def platform():
    return {'keycloak': {'values': {'auth': {'adminPassword': 'AP', 'managementPassword': 'MP'},
                                    'postgresql': {'auth': {'password': 'DP', 'postgresPassword': 'PP'}}}},
            'keycloak-init': {'values': {'clientSecrets': [{'name': 'mosip_ida_client_secret', 'secret': 'S1'}]}},
            'postgres-init': {'sets': {'dbUserPasswords.dbuserPassword': 'DB'}},
            'minio': {'values': {'auth': {'rootUser': 'U', 'rootPassword': 'W'}}},
            'bootstrap': {'resources': [{'kind': 'Secret', 'data': {'admin-captcha-site-key': base64.b64encode(b'site').decode()}}]}}


class SelectionEsignet(unittest.TestCase):
    def test_credentials_are_recovered_from_the_deployed_inputs(self):
        got = se.recover_credentials(platform(), {'conf-secrets': {'data': {'k': 'v'}}}, 'ADMIN')
        self.assertEqual(got['external']['dbuser_password'], 'DB')
        self.assertEqual(got['external']['keycloak_client_secrets'], {'mosip_ida_client_secret': 'S1'})
        self.assertEqual(got['external']['bootstrap']['captcha'], {'admin-captcha-site-key': 'site'})
        self.assertEqual(got['mosip'], {'conf_secrets': {'k': 'v'}, 'minio_root_user': 'U', 'minio_root_password': 'W'})
        self.assertEqual((got['main']['keycloak_admin_user'], got['main']['keycloak_admin_password']), ('admin', 'AP'))

    def test_phase_templates_hold_one_cluster_and_only_their_fields(self):
        for phase, fields in se.PHASES.items():
            review, files = se.phase_template('hackathon-small', phase, CONTRACTS, HTTP, 'abc', NOW)
            capability = review['stages']['mosip']['capability']
            self.assertEqual(set(capability['guard']['clusters']), {'main'}, phase)
            self.assertEqual(capability['guard']['clusters']['main']['kube_system_uid'], se.PLACEHOLDER_UID)
            self.assertEqual(capability['phase'], se.PHASE_OF.get(phase, phase))
            self.assertEqual(set(f for f in ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract',
                                             'integration_scope') if f in capability), set(fields))
            self.assertNotIn('observ', json.dumps(review))
            bound = {r['path'][len(se.BUNDLE):]: r for r in review['stages']['mosip']['bound_files']}
            self.assertEqual(set(bound), set(files))
            self.assertIn(se.PLACEHOLDER_IP, files['main.kubeconfig'].decode())
        integration, _ = se.phase_template('hackathon-small', 'integration', CONTRACTS, HTTP, 'abc', NOW)
        self.assertEqual(integration['stages']['mosip']['capability']['integration_scope'], 'shared_releases')
        copies, _ = se.phase_template('hackathon-small', 'copies', CONTRACTS, HTTP, 'abc', NOW)
        self.assertEqual((copies['stages']['mosip']['capability']['phase'], copies['stages']['mosip']['capability']['integration_scope']), ('integration', 'shared_artifact_copies'))
        partner, _ = se.phase_template('hackathon-small', 'partner', CONTRACTS, HTTP, 'abc', NOW)
        self.assertEqual(partner['stages']['mosip']['capability']['postgres']['partner_service'], 'esignet_partner')
        database, _ = se.phase_template('hackathon-small', 'database', CONTRACTS, HTTP, 'abc', NOW)
        self.assertNotIn('partner_service', database['stages']['mosip']['capability']['postgres'])
        with self.assertRaisesRegex(ValueError, 'reference environment'):
            se.phase_template(reference()['id'], 'database', CONTRACTS, HTTP, 'abc', NOW)

    def test_compiler_template_binds_credentials_charts_and_the_admin_password(self):
        credentials = se.recover_credentials(platform(), {'conf-secrets': {'data': {'k': 'v'}}}, 'ADMIN')
        review, files = se.compiler_template('hackathon-small', {'environment_id': 'hackathon-small'}, credentials,
                                             [('c.tgz', b'chart')], 'abc', NOW, admin_password='ADMINADMINADMINADMIN')
        stage = review['stages']['mosip']
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
        self.assertEqual(stage['esignet_preparation']['baseline_tfvars'], se.BUNDLE + 'mosip.tfvars.json')
        rows = {r['path'][len(se.BUNDLE):]: r for r in stage['bound_files']}
        self.assertTrue(all(rows[n]['private'] for n in rows if n.startswith(('bootstrap-inputs', 'postgres'))))
        self.assertFalse(rows['charts/c.tgz']['private'])
        self.assertIn('postgres-services.conf', files)
        self.assertEqual(set(files), set(rows))
        self.assertNotIn('retained_seed', stage['esignet_preparation'])

    def test_chain_digests_are_per_environment(self):
        compiler, phases = stage_chain.templates(reference()['id'])
        self.assertEqual((compiler, phases), (stage_chain.COMPILER_TEMPLATE, stage_chain.PHASE_TEMPLATES))
        record = json.loads((Path(__file__).resolve().parents[1] / 'terraform/profiles/hackathon/esignet-templates.json').read_bytes())
        other, selected = stage_chain.templates('hackathon-small')
        self.assertEqual((other, selected), (record['compiler'], record['phases']))
        self.assertEqual(set(selected), set(stage_chain.PHASE_TEMPLATES) | {'storage', 'copies'})
        self.assertFalse(set(selected.values()) & set(stage_chain.PHASE_TEMPLATES.values()))


    def test_selection_core_group_prepares_storage_before_the_database_initializer(self):
        reference_group = stage_chain.groups(reference()['id'])['core']
        selected = stage_chain.groups('hackathon-small')['core']
        self.assertNotIn(('storage', 'deploy'), reference_group)
        self.assertNotIn(('copies', 'deploy'), reference_group)
        self.assertEqual(selected.index(('copies', 'deploy')), selected.index(('integration', 'deploy')) + 1)
        self.assertEqual(selected.index(('storage', 'deploy')), selected.index(('copies', 'deploy')) + 1)
        self.assertLess(selected.index(('storage', 'deploy')), selected.index(('database', 'deploy')))
        self.assertEqual([i for i in selected if i not in (('storage', 'deploy'), ('copies', 'deploy'))], reference_group)
        self.assertEqual(stage_chain.groups('hackathon-small')['final'], stage_chain.FRESH_GROUPS['final'])


    def test_a_group_can_resume_from_a_named_phase(self):
        self.assertTrue(stage_chain.FRESH.fullmatch('esignet-fresh:core_storagex1x2xc' + '0' * 63))
        self.assertTrue(stage_chain.FRESH.fullmatch('esignet-fresh:corex1x2'))
        self.assertIsNone(stage_chain.FRESH.fullmatch('esignet-fresh:core_Storagex1x2'))


if __name__ == '__main__':
    unittest.main()
