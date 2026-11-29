import base64
import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from esignet_partner_recovery import assert_partial, recovery_job, SCRIPT
from esignet_misp import contract


class PartnerRecovery(unittest.TestCase):
    def setUp(self):
        self.expected = {'policy': 1, 'policy_active': 1, 'group': 1, 'group_active': 1,
                         'partner': 1, 'misp': 0, 'requests': 0, 'mappings': 0, 'licences': 0}
        self.pms = Mock(); self.pms._query.return_value = self.expected
        self.core = Mock(); self.core._query.return_value = {'signed': 0}
        self.iam = Mock(); self.iam._get.return_value = [{'username': 'esignet-kc-mockusername', 'enabled': True}]
        self.kube = Mock(); self.kube.obj.return_value = {'metadata': {'uid': 'retained', 'name': 'esignet-misp-onboarder-key',
            'namespace': 'esignet'}, 'data': {'mosip-esignet-misp-key': base64.b64encode(b'').decode()}}
        refs = [('configMapRef', 'onboarder-namespace'), ('configMapRef', 's3'), ('secretRef', 's3'),
                ('secretRef', 'keycloak'), ('secretRef', 'keycloak-client-secrets'), ('configMapRef', 'global'),
                ('configMapRef', 'keycloak-env-vars'), ('configMapRef', 'keycloak-host')]
        self.native = {'metadata': {'name': 'esignet-partner-onboarder-esignet', 'namespace': 'esignet'},
            'status': {'succeeded': 1}, 'spec': {'template': {'metadata': {'annotations': {'sidecar.istio.io/inject': 'false'}},
            'spec': {'serviceAccountName': 'esignet-partner-onboarder', 'containers': [{'name': 'esignet-partner-onboarder-esignet',
                'image': 'docker.io/mosipid/partner-onboarder@' + contract()['linux_amd64_digest'],
                'envFrom': [{kind: {'name': name}} for kind, name in refs]}]}}}}

    def test_only_exact_partial_destination_is_eligible(self):
        assert_partial(self.pms, self.core, self.iam, self.kube, 'retained')
        for name in ('misp', 'requests', 'mappings', 'licences'):
            self.pms._query.return_value = dict(self.expected, **{name: 1})
            with self.subTest(name=name), self.assertRaises(ValueError):
                assert_partial(self.pms, self.core, self.iam, self.kube, 'retained')
        self.pms._query.return_value = self.expected
        self.kube.obj.return_value['data']['mosip-esignet-misp-key'] = base64.b64encode(b'issued').decode()
        with self.assertRaises(ValueError): assert_partial(self.pms, self.core, self.iam, self.kube, 'retained')

    def test_diagnosis_compares_hashes_without_returning_them(self):
        from esignet_misp import diagnose
        key = b'issued'
        self.pms._query.return_value = {'misp_active': 1, 'licences': [
            {'active': True, 'key_sha256': hashlib.sha256(key).hexdigest()}, {'active': False, 'key_sha256': 'other'}]}
        der = b'certificate-bytes'
        pem = '-----BEGIN CERTIFICATE-----\n'+base64.b64encode(der).decode()+'\n-----END CERTIFICATE-----\n'
        self.core._query.side_effect = [{'signed': [pem]}, {'trusted_certs_via_key_store': 0}]
        esignet = Mock(); esignet._query.return_value = {'installed_partner_certs': 0, 'thumbprints': [hashlib.sha256(der).hexdigest()]}
        self.kube.obj.return_value['data']['mosip-esignet-misp-key'] = base64.b64encode(key).decode()
        self.iam._get.return_value = []
        report = diagnose(self.pms, esignet, self.core, self.kube, self.iam, 'retained')
        self.assertEqual([r['hash_matches_secret'] for r in report['licences']], [True, False])
        self.assertIs(report['thumbprint_matches_signed_sha256'], True)
        self.assertIs(report['thumbprint_matches_signed_sha1'], False)
        self.assertNotIn('thumbprints', report)
        self.assertNotIn('key_sha256', json.dumps(report))
        self.assertNotIn(key.decode(), json.dumps(report))
        self.assertEqual((report['temporary_iam_users'], report['secret_uid_retained'], report['secret_non_empty']), (0, True, True))

    def test_job_reuses_exact_image_and_never_replays_completed_creates(self):
        job = recovery_job(self.native, 'sandboxkit.sandbox.fixture.invalid')
        container, = job['spec']['template']['spec']['containers']
        self.assertEqual(container['env'][0], {'name': 'mosip-esignet-host', 'value': 'esignet.sandboxkit.sandbox.fixture.invalid'})
        self.assertEqual(job['spec']['backoffLimit'], 0)
        for completed in ('--folder create_keycloak_user', '--folder create/publish_policy_group_and_policy', '--folder partner-self-registration'):
            self.assertNotIn(completed, SCRIPT)
        for remaining in ('--folder download-esignet-root-certificate', '--folder create-the-MISP-license-key-for-partner', '--folder delete-user'):
            self.assertIn(remaining, SCRIPT)
        # The token must exist before the downloads whichever order newman runs folders in.
        authenticate, resume, cleanup = SCRIPT.split('newman run')[1:]
        self.assertIn('--folder authenticate-to-upload-certs', authenticate)
        self.assertNotIn('--folder download-esignet-root-certificate', authenticate)
        self.assertIn('-e /tmp/kit-partner-auth.json', resume)
        self.assertIn('--folder download-esignet-root-certificate', resume)
        self.assertEqual(resume.count('--folder authenticate-to-upload-certs'), 1)
        self.assertIn('--folder delete-user', cleanup)
        bad = copy.deepcopy(self.native); bad['spec']['template']['spec']['containers'][0]['image'] = 'untrusted'
        with self.assertRaises(ValueError): recovery_job(bad, 'sandboxkit.sandbox.fixture.invalid')


if __name__ == '__main__':
    unittest.main()
