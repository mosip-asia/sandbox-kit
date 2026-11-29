import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/operations'))
import esignet_journey as journey
from esignet_partner_recovery import recovery_job, SCRIPT, JOB
from esignet_misp import contract
from run_summary import summarize

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def native():
    refs = [('configMapRef', 'onboarder-namespace'), ('configMapRef', 's3'), ('secretRef', 's3'),
            ('secretRef', 'keycloak'), ('secretRef', 'keycloak-client-secrets'), ('configMapRef', 'global'),
            ('configMapRef', 'keycloak-env-vars'), ('configMapRef', 'keycloak-host')]
    return {'metadata': {'name': 'esignet-partner-onboarder-esignet', 'namespace': 'esignet'}, 'status': {'succeeded': 1},
            'spec': {'template': {'metadata': {'annotations': {'sidecar.istio.io/inject': 'false'}},
                     'spec': {'serviceAccountName': 'esignet-partner-onboarder', 'containers': [{
                         'name': 'esignet-partner-onboarder-esignet',
                         'image': 'docker.io/mosipid/partner-onboarder@' + contract()['linux_amd64_digest'],
                         'envFrom': [{kind: {'name': name}} for kind, name in refs]}]}}}}


class JourneyJobs(unittest.TestCase):
    def test_partner_recovery_job_is_unchanged_by_default(self):
        job = recovery_job(native(), 'sandboxkit.sandbox.fixture.invalid')
        self.assertEqual(job['metadata']['name'], JOB)
        self.assertEqual(job['spec']['template']['spec']['containers'][0]['command'][2], SCRIPT)

    def test_journey_jobs_reuse_the_pinned_image_with_their_own_script(self):
        env = [{'name': 'KIT_EMAIL', 'value': 'x@example.org'}]
        job = recovery_job(native(), 'sandboxkit.sandbox.fixture.invalid', name=journey.IDENTITY_JOB,
                           script=journey.IDENTITY_SCRIPT, extra_env=env)
        container, = job['spec']['template']['spec']['containers']
        self.assertEqual(job['metadata']['name'], journey.IDENTITY_JOB)
        self.assertEqual(container['command'][2], journey.IDENTITY_SCRIPT)
        self.assertIn(env[0], container['env'])
        self.assertEqual(job['spec']['backoffLimit'], 0)

    def test_client_script_follows_native_demo_oidc_flow_without_external_key_service(self):
        for folder in ('create_keycloak_user', 'create-oidc-client', 'delete-user', 'approve-partner-mapping-to-policy'):
            self.assertIn('--folder ' + folder, journey.CLIENT_SCRIPT)
        self.assertNotIn('get-jwks', journey.CLIENT_SCRIPT)
        self.assertIn('keyid="$KIT_KEY_ID"', journey.CLIENT_SCRIPT)
        self.assertIn("trap 'rm -f /tmp/kit-journey-client.json' EXIT", journey.CLIENT_SCRIPT)

    def test_client_script_does_not_require_the_collection_to_save_the_id(self):
        self.assertNotIn('error("expected one client id")', journey.CLIENT_SCRIPT)
        self.assertIn('if [ -n "$CLIENT_ID" ]; then echo "KIT_JOURNEY_CLIENT_ID=$CLIENT_ID"; fi', journey.CLIENT_SCRIPT)

    def test_created_client_uses_the_printed_id_or_the_only_active_row(self):
        rows = [{'id': 'abc', 'status': 'ACTIVE'}, {'id': 'old', 'status': 'INACTIVE'}]
        self.assertEqual(journey.created_client('x\nKIT_JOURNEY_CLIENT_ID=abc\n', rows), 'abc')
        self.assertEqual(journey.created_client('newman summary only\n', rows), 'abc')
        for logs, rows in (('', []), ('', rows + [{'id': 'def', 'status': 'ACTIVE'}]),
                           ('KIT_JOURNEY_CLIENT_ID=zzz\n', rows),
                           ('KIT_JOURNEY_CLIENT_ID=abc\nKIT_JOURNEY_CLIENT_ID=abc\n', rows)):
            with self.assertRaises(ValueError):
                journey.created_client(logs, rows)

    def test_identity_script_never_echoes_the_token(self):
        self.assertNotIn('echo "$TOKEN"', journey.IDENTITY_SCRIPT)
        self.assertIn('KIT_JOURNEY_UIN=', journey.IDENTITY_SCRIPT)

    def test_verhoeff_matches_the_published_example(self):
        self.assertEqual(journey.verhoeff_digit('236'), '3')
        self.assertTrue(journey.verhoeff_valid('2363'))
        self.assertFalse(journey.verhoeff_valid('2364'))

    def test_synthetic_uins_pass_the_kernel_filters(self):
        for _ in range(50):
            uin = journey.synthetic_uin()
            self.assertTrue(journey.uin_acceptable(uin))
            self.assertRegex(uin, r'^[2-9]\d{9}$')
        for bad in ('1234567890', '2345678901', '2828282828'):
            self.assertFalse(journey.uin_acceptable(bad))

    def test_masking_keeps_detail_and_hides_only_bearer_tokens(self):
        self.assertIn('a'*40, journey.masked('error ' + 'a'*40))
        jwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.signature'
        self.assertNotIn(jwt, journey.masked('token ' + jwt))
        self.assertNotIn('abc.def', journey.masked('Authorization: Bearer abc.def'))


@unittest.skipUnless(HAVE_CRYPTO, 'cryptography is installed for the journey action only')
class JourneyTokens(unittest.TestCase):
    def test_signed_assertion_verifies_against_its_own_jwk(self):
        key = journey.keypair()
        token = journey.sign_jwt({'alg': 'RS256', 'kid': key['kid']}, {'iss': 'c'}, key['private_pem'])
        jwks = {'keys': [{'kty': 'RSA', 'kid': key['kid'], 'n': key['n'], 'e': 'AQAB'}]}
        self.assertEqual(journey.verify_jws(token, jwks), {'iss': 'c'})
        with self.assertRaises(Exception):
            journey.verify_jws(token[:-4] + 'AAAA', jwks)


class JourneySummary(unittest.TestCase):
    def test_summary_keeps_outcomes_and_full_errors_but_never_tokens(self):
        with tempfile.TemporaryDirectory() as folder:
            logs = Path(folder); (logs/'commands').mkdir()
            value = {'action': 'journey', 'journey': {'steps': ['otp_delivered'], 'journey_accepted': False, 'client_id': 'abcDEF-123',
                     'error': 'ValueError: UIN 2363123456 rejected by IDA-MLC-018',
                     'token': {'id_token_verified': True, 'access_token': 'secret value'}}}
            (logs/'stage.log').write_text(json.dumps(value) + '\n')
            text = json.dumps(summarize(logs))
            self.assertIn('otp_delivered', text)
            self.assertIn('2363123456 rejected by IDA-MLC-018', text)
            self.assertNotIn('secret value', text)
            self.assertIn('"id_token_verified": true', text)


if __name__ == '__main__':
    unittest.main()
