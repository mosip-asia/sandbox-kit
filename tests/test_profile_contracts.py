"""Decision-independent face-login contracts (D8): identity create against the pinned schema, and the biosdk calls kept services make."""
import base64
import copy
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from profile_contracts import check, check_identity_request, contracts_path

# Synthetic structure only: no image data, no real person.
CBEFF = '<BIR><BIRInfo><Integrity>false</Integrity></BIRInfo><BDBInfo><Type>Face</Type><Subtype></Subtype></BDBInfo><BDB>AAAA</BDB></BIR>'


def encoded(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')


class Contracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.contract = json.loads(contracts_path('hackathon').read_text())
        identity = {field: 'fixture' for field in cls.contract['identity']['required']}
        identity['IDSchemaVersion'] = cls.contract['identity']['id_schema_version']
        identity['individualBiometrics'] = {'format': 'cbeff', 'version': 1.0, 'value': 'individualBiometrics_bio_CBEFF'}
        identity['proofOfIdentity'] = {'format': 'pdf', 'type': 'DOC001', 'value': 'proofOfIdentity'}
        cls.face_request = {'id': 'mosip.id.create', 'version': 'v1', 'request': {
            'registrationId': 'fixture', 'identity': identity,
            'documents': [{'category': 'individualBiometrics', 'value': encoded('<BIR>' + CBEFF + '</BIR>')}]}}

    def test_checked_in_contract_is_current_with_the_lock_and_the_selection(self):
        self.assertEqual(check('hackathon'), [])
        self.assertEqual(self.contract['biosdk']['callers']['identity']['extract_templates']['uri'], '/biosdk-service/{extractionFormat}/extracttemplates')
        self.assertIn('face', self.contract['identity']['biometrics']['attributes'])

    def test_face_enrolled_identity_satisfies_the_contract(self):
        self.assertEqual(check_identity_request(self.face_request, self.contract), [])

    def test_kit_otp_journey_identity_lacks_the_face_fields(self):
        # The shape esignet_journey.py posts today (field names only).
        journey = {'id': 'mosip.id.create', 'version': 'v1', 'request': {'registrationId': 'x', 'documents': [], 'identity': {
            'IDSchemaVersion': 0.1, 'UIN': 'x', 'fullName': [], 'dateOfBirth': 'x', 'gender': [], 'addressLine1': [], 'addressLine2': [],
            'addressLine3': [], 'region': [], 'province': [], 'city': [], 'zone': [], 'postalCode': 'x', 'phone': 'x', 'email': 'x',
            'referenceIdentityNumber': 'x'}}}
        problems = check_identity_request(journey, self.contract)
        self.assertEqual(len(problems), 1)
        self.assertIn('individualBiometrics', problems[0])
        self.assertIn('proofOfIdentity', problems[0])

    def test_wrong_envelope_or_non_face_cbeff_is_rejected(self):
        broken = copy.deepcopy(self.face_request)
        broken['id'] = 'mosip.id.update'
        self.assertTrue(any('envelope' in p for p in check_identity_request(broken, self.contract)))
        broken = copy.deepcopy(self.face_request)
        broken['request']['documents'][0]['value'] = encoded(CBEFF.replace('Face', 'Finger'))
        self.assertTrue(any('Face BIR' in p for p in check_identity_request(broken, self.contract)))
        broken = copy.deepcopy(self.face_request)
        broken['request']['identity']['individualBiometrics']['format'] = 'jpeg'
        self.assertTrue(any('cbeff' in p for p in check_identity_request(broken, self.contract)))

    def test_dropping_a_contract_service_from_the_selection_fails(self):
        moved = copy.deepcopy(self.contract)
        moved['kit_services']['biosdk'].append('no-such-service')
        self.assertTrue(any('no-such-service' in p for p in check('hackathon', moved)))


if __name__ == '__main__':
    unittest.main()
