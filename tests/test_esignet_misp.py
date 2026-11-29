"""Native MISP contract and bootstrap regression tests. No cloud calls."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT/'scripts/operations'), str(KIT/'scripts/implementation')]
from esignet_misp import contract, licence_proof, validate_handoff, certificate_proof, temporary_user_absent
from esignet_operation import assert_phase_inputs, assert_phase_plan
from reference_initialization import run_initialization
from reference_first_run import initialize_stage
from test_esignet import fixture
from build_esignet_inputs import compile_esignet

NATIVE_PACKAGES_AVAILABLE = all((fixture()[4]/row['cache_filename']).is_file() for row in fixture()[3]['charts'])


class Misp(unittest.TestCase):
    def fixture(self):
        c = contract(); key = 'issued-fixture-key'
        secret = {'metadata': {'name': c['secret_name'], 'namespace': c['namespace'], 'uid': 'original',
                  'labels': {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': 'sandboxkit-sandbox-kit'}},
                  'data': {c['secret_key']: base64.b64encode(key.encode()).decode()}}
        rows = {'licences': [{'partner_id': c['partner_id'], 'policy_name': c['policy_name'],
                'policy_group_name': c['policy_group_name'], 'key_sha256': hashlib.sha256(key.encode()).hexdigest()}]}
        return secret, rows

    def test_only_exact_owned_secret_and_active_licence_match_pass(self):
        secret, rows = self.fixture()
        proof = licence_proof(secret, rows, 'sandboxkit', 'original')
        self.assertNotIn('issued-fixture-key', json.dumps(proof))
        for mutate in [lambda s,r: s['metadata'].update(uid='replacement'),
                       lambda s,r: s['metadata'].update(namespace='foreign'),
                       lambda s,r: s['metadata']['labels'].clear(),
                       lambda s,r: r.update(licences=[]),
                       lambda s,r: r['licences'].append(copy.deepcopy(r['licences'][0])),
                       lambda s,r: r['licences'][0].update(key_sha256='f'*64),
                       lambda s,r: r['licences'][0].update(partner_id='foreign')]:
            s,r = copy.deepcopy((secret,rows)); mutate(s,r)
            with self.assertRaises(ValueError): licence_proof(s,r,'sandboxkit','original')
        for value in ['', 'null', 'undefined', 'bad\nkey', 'X'*129]:
            s,r = copy.deepcopy((secret,rows)); s['data'][contract()['secret_key']] = base64.b64encode(value.encode()).decode()
            with self.assertRaises(ValueError): licence_proof(s,r,'sandboxkit','original')

    def test_unlicensed_handoff_and_failed_temporary_user_cleanup_block(self):
        with self.assertRaises(ValueError): validate_handoff({'status':'verified'})
        for rows in [None, {}, [{'username':contract()['temporary_iam_user']}]]:
            with self.assertRaises(ValueError): temporary_user_absent(types.SimpleNamespace(_get=lambda p: rows))
        self.assertTrue(temporary_user_absent(types.SimpleNamespace(_get=lambda p: [])))

    def test_bootstrap_phase_never_accepts_final_services_variables_or_rollout(self):
        plan = {'variables': {'configuration': {'value': {'environment_id':'sandboxkit', 'capabilities':{'esignet':{'enabled':True}}}},
                             'esignet':{'value':{'stage':'bootstrap','lock_path':'bound'}}}}
        assert_phase_inputs(plan, 'bootstrap', 'sandboxkit', {'path':'bound'})
        assert_phase_inputs(plan, 'partner', 'sandboxkit', {'path':'bound'})
        assert_phase_inputs(plan, 'licensing', 'sandboxkit', {'path':'bound'})
        with self.assertRaises(ValueError): assert_phase_inputs(plan, 'services', 'sandboxkit', {'path':'bound'})
        plan['resource_changes'] = [{'mode':'managed','type':'helm_release','address':'module.esignet[0].module.backend[0].helm_release.application','change':{'actions':['update']}}]
        with self.assertRaises(ValueError): assert_phase_plan(plan, 'bootstrap')

    def test_verified_receipt_cannot_silently_accept_licence_rotation(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {'KIT_OPERATION_GUARD':'environment/sandboxkit'}):
            root = Path(d).resolve(); root.chmod(0o700)
            report = {'status':'verified','applied_version':'native','key_sha256':'a'*64}
            verify = lambda: json.dumps(report,sort_keys=True).encode()
            p = root/'receipt.json'
            run_initialization(p,'sandboxkit','native','f'*64,lambda:True,lambda:None,verify,immutable_report=True)
            report['key_sha256']='b'*64
            with self.assertRaisesRegex(ValueError,'outcome changed'):
                run_initialization(p,'sandboxkit','native','f'*64,lambda:self.fail('rerun'),lambda:self.fail('reissued'),verify,immutable_report=True)
            class Record:
                environment = 'sandboxkit'
                path=p
                def restore(self):pass
                def publish(self):self.fail('receipt replaced')
            with self.assertRaisesRegex(ValueError,'outcome changed'):
                initialize_stage('recover',None,Record(),'native','f'*64,lambda:False,verify,immutable_report=True)

    def test_missing_captcha_blocks_bootstrap_before_artifact_loading(self):
        args=list(fixture()); args[4]=Path('/missing-artifacts')
        del args[1]['application_properties']['mosip.esignet.misp.key']
        del args[1]['application_properties']['esignet.captcha.secret.key']
        with self.assertRaisesRegex(ValueError, 'captcha configuration required'):
            compile_esignet(*args,bootstrap=True)

    @unittest.skipUnless(NATIVE_PACKAGES_AVAILABLE,
                         'Native pinned eSignet packages must be collected first')
    def test_bootstrap_requires_captcha_but_not_a_preissued_misp_key(self):
        args=list(fixture()); del args[1]['application_properties']['mosip.esignet.misp.key']
        result=compile_esignet(*args,bootstrap=True)
        self.assertTrue(result['retained']['bootstrap_ready']); self.assertFalse(result['retained']['services_ready'])
        self.assertEqual(result['retained']['misp'],{'mosip-esignet-misp-key':''})
        del args[1]['application_properties']['esignet.captcha.secret.key']
        with self.assertRaises(ValueError):compile_esignet(*args,bootstrap=True)
        self.assertFalse(compile_esignet(*args,preparation=True)['retained']['bootstrap_ready'])

    def test_real_certificate_exchange_rejects_wrong_signed_certificate_or_ca(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).resolve(); root.chmod(0o700)
            def openssl(*args):return subprocess.run(['openssl',*args],cwd=root,check=True,capture_output=True).stdout
            for name in ['ca','other','core']:
                openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout',name+'.key','-out',name+'.pem','-subj','/CN='+name,'-days','1')
            openssl('req','-newkey','rsa:2048','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=eSignet')
            openssl('x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-CAcreateserial','-out','leaf.pem','-days','1')
            leaf=(root/'leaf.pem').read_text(); ca=(root/'ca.pem').read_text(); other=(root/'other.pem').read_text()
            class Commands:
                work=root
                def invoke(self,phase,argv,timeout):return subprocess.run(argv,check=True,capture_output=True).stdout
            commands=Commands()
            openssl('x509','-req','-in','leaf.csr','-CA','core.pem','-CAkey','core.key','-CAcreateserial','-out','signed.pem','-days','1')
            openssl('req','-newkey','rsa:2048','-nodes','-keyout','stranger.key','-out','stranger.csr','-subj','/CN=stranger')
            openssl('x509','-req','-in','stranger.csr','-CA','core.pem','-CAkey','core.key','-CAcreateserial','-out','stranger.pem','-days','1')
            signed=(root/'signed.pem').read_text(); stranger=(root/'stranger.pem').read_text()
            thumbprint=hashlib.sha256(openssl('x509','-in','signed.pem','-outform','DER')).hexdigest()
            installed={'thumbprints':[thumbprint]}
            row={'signed':signed,'uploaded':leaf}
            result=certificate_proof(commands,installed,{'certificates':[row],'trusted':[ca]})
            self.assertEqual(result,thumbprint)
            with self.assertRaises(ValueError):certificate_proof(commands,installed,{'certificates':[{'signed':other,'uploaded':leaf}],'trusted':[ca]})
            with self.assertRaises(ValueError):certificate_proof(commands,installed,{'certificates':[row,row],'trusted':[ca]})
            with self.assertRaises(ValueError):certificate_proof(commands,{'thumbprints':[thumbprint,thumbprint]},{'certificates':[row],'trusted':[ca]})
            stranger_print={'thumbprints':[hashlib.sha256(openssl('x509','-in','stranger.pem','-outform','DER')).hexdigest()]}
            with self.assertRaises(ValueError):certificate_proof(commands,stranger_print,{'certificates':[{'signed':stranger,'uploaded':leaf}],'trusted':[ca]})
            with self.assertRaises(subprocess.CalledProcessError):certificate_proof(commands,installed,{'certificates':[row],'trusted':[other]})

if __name__=='__main__':unittest.main()
