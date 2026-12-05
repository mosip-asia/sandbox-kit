"""Pre-capacity inputs cannot masquerade as the actual support-host password."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
KIT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(KIT/'scripts/implementation'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from build_external_inputs import bind_runtime_postgres,PRE_DEPLOY_FIELDS
from test_reference_cluster import inventory


class PostgresHandoff(unittest.TestCase):
    def test_authenticated_current_handoff_is_required_and_predeploy_bytes_are_preserved(self):
        now=datetime.datetime.now(datetime.timezone.utc)
        commands=types.SimpleNamespace(environment=REFERENCE,now=lambda:now,expiry=now+datetime.timedelta(hours=1))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            def save(name,value):
                p=root/name;p.write_bytes(value if isinstance(value,bytes) else json.dumps(value).encode());p.chmod(0o600)
                return p,hashlib.sha256(p.read_bytes()).hexdigest()
            inv=inventory();ip,ih=save('inventory',inv)
            cp,ch=save('credentials',dict.fromkeys(PRE_DEPLOY_FIELDS,'predeploy-fixture'))
            pp,ph=save('password',b'actual-runtime-fixture-password-' + b'x'*32)
            result={'environment':'sandboxkit','profile':'rdi-reference','domain':'sandboxkit.sandbox.fixture.invalid',
                    'phase':'deploy','clusters_checked':['main','observ'],'kubernetes_nodes_checked':9,
                    'host_identity_lock_sha256':'a'*64,'inventory_sha256':ih,'expires_at':commands.expiry.isoformat(),
                    'execution_authorization_id':'fixture-reviewed',
                    'authenticated_host_fingerprints':{h['id']:'SHA256:'+'A'*43 for h in inv['hosts'].values()},
                    'private_handoffs':{'postgres_password':{'path':str(pp),'sha256':ph}}}
            tp,th=save('transport',result)
            with patch.dict(os.environ,KIT_OPERATION_GUARD='environment/' + REFERENCE):
                actual=bind_runtime_postgres(commands,cp,ch,tp,th,ip,ih,'a'*64,'fixture-reviewed')
                self.assertEqual(actual['postgres_root_password'],pp.read_text())
                self.assertNotIn('postgres_root_password',json.loads(cp.read_bytes()))
                commands.expiry=now
                with self.assertRaises(ValueError):bind_runtime_postgres(commands,cp,ch,tp,th,ip,ih,'a'*64,'fixture-reviewed')
                commands.expiry=now+datetime.timedelta(hours=1)
                with self.assertRaises(ValueError):bind_runtime_postgres(commands,cp,ch,tp,th,ip,ih,'b'*64,'fixture-reviewed')
                result['authenticated_host_fingerprints'].pop(inv['hosts'][REFERENCE + '-main-support-1']['id'])
                _,changed=save('transport',result)
                with self.assertRaises(ValueError):bind_runtime_postgres(commands,cp,ch,tp,changed,ip,ih,'a'*64,'fixture-reviewed')
                result['authenticated_host_fingerprints'][inv['hosts'][REFERENCE + '-main-support-1']['id']]='SHA256:'+'A'*43
                _,th=save('transport',result)
                with self.assertRaises(ValueError):bind_runtime_postgres(commands,cp,ch,tp,th,ip,ih,'a'*64,'other-authorization')
                result['expires_at']=now.isoformat();_,expired=save('transport',result)
                with self.assertRaises(ValueError):bind_runtime_postgres(commands,cp,ch,tp,expired,ip,ih,'a'*64,'fixture-reviewed')
                result['expires_at']=commands.expiry.isoformat();_,th=save('transport',result);pp.write_text('modified')
                with self.assertRaises(ValueError):bind_runtime_postgres(commands,cp,ch,tp,th,ip,ih,'a'*64,'fixture-reviewed')


if __name__=='__main__':unittest.main()
