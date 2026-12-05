"""Preflight and AWS ownership barriers for the separately guarded reference caller."""
import copy
import datetime
import io
import tarfile
import types
import contextlib
from unittest.mock import patch
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import unittest

KIT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(KIT/'scripts/operations'))
from reference_transport import source_hashes,preflight,verify_ec2,sha,nginx_config,Transport,main
from test_reference_cluster import inventory, REFERENCE, ke


def with_disks():
    inv=inventory();number=1
    for cluster,disks in [('main',{'nfs':300,'postgres':200,'activemq':30}),('observ',{'nfs':64})]:
        host=inv['hosts'][REFERENCE+'-'+cluster+'-support-1'];host['data_disks']={}
        for name,size in disks.items():
            host['data_disks'][name]={'volume_id':'vol-'+format(number,'017x'),'size_gib':size,'encrypted':True};number+=1
    return inv


import kit_environments as ke

class ReferenceTransport(unittest.TestCase):
    def test_host_copy_is_checked_against_the_review_before_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            transport = Transport.__new__(Transport)
            transport.args = types.SimpleNamespace(work=Path(folder))
            helper = Path(folder) / 'operations/reference_host.py'
            helper.parent.mkdir()
            helper.write_bytes(b'reviewed host source')
            digest = hashlib.sha256(helper.read_bytes()).hexdigest()
            transport.review = {'source_hashes': {'scripts/operations/reference_host.py': digest}}
            commands = []
            transport.copy = lambda *args: None
            transport.remote = lambda name, command: commands.append(command)
            transport.configure('node', 'rke2', {})
            self.assertIn(digest + ' /home/ubuntu/kit-reference/operations/reference_host.py', commands[0])
            self.assertLess(commands[0].index('sha256sum -c -'), commands[0].index('sudo /usr/bin/python3'))
            self.assertIn('--helper-sha256 ' + digest, commands[0])
            check = commands[0].split(' && ', 1)[0].replace('/home/ubuntu/kit-reference', folder)
            self.assertEqual(subprocess.run(['bash', '-c', check]).returncode, 0)
            helper.write_bytes(b'stale host copy')
            self.assertNotEqual(subprocess.run(['bash', '-c', check]).returncode, 0)
            transport.review['source_hashes']['scripts/operations/reference_host.py'] = 'bad;echo'
            with self.assertRaises(ValueError):
                transport.configure('node', 'rke2', {})

    def test_local_preflight_binds_sources_materials_and_initialization(self):
        inv=with_disks()
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'tls').mkdir();hashes={}
            for name in ['main.crt','main.key','observ.crt','observ.key']:
                path=root/'tls'/name;path.write_text('fixture-'+name);path.chmod(0o600);hashes['tls/'+name]=sha(path)
            review={'scope':'sandboxkit-reference-host-bootstrap','expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),'source_hashes':source_hashes(),'lock_sha256':sha(KIT/'upstream-lock.json'),'phase':'deploy','vpc_id':'vpc-'+'1'*17,'material_hashes':hashes,'initialize_volume_ids':[],'public_applications':ke.selected_public_applications(REFERENCE),'main_public_hosts':['api.sandboxkit.sandbox.fixture.invalid']}
            self.assertEqual(len(preflight(review,inv,root)),11)
            stale = dict(review, source_hashes=dict(review['source_hashes'], **{'scripts/operations/reference_host.py': '0' * 64}))
            with self.assertRaisesRegex(ValueError, 'source/lock differs'):
                preflight(stale, inv, root)
            self.assertEqual(len(preflight(dict(review,phase='reapply'),inv,root)),11)
            recovery=dict(review,resume_from='main-nginx',initialize_volume_ids=[inv['hosts'][REFERENCE + '-observ-support-1']['data_disks']['nfs']['volume_id']])
            self.assertEqual(len(preflight(recovery,inv,root)),11)
            recovery['initialize_volume_ids']=[inv['hosts'][REFERENCE + '-main-support-1']['data_disks']['nfs']['volume_id']]
            with self.assertRaises(ValueError):preflight(recovery,inv,root)
            bad=dict(review,phase='reapply',initialize_volume_ids=[inv['hosts'][REFERENCE + '-main-support-1']['data_disks']['nfs']['volume_id']])
            with self.assertRaises(ValueError):preflight(bad,inv,root)
            (root/'tls/main.key').chmod(0o644)
            with self.assertRaises(ValueError):preflight(review,inv,root)

    def test_default_cli_preflight_never_opens_an_aws_session(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'tls').mkdir();hashes={}
            for name in ['main.crt','main.key','observ.crt','observ.key']:
                path=root/'tls'/name;path.write_text('fixture-'+name);path.chmod(0o600);hashes['tls/'+name]=sha(path)
            inventory_path=root/'inventory.json';inventory_path.write_text(json.dumps(with_disks()))
            review={'scope':'sandboxkit-reference-host-bootstrap','expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),'source_hashes':source_hashes(),'lock_sha256':sha(KIT/'upstream-lock.json'),'phase':'deploy','vpc_id':'vpc-'+'1'*17,'material_hashes':hashes,'initialize_volume_ids':[],'public_applications':ke.selected_public_applications(REFERENCE),'main_public_hosts':['api.sandboxkit.sandbox.fixture.invalid'],'inventory_sha256':sha(inventory_path),'approved':False}
            path=root/'review.json';path.write_text(json.dumps(review));path.chmod(0o600)
            command=['reference_transport.py','--review',str(path),'--review-sha256',sha(path),'--inventory',str(inventory_path),'--materials',str(root),'--artifacts',str(root),'--work',str(root/'work'),'--output',str(root/'result.json'),'--profile','fixture-profile']
            public=io.StringIO()
            with patch('sys.argv',command),patch('reference_transport.session',side_effect=AssertionError('No AWS in local preflight')) as session,contextlib.redirect_stdout(public):main()
            session.assert_not_called();self.assertFalse(json.loads(public.getvalue())['executed'])

    def test_aws_identity_and_volume_ownership_must_match(self):
        inv=with_disks();hosts=inv['hosts'];tags=[{'Key':k,'Value':v} for k,v in {'created-by-sandbox-kit':'true','sandbox-kit-environment':'sandboxkit-sandbox-kit','KitEnvironment':'sandboxkit'}.items()]
        instances=[{'InstanceId':h['id'],'VpcId':'vpc-'+'1'*17,'PrivateIpAddress':h['private_ip'],'ImageId':'ami-00000000000000001','State':{'Name':'running'},'MetadataOptions':{'HttpTokens':'required'},'Tags':tags} for h in hosts.values()]
        volumes=[{'VolumeId':d['volume_id'],'Size':d['size_gib'],'Encrypted':True,'Tags':tags,'Attachments':[{'InstanceId':h['id'],'State':'attached'}]} for h in hosts.values() for d in h.get('data_disks',{}).values()]
        verify_ec2(hosts,instances,volumes,'vpc-'+'1'*17)
        bad=copy.deepcopy(instances);bad[0]['PublicIpAddress']='1.1.1.1'
        with self.assertRaises(ValueError):verify_ec2(hosts,bad,volumes,'vpc-'+'1'*17)
        bad=copy.deepcopy(volumes);bad[0]['Attachments'][0]['InstanceId']='i-'+'f'*17
        with self.assertRaises(ValueError):verify_ec2(hosts,instances,bad,'vpc-'+'1'*17)
        bad=copy.deepcopy(volumes);bad[0]['Tags']=[{'Key':'sandbox-kit-environment','Value':'shared-sandbox-kit'}]
        with self.assertRaises(ValueError):verify_ec2(hosts,instances,bad,'vpc-'+'1'*17)


    def test_first_contact_uses_openssh_and_records_per_run_fingerprints(self):
        host={REFERENCE + '-main-control-1': {'id':'i-'+'1'*17,'private_ip':'10.0.0.1'}}
        with tempfile.TemporaryDirectory() as folder:
            args=types.SimpleNamespace(work=Path(folder),ssh_key=Path('/tmp/key'))
            review={'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),
                    'authenticated_host_fingerprints': {'i-'+'1'*17:'SHA256:'+'A'*43}}
            transport=Transport(args,review,host,{},['aws'])
            calls=[]
            def run(command, *args, **kwargs):
                calls.append(command)
                if command[0]=='ssh-keygen':
                    return ('256 SHA256:'+'B'*43+' i-'+'1'*17+' (ED25519)\n').encode()
                return b''
            transport.run=run
            transport.authenticate()
            transport.remote(REFERENCE + '-main-control-1','hostname')
            options=transport.options(REFERENCE + '-main-control-1')
            self.assertIn('StrictHostKeyChecking=accept-new',options)
            self.assertIn('GlobalKnownHostsFile=/dev/null',options)
            self.assertIn('HostKeyAlias=i-'+'1'*17,options)
            self.assertIn('UserKnownHostsFile='+str((Path(folder)/'known_hosts').resolve()),options)
            self.assertEqual(calls[0][0],'ssh')
            self.assertEqual(calls[0][-1],'true')
            self.assertEqual(calls[-1][1:-2],calls[0][1:-2])
            self.assertFalse(any(command[0]=='aws' for command in calls))
            self.assertEqual(transport.authenticated,{'i-'+'1'*17:'SHA256:'+'B'*43})

    def test_failed_sensitive_remote_command_keeps_output_private_for_chain_diagnostics(self):
        with tempfile.TemporaryDirectory() as folder:
            args=types.SimpleNamespace(work=Path(folder))
            transport=Transport.__new__(Transport)
            transport.args=args;transport.env={};transport.timings=[]
            transport.expiry=datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=5)
            result=types.SimpleNamespace(returncode=255,stdout=b'',stderr=b'Permission denied (publickey).\n')
            with patch('reference_transport.subprocess.run',return_value=result):
                with self.assertRaisesRegex(RuntimeError,'^Reference host operation failed$'):
                    transport.run(['ssh','ubuntu@10.0.0.4','hostname'],sensitive=True)
            output=(Path(folder)/'operations.log').read_bytes()
            self.assertIn(b'[failed stderr]\nPermission denied (publickey).',output)
            self.assertEqual((Path(folder)/'operations.log').stat().st_mode & 0o077,0)

    def test_first_contact_failure_stops_before_later_hosts(self):
        hosts=with_disks()['hosts']
        with tempfile.TemporaryDirectory() as folder:
            transport=Transport(types.SimpleNamespace(work=Path(folder)),
                {'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat()},hosts,{},[])
            with patch.object(transport,'remote',side_effect=RuntimeError('SSH rejected key')) as remote:
                with self.assertRaises(RuntimeError):transport.authenticate()
            self.assertEqual(remote.call_count,1)

    def test_missing_known_host_fingerprint_blocks_handoff(self):
        with tempfile.TemporaryDirectory() as folder:
            transport=Transport(types.SimpleNamespace(work=Path(folder)),
                {'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat()},with_disks()['hosts'],{},[])
            with patch.object(transport,'remote',return_value=b''),patch.object(transport,'run',return_value=b''):
                with self.assertRaisesRegex(ValueError,'handoff is incomplete'):
                    transport.authenticate()

    def test_inspection_retains_read_errors_privately_and_never_bootstraps(self):
        with tempfile.TemporaryDirectory() as folder:
            hosts={name:host for name,host in with_disks()['hosts'].items()
                   if name in (REFERENCE + '-main-control-1',REFERENCE + '-main-worker-1',REFERENCE + '-main-support-1')}
            transport=Transport(types.SimpleNamespace(work=Path(folder)),
                {'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat()},hosts,{},[])
            calls=[]
            def remote(name,command,**kwargs):
                calls.append((name,command,kwargs))
                return b'fixture read failure\nKIT_DIAGNOSTIC_EXIT=1\n'
            transport.remote=remote
            result=transport.inspect_diagnostics()
            self.assertEqual(len(calls),20)
            self.assertEqual(set(result[REFERENCE + '-main-control-1']),{'services','processes','resources','nodes','pods','events','cluster-identity','dns','rancher-agent'})
            self.assertEqual(set(result[REFERENCE + '-main-worker-1']),{'services','processes','resources'})
            self.assertEqual(set(result[REFERENCE + '-main-support-1']),{'services','processes','resources','support','nginx-candidate','storage','postgres','api-proxy'})
            for name,command,kwargs in calls:
                self.assertTrue(kwargs['sensitive']);self.assertEqual(kwargs['timeout'],45)
                self.assertNotIn('execute-reviewed-bootstrap',command)
                self.assertNotIn('systemctl restart',command)
                self.assertNotIn('rm ',command)
            proxy=[command for name,command,kwargs in calls if 'api-proxy' in command or 'healthz' in command]
            self.assertEqual(len(proxy),1)
            self.assertIn('/var/log/nginx/error.log',proxy[0])
            self.assertIn('https://10.',proxy[0]);self.assertIn(':6443/healthz',proxy[0])
            self.assertNotIn('sudo systemctl',proxy[0])
            self.assertIn('iptables -S',proxy[0]);self.assertNotIn('iptables -A',proxy[0]);self.assertNotIn('ufw allow',proxy[0])
            for reads in result.values():
                for record in reads.values():
                    path=Path(record['path'])
                    self.assertEqual(path.stat().st_mode & 0o777,0o600)
                    self.assertEqual(record['sha256'],sha(path))
                    self.assertIn(b'KIT_DIAGNOSTIC_EXIT=1',path.read_bytes())

    def test_recovery_verifies_installed_packages_without_installing(self):
        import shlex
        with tempfile.TemporaryDirectory() as folder:
            transport=Transport(types.SimpleNamespace(work=Path(folder)),
                {'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat()},with_disks()['hosts'],{},[])
            calls=[];transport.copy=lambda *args:None
            transport.remote=lambda name,command,**kwargs:calls.append(command)
            transport.prepare_recovery(REFERENCE + '-main-support-1',{})
            script=shlex.split(calls[0])[-1]
            manifest=KIT/'terraform/os-package-payloads.json'
            packages={p['package']:p for p in json.loads(manifest.read_bytes())['packages']}
            def installed(argv,**kwargs):
                self.assertEqual(argv[0],'dpkg-query')
                p=packages[argv[-1]];return p['version']+'\t'+p['architecture']+'\tinstalled'
            with patch('pathlib.Path',return_value=manifest),patch('subprocess.check_output',side_effect=installed):
                exec(script,{})
            with patch('pathlib.Path',return_value=manifest),patch('subprocess.check_output',return_value='wrong'):
                with self.assertRaises(AssertionError):exec(script,{})
            self.assertEqual(len(calls),1)
            transport.prepare_recovery(REFERENCE + '-observ-control-1',{})
            self.assertIn('verified_artifacts',calls[-1])

    def test_archive_transfer_streams_and_token_handoff_stays_off_command_line(self):
        inv=with_disks()
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);source=root/'source';source.mkdir();(source/'fixture.txt').write_text('fixture')
            args=types.SimpleNamespace(work=root,ssh_key=root/'key',materials=root)
            review={'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat()}
            transport=Transport(args,review,inv['hosts'],{},[])
            transport.remote=lambda *args,**kwargs:b''
            received=[]
            def run(command,**kwargs):
                self.assertIn('stdin',kwargs);received.append(kwargs['stdin'].read());return b''
            transport.run=run;transport.copy(REFERENCE + '-main-control-1',source,'/fixture-only')
            with tarfile.open(fileobj=io.BytesIO(received[0])) as archive:
                self.assertEqual(archive.extractfile('./fixture.txt').read(),b'fixture')
            calls=[];token=b'1'*64+b'\n'
            def remote(name,command,**kwargs):
                calls.append((name,command,kwargs));return token if len(calls)==1 else b''
            transport.remote=remote;transport.token(REFERENCE + '-main-control-1',REFERENCE + '-main-etcd-1')
            self.assertEqual(calls[1][2]['data'],token)
            self.assertTrue(calls[1][2]['sensitive'])
            self.assertNotIn(token.decode().strip(),calls[1][1])

    def test_stream_eof_waits_for_a_healthy_archive_producer_instead_of_terminating_it(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);source=root/'source';source.mkdir()
            transport=Transport(types.SimpleNamespace(work=root,ssh_key=root/'key',materials=root),
                {'expires_at':(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat()},with_disks()['hosts'],{},[])
            transport.remote=lambda *a,**k:b''
            waits=[]
            class Producer:
                stdout=io.BytesIO(b'fixture-archive')
                def __enter__(self):return self
                def __exit__(self,*args):return False
                def poll(self):return None
                def terminate(self):raise AssertionError('A successful EOF must not terminate a healthy producer')
                def wait(self,timeout=None):waits.append(timeout);return 0
            def receive(command,**kwargs):
                self.assertEqual(kwargs['stdin'].read(),b'fixture-archive');return b''
            transport.run=receive
            with patch('reference_transport.subprocess.Popen',return_value=Producer()):
                transport.copy(REFERENCE + '-main-control-1',source,'/fixture-only')
            self.assertEqual(waits,[30])


if __name__=='__main__':unittest.main()
