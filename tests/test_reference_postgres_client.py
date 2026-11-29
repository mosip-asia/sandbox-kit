"""SQL verification stays inside the existing private cluster network."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts/operations'))
from reference_postgres import ClusterPostgresClient, PostgresCollector

class ClusterReader(unittest.TestCase):
    def fixture(self, root):
        root=root.resolve();root.chmod(0o700);service=root/'services.conf';service.write_text('[main]\npassword=private-value\n');service.chmod(0o600)
        kubeconfig=root/'kubeconfig';kubeconfig.write_text('protected');kubeconfig.chmod(0o600)
        self.objects={};self.deleted=[];self.invocations=[]
        def call(cluster,args):
            if args[0]=='create':
                obj=json.loads(Path(args[2]).read_text());obj['metadata']['uid']=obj['kind']+'-uid';self.objects[obj['kind'].lower()]=obj
            if args[0]=='delete':self.deleted.append(args[1])
            return b''
        def obj(cluster,args):return self.objects[args[1]]
        def invoke(phase,argv,**kwargs):self.invocations.append((phase,argv,kwargs));return b'{"ok":true}'
        commands=types.SimpleNamespace(work=root,invoke=invoke)
        kube=types.SimpleNamespace(kubectl='kubectl',kubeconfigs={'main':{'path':str(kubeconfig),'sha256':hashlib.sha256(kubeconfig.read_bytes()).hexdigest()}},call=call,obj=obj)
        lock={'reference_image_manifests':[{'image':'docker.io/mosipid/postgresql:14.2.0-debian-10-r70','registry':'docker.io','repository':'mosipid/postgresql','linux_amd64_digest':'sha256:'+'1'*64,'status':'manifest_resolved'}]}
        sha=hashlib.sha256(service.read_bytes()).hexdigest()
        return ClusterPostgresClient(kube,commands,str(service),sha,lock),commands,service,sha

    def test_reader_mounts_retained_credentials_and_only_runs_read_only_sql(self):
        with tempfile.TemporaryDirectory() as d:
            client,commands,service,sha=self.fixture(Path(d))
            with patch.dict(os.environ,PGSERVICEFILE=str(service)),client.session():
                collector=PostgresCollector(commands,str(service),sha,'main',command_prefix=client.prefix)
                self.assertEqual(collector._query('SELECT 1;'),{'ok':True})
                pod=self.objects['pod'];self.assertEqual(pod['spec']['containers'][0]['command'],['/bin/sh','-ec','sleep 21600'])
                self.assertFalse(pod['spec']['automountServiceAccountToken'])
                self.assertNotIn('persistentVolumeClaim',json.dumps(pod));self.assertNotIn('private-value',json.dumps(pod))
                _,argv,kwargs=self.invocations[-1];self.assertIn('exec',argv);self.assertIn('psql',argv)
                self.assertNotIn('private-value',' '.join(argv));self.assertTrue(kwargs['input'].startswith(b'BEGIN TRANSACTION READ ONLY;'))
            self.assertEqual(self.deleted,['pod','secret'])

    def test_failed_verification_still_removes_only_the_reader_objects(self):
        with tempfile.TemporaryDirectory() as d:
            client,_,_,_=self.fixture(Path(d))
            with self.assertRaisesRegex(RuntimeError,'verification'),client.session():raise RuntimeError('verification failed')
            self.assertEqual(self.deleted,['pod','secret'])

    def test_replaced_reader_is_not_deleted(self):
        with tempfile.TemporaryDirectory() as d:
            client,_,_,_=self.fixture(Path(d))
            with self.assertRaisesRegex(ValueError,'identity changed'),client.session():self.objects['pod']['metadata']['uid']='replacement'
            self.assertEqual(self.deleted,[])

if __name__=='__main__':unittest.main()
