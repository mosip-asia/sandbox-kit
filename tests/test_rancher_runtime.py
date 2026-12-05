"""Runtime handoff collection never invents IDs or trusts a foreign cluster."""
import hashlib
from pathlib import Path
import sys
import types
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts/operations'))
from rancher_runtime import collect, HOST, LABELS
from kit_environments import reference

REFERENCE = reference()['id']

class RuntimeHandoff(unittest.TestCase):
    def http(self, foreign=False, first=False):
        calls=[]; manifest=b'apiVersion: v1\nkind: List\nitems: []\n'
        def response(status=200, data=None, content=b''):
            return types.SimpleNamespace(status_code=status, json=lambda:data, content=content)
        class HTTP:
            def post(self,url,**kw):
                calls.append(('POST',url,kw))
                if 'localProviders' in url:
                    if first and len([c for c in calls if 'localProviders' in c[1]])==1:return response(401)
                    return response(data={'token':'session:real'})
                if 'changepassword' in url:return response(204)
                if url.endswith('/v3/token'):return response(data={'token':'token-real:actual-secret'})
                raise AssertionError('Unexpected mutation')
            def get(self,url,**kw):
                calls.append(('GET',url,kw))
                if '/settings/server-url' in url:return response(data={'value':HOST})
                if '/clusters?' in url:return response(data={'data':[{'id':'c-real123','name':REFERENCE,'labels':{} if foreign else LABELS}]})
                if 'clusterregistrationtokens?' in url:return response(data={'data':[{'id':'c-real123:default-token','name':'default-token','clusterId':'c-real123','manifestUrl':HOST+'/v3/import/actual-id.yaml'}]})
                if '/import/' in url:return response(content=manifest)
                raise AssertionError(url)
        return HTTP(),calls,manifest

    def test_real_runtime_fields_and_existing_registration_reused(self):
        http,calls,manifest=self.http();token,registration,raw=collect(http,{'bootstrap_password':'b'*32,'admin_password':'a'*32})
        self.assertEqual(token,'token-real:actual-secret');self.assertEqual(registration['cluster_id'],'c-real123')
        self.assertEqual(registration['manifest_sha256'],hashlib.sha256(manifest).hexdigest());self.assertEqual(raw,manifest)
        self.assertFalse(any(method=='POST' and ('/clusters' in url or 'clusterregistrationtokens' in url) for method,url,_ in calls))
    def test_empty_async_registration_reads_are_waited_for(self):
        from unittest.mock import patch
        http,calls,manifest=self.http(); original_get=http.get; original_post=http.post
        reads=[]
        def get(url,**kw):
            if 'clusterregistrationtokens?' in url:
                reads.append(url)
                if len(reads)<3:return types.SimpleNamespace(status_code=200,json=lambda:{'data':[]})
            return original_get(url,**kw)
        def post(url,**kw):
            if url.endswith('/v3/clusterregistrationtokens'):
                return types.SimpleNamespace(status_code=201,json=lambda:{'id':'real-created-id'})
            return original_post(url,**kw)
        http.get=get;http.post=post
        with patch('rancher_runtime.time.sleep'):
            _,registration,_=collect(http,{'bootstrap_password':'b'*32,'admin_password':'a'*32})
        self.assertEqual(registration['cluster_id'],'c-real123');self.assertEqual(len(reads),3)

    def test_system_and_extra_tokens_do_not_prevent_canonical_registration(self):
        http,_,_=self.http(); original_get=http.get
        def get(url,**kw):
            response=original_get(url,**kw)
            if 'clusterregistrationtokens?' in url:
                rows=response.json()['data']
                return types.SimpleNamespace(status_code=200,json=lambda:{'data':[
                    {'id':'c-real123:system','name':'system','clusterId':'c-real123'},*rows]})
            return response
        http.get=get
        _,registration,_=collect(http,{'bootstrap_password':'b'*32,'admin_password':'a'*32})
        self.assertEqual(registration['import_url'],HOST+'/v3/import/actual-id.yaml')

    def test_foreign_same_name_cluster_is_rejected(self):
        http,_,_=self.http(foreign=True)
        with self.assertRaises(ValueError):collect(http,{'bootstrap_password':'b'*32,'admin_password':'a'*32})
    def test_bootstrap_password_used_only_after_retained_login_is_unauthorized(self):
        http,calls,_=self.http(first=True);collect(http,{'bootstrap_password':'b'*32,'admin_password':'a'*32})
        changes=[c for c in calls if 'changepassword' in c[1]];self.assertEqual(len(changes),1)
        self.assertEqual(changes[0][2]['json']['newPassword'],'a'*32)

    def test_recovery_does_not_create_a_missing_cluster(self):
        http,calls,_=self.http();original=http.get
        def get(url,**kwargs):
            if '/clusters?' in url:return types.SimpleNamespace(status_code=200,json=lambda:{'data':[]})
            return original(url,**kwargs)
        http.get=get
        with self.assertRaisesRegex(ValueError,'cannot create'):
            collect(http,{'bootstrap_password':'b'*32,'admin_password':'a'*32},existing_only=True)
        self.assertFalse(any(method=='POST' and url.endswith('/v3/clusters') for method,url,_ in calls))

if __name__=='__main__':unittest.main()
