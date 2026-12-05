"""Retained credentials, exact source order and package closure for external owners."""
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
import re
import sys
import tarfile
import unittest

KIT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(KIT/'scripts/implementation'))
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
from build_external_inputs import compile_external
from build_external_bootstrap import CAPTCHA_KEYS,SOURCE
from collect_upstream_charts import yaml


class ExternalInputs(unittest.TestCase):
    def inputs(self):
        if not (KIT/'private/upstream-artifacts').is_dir():
            self.skipTest('the locked chart cache is not present in this checkout')
        lock=json.loads((KIT/'upstream-lock.json').read_bytes());chart=next(c for c in lock['charts'] if c['chart']=='keycloak-init');cache=KIT/'private/upstream-artifacts'
        with tarfile.open(cache/chart['cache_filename']) as archive:
            from build_reference_iam_contract import client_secret_names
            names=client_secret_names(yaml(archive.extractfile('keycloak-init/values.yaml').read()),lock)
        credentials={name:'fixture-'+name+'-'*40 for name in ['postgres_root_password','dbuser_password','keycloak_admin_password','keycloak_management_password','keycloak_database_password','keycloak_postgres_admin_password']}
        credentials['bootstrap']={'minio_root_user':'fixture-user','minio_root_password':'fixture-'*8,'s3_pretext_value':'','captcha':dict.fromkeys(CAPTCHA_KEYS,'fixture-only')}
        credentials['keycloak_client_secrets']={name:'fixture-'+name+'-'*40 for name in names}
        config={'profile':'rdi-reference','environment':'sandboxkit','domain':'sandboxkit.sandbox.fixture.invalid','cluster_id':'offline-fixture','workload_values':{},'offline_fixture':True,
                'capabilities':{'esignet':{'enabled':False},'mosip_captcha':{'enabled':True}}}   # the keys below are supplied, so this is the CAPTCHA-on compile
        return config,credentials,{'installation-domain':config['domain']},cache,lock

    @unittest.skipUnless((KIT/'private/upstream-artifacts').is_dir(),'the locked chart cache is not present in this checkout')
    def test_captcha_off_needs_explicitly_empty_keys_and_captcha_on_needs_every_key(self):
        config,credentials,glob,cache,lock=self.inputs()
        off=dict(config,capabilities={'esignet':{'enabled':False},'mosip_captcha':{'enabled':False}})
        with self.assertRaisesRegex(ValueError,'explicitly empty'):
            compile_external(off,credentials,glob,cache,lock)          # real or placeholder values are refused while off
        empty=json.loads(json.dumps(credentials)); empty['bootstrap']['captcha']=dict.fromkeys(CAPTCHA_KEYS,'')
        compile_external(off,empty,glob,cache,lock)                    # a stated absence is accepted
        with self.assertRaisesRegex(ValueError,'must be supplied'):
            compile_external(config,empty,glob,cache,lock)             # on needs every key
        partial=json.loads(json.dumps(credentials)); partial['bootstrap']['captcha'][CAPTCHA_KEYS[0]]=''
        with self.assertRaisesRegex(ValueError,'must be supplied'):
            compile_external(config,partial,glob,cache,lock)
        with self.assertRaisesRegex(ValueError,'explicitly empty'):
            compile_external(off,partial,glob,cache,lock)              # a mixture is never read as off

    def test_reapply_retains_shared_minio_database_and_iam_inputs(self):
        args=self.inputs();out=compile_external(*args)
        self.assertEqual(len(out),17)
        self.assertEqual(out,compile_external(*args))
        self.assertEqual(out['minio']['values']['auth']['rootPassword'],args[1]['bootstrap']['minio_root_password'])
        self.assertEqual(out['postgres-init']['sets']['dbUserPasswords.dbuserPassword'],args[1]['dbuser_password'])
        self.assertEqual(len(out['keycloak-init']['values']['clientSecrets']),28)
        self.assertEqual(out['keycloak']['values']['auth']['adminPassword'],args[1]['keycloak_admin_password'])
        self.assertNotIn('KAFKACONNECT',json.dumps(out['kafka-ui']['sets']))

    @unittest.skipUnless(shutil.which('terraform'), 'Terraform is required for the native interface check')
    def test_standalone_database_preserves_native_config_server_interface(self):
        compiled=compile_external(*self.inputs())['postgres-init']
        source=(KIT/'terraform/modules/external-services/main.tf').read_text()
        block=source.split('resource "kubernetes_config_map_v1" "postgres_setup"',1)[1].split('module "postgres_init"',1)[0]
        expression=re.search(r'\bdata\s*=\s*(\{.*?\})',block,re.S).group(1)
        from build_mosip_inputs import sources
        native=yaml(sources()['Helmsman/utils/config-server-values-java21.yaml'])
        required=set()
        def walk(value):
            if isinstance(value,dict):
                ref=value.get('configMapKeyRef',{})
                if ref.get('name')=='postgres-setup-config':required.add(ref['key'])
                for item in value.values():walk(item)
            elif isinstance(value,list):
                for item in value:walk(item)
        walk(native)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'compiled.json').write_text(json.dumps(compiled))
            (root/'main.tf').write_text('locals {\npostgres_init_sets = jsondecode(file("'+str(root/'compiled.json')+'")).sets\nconnection = '+expression+'\n}\n')
            result=subprocess.run(['terraform','-chdir='+str(root),'console'],input=b'jsonencode(local.connection)\n',capture_output=True,timeout=30)
            self.assertEqual(result.returncode,0,result.stderr.decode());connection=json.loads(json.loads(result.stdout))
            self.assertEqual(set(connection),required)
            self.assertEqual(connection['mosip-database-hostname-override'],compiled['sets']['databases.mosip_master.host'])
            self.assertEqual(connection['mosip-database-port-override'],str(compiled['sets']['databases.mosip_master.port']))

    def test_missing_identity_secret_denies_before_compilation(self):
        args=list(self.inputs());args[1]['keycloak_client_secrets'].pop('mpartner_default_opencrvs_secret')
        with self.assertRaises(ValueError):compile_external(*args)

    def test_terraform_dependency_chain_preserves_pinned_priorities(self):
        apps=yaml((SOURCE/'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())['apps'];ordered=[name.replace('-','_') for name,row in sorted(apps.items(),key=lambda item:item[1]['priority']) if row.get('enabled') is True]
        source=(KIT/'terraform/modules/external-services/main.tf').read_text()
        blocks=dict(re.findall(r'module "([a-z_]+)" \{(.*?)\n\}',source,re.S))
        self.assertIn('kubernetes_secret_v1.postgres',blocks[ordered[0]])
        for previous,current in zip(ordered,ordered[1:]):self.assertRegex(blocks[current],r'depends_on\s*=\s*\[module\.'+previous+r'\]')
        self.assertIn('extra_values',blocks['minio'])


if __name__ == '__main__':unittest.main()
