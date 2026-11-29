"""Selection host templates stay bound to the one-node, one-support layout."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from profile_host import nginx_configuration, rke2_configuration


class ProfileHost(unittest.TestCase):
    def test_pinned_templates_use_only_selected_environment(self):
        node = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1'*17,
                'private_ip': '10.30.1.1', 'environment': 'hackathon-small', 'cluster': 'main',
                'role': 'primary', 'node_name': 'hackathon-small-main-control-1',
                'primary_ip': '10.30.1.1', 'tls_sans': ['10.30.1.1', '10.30.1.2']}
        rendered = rke2_configuration(node, '0'*64)
        self.assertIn('sandbox-kit-environment=hackathon-small-sandbox-kit', rendered['node-label'])
        node['environment'] = 'sandboxkit'
        with self.assertRaises(ValueError):
            rke2_configuration(node, '0'*64)
        proxy = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '2'*17,
                 'private_ip': '10.30.1.2', 'environment': 'hackathon-small', 'domain': 'hackathon-small.sandbox.fixture.invalid', 'kind': 'mosip',
                 'node_ips': ['10.30.1.1'], 'control_ips': ['10.30.1.1'],
                 'public_hosts': ['api.hackathon-small.sandbox.fixture.invalid',
                                  'admin.hackathon-small.sandbox.fixture.invalid',
                                  'prereg.hackathon-small.sandbox.fixture.invalid',
                                  'iam.hackathon-small.sandbox.fixture.invalid']}
        text = nginx_configuration(proxy)
        self.assertIn('esignet.hackathon-small.sandbox.fixture.invalid', text)
        self.assertIn('server_name admin.hackathon-small.sandbox.fixture.invalid iam.hackathon-small.sandbox.fixture.invalid;', text)
        public = text.split('server_name ', 2)[2].split(';', 1)[0]
        internal = text.split('server_name ', 1)[1].split(';', 1)[0]
        self.assertIn('iam.hackathon-small.sandbox.fixture.invalid', internal)
        self.assertIn('admin.hackathon-small.sandbox.fixture.invalid', internal)
        self.assertNotIn('admin.hackathon-small.sandbox.fixture.invalid', public)
        self.assertIn('prereg.hackathon-small.sandbox.fixture.invalid', public)
        proxy['public_hosts'].append('hackathon-small.sandbox.fixture.invalid')
        self.assertIn('hackathon-small.sandbox.fixture.invalid', nginx_configuration(proxy))
        self.assertIn('/etc/sandbox-kit/tls/fullchain.pem', text)
        self.assertNotIn('api.sandboxkit.sandbox.fixture.invalid', text)
        proxy['public_hosts'].append('api.sandboxkit.sandbox.fixture.invalid')
        with self.assertRaises(ValueError):
            nginx_configuration(proxy)

    def test_long_environment_hostnames_fit_the_server_name_hash(self):
        proxy = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '2'*17,
                 'private_ip': '10.30.1.2', 'environment': 'hackathon-small', 'domain': 'hackathon-small.sandbox.fixture.invalid', 'kind': 'mosip',
                 'node_ips': ['10.30.1.1'], 'control_ips': ['10.30.1.1'],
                 'public_hosts': ['hackathon-small.sandbox.fixture.invalid', 'api.hackathon-small.sandbox.fixture.invalid',
                                  'iam.hackathon-small.sandbox.fixture.invalid']}
        text = nginx_configuration(proxy)
        # Ubuntu's nginx 1.24 fails `nginx -t` on these names with the default 64 byte bucket (seen live on 13 November).
        self.assertIn('\n    server_names_hash_bucket_size 128;\n', text)
        self.assertNotIn('# server_names_hash_bucket_size', text)
        longest = max(len(name) for name in text.split('server_name ', 1)[1].split(';', 1)[0].split())
        self.assertLessEqual(longest + 32, 128)
