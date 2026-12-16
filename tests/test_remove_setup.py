"""The one-time setup removal: it lists by default, refuses while anything uses the setup, and covers what the setup declares."""
from pathlib import Path
import json
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
import remove_setup as setup
import kit_environments

CONFIG = kit_environments.load()
NAMES = setup.names(CONFIG)
ACCOUNT = NAMES['account']
# Every managed resource type in the setup's Terraform, and the call that removes it (or removes it with its parent).
COVERED = {
    'aws_s3_bucket': 'delete-bucket', 'aws_s3_bucket_versioning': 'delete-bucket', 'aws_s3_bucket_public_access_block': 'delete-bucket',
    'aws_s3_bucket_server_side_encryption_configuration': 'delete-bucket', 'aws_s3_bucket_policy': 'delete-bucket-policy',
    'aws_iam_openid_connect_provider': 'delete-open-id-connect-provider', 'aws_iam_role': 'delete-role', 'aws_iam_role_policy': 'delete-role-policy',
    'aws_iam_policy': 'delete-policy', 'aws_iam_role_policy_attachment': 'detach-role-policy', 'aws_iam_instance_profile': 'delete-instance-profile',
    'aws_kms_key': 'schedule-key-deletion', 'aws_ssm_document': 'delete-document', 'aws_vpc': 'delete-vpc', 'aws_subnet': 'delete-subnet',
    'aws_internet_gateway': 'delete-internet-gateway', 'aws_route_table': 'delete-route-table', 'aws_route_table_association': 'disassociate-route-table',
    'aws_route': 'delete-route-table', 'aws_security_group': 'delete-security-group', 'aws_instance': 'terminate-instances',
    'aws_eip': 'release-address', 'aws_eip_association': 'release-address', 'aws_nat_gateway': 'delete-nat-gateway',
}
SETUP_DIRS = ('bootstrap', 'layers/shared-base', 'modules/shared-access', 'modules/shared-egress',
              'chain-protected-key', 'chain-protected-store', 'modules/chain-protected-key', 'modules/chain-protected-store')


class Account:
    """A fake account holding the setup; deletions take effect so the final check sees them."""
    def __init__(self, deployed=False, other_oidc_role=False, fail=None):
        self.deployed, self.fail, self.calls = deployed, fail, []
        self.buckets = [NAMES['state_bucket']] + list(NAMES['stores'].values())
        self.roles = list(NAMES['roles']) + (['someone-else'] if other_oidc_role else [])
        self.present = {'vpc', 'gateway', 'nat', 'address', 'profile', 'policy', 'oidc', 'document', 'key'}
        self.versions = {bucket: 1 for bucket in self.buckets}

    def __call__(self, service, operation, *args):
        self.calls.append((service, operation) + args)
        if operation == self.fail:
            raise setup.Failure('AccessDenied')
        value = lambda flag: args[args.index(flag) + 1]
        has = lambda item, row: [row] if item in self.present else []
        if operation == 'get-caller-identity': return {'Account': ACCOUNT}
        if operation == 'list-buckets': return {'Buckets': [{'Name': b} for b in self.buckets]}
        if operation == 'list-roles':
            trust = {'Principal': {'Federated': NAMES['oidc']}}
            return {'Roles': [{'RoleName': r, 'AssumeRolePolicyDocument': trust} for r in self.roles]}
        if operation == 'list-instance-profiles': return {'InstanceProfiles': has('profile', {'InstanceProfileName': NAMES['instance_profile']})}
        if operation == 'list-policies': return {'Policies': has('policy', {'Arn': NAMES['policies'][0]})}
        if operation == 'list-open-id-connect-providers': return {'OpenIDConnectProviderList': has('oidc', {'Arn': NAMES['oidc']})}
        if operation == 'list-keys': return {'Keys': [{'KeyId': 'k1'}]}
        if operation == 'describe-key':
            return {'KeyMetadata': {'KeyId': 'k1', 'KeyManager': 'CUSTOMER', 'Description': sorted(NAMES['key_descriptions'])[0],
                                    'KeyState': 'Enabled' if 'key' in self.present else 'PendingDeletion'}}
        if operation == 'list-documents': return {'DocumentIdentifiers': has('document', {'Name': setup.VPN_DOCUMENT})}
        if operation == 'describe-vpcs': return {'Vpcs': has('vpc', {'VpcId': 'vpc-1'})}
        if operation == 'describe-addresses': return {'Addresses': has('address', {'AllocationId': 'eip-1'})}
        if operation == 'describe-nat-gateways': return {'NatGateways': has('nat', {'NatGatewayId': 'nat-1', 'State': 'available'})}
        if operation == 'describe-instances':
            gateway = {'InstanceId': 'i-gw', 'Tags': [{'Key': 'KitSharedBase', 'Value': NAMES['base']}, {'Key': 'KitRole', 'Value': 'wireguard'}]}
            if any('tag:KitEnvironment' in a for a in args):
                return {'Reservations': [{'Instances': [{'InstanceId': 'i-app'}]}]} if self.deployed else {}
            return {'Reservations': [{'Instances': has('gateway', gateway)}]}
        if operation == 'list-object-versions':
            bucket = value('--bucket')
            return {'Versions': [{'Key': 'a', 'VersionId': '1'}]} if self.versions[bucket] else {}
        if operation == 'delete-objects': self.versions[value('--bucket')] = 0
        if operation == 'delete-bucket': self.buckets.remove(value('--bucket'))
        if operation == 'delete-role': self.roles.remove(value('--role-name'))
        if operation == 'get-instance-profile': return {'InstanceProfile': {'Roles': []}}
        gone = {'delete-vpc': 'vpc', 'terminate-instances': 'gateway', 'delete-nat-gateway': 'nat', 'release-address': 'address',
                'delete-instance-profile': 'profile', 'delete-policy': 'policy', 'delete-open-id-connect-provider': 'oidc',
                'delete-document': 'document', 'schedule-key-deletion': 'key'}
        self.present.discard(gone.get(operation))
        return {}


MUTATIONS = ('delete', 'terminate', 'release', 'detach', 'remove', 'schedule', 'disassociate', 'abort')


def invoke(account, *argv, typed=ACCOUNT, runs=()):
    output = []
    code = setup.main(['--profile', 'admin'] + list(argv), aws_factory=lambda *a: account,
                      run=lambda args: json.dumps(list(runs)), ask=lambda prompt: typed, say=output.append)
    return code, '\n'.join(output), [c for c in account.calls if c[1].startswith(MUTATIONS)]


class RemoveSetup(unittest.TestCase):
    def test_listing_changes_nothing(self):
        code, output, changes = invoke(Account())
        self.assertEqual((code, changes), (0, []), output)
        self.assertIn('Listing only', output)

    def test_apply_needs_the_account_id(self):
        code, output, changes = invoke(Account(), '--apply', typed='yes')
        self.assertEqual((code, changes), (2, []), output)

    def test_a_deployment_or_active_run_blocks_everything(self):
        for account, runs in ((Account(deployed=True), ()), (Account(), ({'status': 'queued', 'databaseId': 1},))):
            code, output, changes = invoke(account, '--apply', runs=runs)
            self.assertEqual((code, changes), (2, []), output)
            self.assertIn('BLOCKED', output)

    def test_a_failed_read_is_an_error_and_not_an_empty_account(self):
        code, output, changes = invoke(Account(fail='list-roles'), '--apply')
        self.assertEqual((code, changes), (1, []), output)

    def test_removes_everything_with_the_state_bucket_last(self):
        account = Account()
        code, output, changes = invoke(account, '--apply')
        self.assertEqual(code, 0, output)
        self.assertIn('PASS', output)
        self.assertEqual(account.buckets, [])
        self.assertEqual(account.roles, [])
        again, output, changes_again = invoke(account)
        self.assertEqual((again, len(changes_again)), (0, len(changes)), output)
        self.assertIn('Nothing from the setup is left to remove.', output)
        self.assertNotIn('--apply', output)
        self.assertEqual(changes[-1], ('s3api', 'delete-bucket', '--bucket', NAMES['state_bucket']))
        store = list(NAMES['stores'].values())[0]
        order = [c[1] for c in changes if store in c]
        self.assertEqual(order, ['delete-bucket-policy', 'delete-objects', 'delete-bucket'])

    def test_a_shared_sign_in_provider_is_kept(self):
        account = Account(other_oidc_role=True)
        code, output, changes = invoke(account, '--apply')
        self.assertEqual(code, 0, output)
        self.assertIn('oidc', account.present)
        self.assertEqual(account.roles, ['someone-else'])

    def test_a_failure_stops_before_later_steps_and_reports_fail(self):
        account = Account(fail='delete-vpc')
        code, output, _ = invoke(account, '--apply')
        self.assertEqual(code, 1, output)
        self.assertIn('NOT ATTEMPTED  Terraform state bucket', output)
        self.assertIn(NAMES['state_bucket'], account.buckets)

    def test_every_resource_type_the_setup_declares_has_a_removal(self):
        declared = set()
        for directory in SETUP_DIRS:
            for source in (ROOT / 'terraform' / directory).glob('*.tf'):
                declared |= set(re.findall(r'^resource "(aws_[a-z0-9_]+)"', source.read_text(), re.M))
        self.assertEqual(declared - set(COVERED), set(), 'add the new resource to remove_setup.py and to this table')
        script = (ROOT / 'scripts/operations/remove_setup.py').read_text()
        for call in set(COVERED.values()):
            self.assertIn("'%s'" % call, script)


if __name__ == '__main__':
    unittest.main()
