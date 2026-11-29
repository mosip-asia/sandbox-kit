"""Terraform and Python read the same sandbox-kit.config.json and must apply the same defaults."""
from pathlib import Path
import re
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

MODULE = (KIT / 'terraform/modules/kit-environments/main.tf').read_text()


class DefaultsMatch(unittest.TestCase):
    def test_aws_profile_default(self):
        # terraform fmt aligns the `=` with its neighbours, so the spacing is not part of the contract; the default value is.
        self.assertRegex(MODULE, r'profile\s+= try\(local\.config\.aws\.profile, "%s"\)' % re.escape(ke.DEFAULT_AWS_PROFILE))

    def test_state_bucket_default(self):
        template = re.search(r'try\(local\.config\.aws\.state_bucket, "([^"]+)"\)', MODULE).group(1)
        rendered = template.replace('${local.config.aws.account_id}', '111122223333').replace('${local.config.aws.region}', 'eu-west-1')
        self.assertEqual(rendered, ke.state_bucket_name('111122223333', 'eu-west-1'))

    def test_chain_store_bucket_is_derived_per_environment(self):
        config = {'aws': {'account_id': '111122223333', 'region': 'eu-west-1'},
                  'environments': {'demo': {}}}
        self.assertEqual(ke.chain_store_bucket_name('demo', config),
                         'sbk-chain-demo-111122223333-eu-west-1')
        with self.assertRaises(ValueError):
            ke.chain_store_bucket_name('other', config)

    def test_reviewed_ami_default_is_only_for_the_reviewed_region(self):
        self.assertIn('try(local.config.aws.region, "") == "%s" ? "%s" : null' % (ke.DEFAULT_REGION, ke.DEFAULT_AMI_ID), MODULE)

    def test_shared_base_default(self):
        self.assertIn('try(local.config.shared_base.id, "%s")' % ke.DEFAULT_SHARED_BASE['id'], MODULE)

    def test_environment_defaults(self):
        self.assertIn('try(env.tls.mode, "provided")', MODULE)
        self.assertIn('try(env.esignet.captcha, false)', MODULE)
        self.assertIn('try(env.mosip_captcha, false)', MODULE)
        self.assertEqual(ke.with_defaults({'environments': {'x': {}}})['environments']['x'],
                         {'tls': {'mode': 'provided'}, 'esignet': {'captcha': False}, 'mosip_captcha': False})


class NoForkLiteralsInTerraform(unittest.TestCase):
    # Product naming constants fixed by the deployed resources: IAM role and policy names, shared resource
    # names, WireGuard host paths. Everything else must come from the registered configuration.
    PRODUCT_CONSTANTS = ('sandboxkit-actions-', 'sandboxkit-scoped-state', 'sandboxkit-foundation-', 'sandboxkit-${',
                         '/var/lib/sandboxkit', '90-sandboxkit-wireguard', 'sandboxkit-ami-package-baseline')
    LITERALS = ('999900001111', 'ap-south-1', 'ami-00000000000000001', 'fixture.invalid', 'mosip-asia', 'fixture-profile')

    def test_production_terraform_holds_no_account_region_ami_or_domain(self):
        problems = []
        for path in sorted((KIT / 'terraform').rglob('*')):
            if (not path.is_file() or path.suffix not in ('.tf', '.tftpl') or 'upstream' in path.relative_to(KIT / 'terraform').parts
                    or '.terraform' in path.parts):
                continue
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if line.lstrip().startswith(('#', '//')):
                    continue
                for literal in self.LITERALS:
                    if literal in line and not any(c in line for c in self.PRODUCT_CONSTANTS):
                        # The reviewed AMI and profile defaults live in exactly one place.
                        if path.name == 'main.tf' and path.parent.name == 'kit-environments':
                            continue
                        problems.append('%s:%d %s' % (path.relative_to(KIT), number, line.strip()[:100]))
        self.assertEqual(problems, [])


if __name__ == '__main__':
    unittest.main()
