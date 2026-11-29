#!/usr/bin/env python3
"""One-time upload of an externally supplied TLS pair from repository secrets into the protected store.

The pair arrives only through the environment of this step, is validated for the environment's domain, and is
written once. Nothing is printed except a fixed result or refusal token.
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
sys.path.insert(0, str(ROOT / 'scripts/implementation'))

import chain_store_aws_cli
import kit_environments as ke
import masterdata_contract_runner as runner
import tls_store


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--cluster', required=True, choices=('main', 'observ'))
    args = parser.parse_args(argv)
    os.umask(0o077)
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        parser.error('This command requires a GitHub Actions runner')
    phase = 'protected_store_check'
    try:
        config = ke.load()
        selected = config['environments'][args.environment]
        if selected.get('tls', {}).get('mode') != 'provided' or args.cluster not in tls_store.CLUSTERS[selected['profile']]:
            raise ValueError('TLS upload is not configured for this environment and cluster')
        actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF')}
        scope, bucket, kms_arn = runner._protected_store(args.environment, actions)
        phase = 'store'
        domain = args.environment + '.' + selected.get('dns_suffix', config['dns']['dns_suffix'])
        tls_store.store(chain_store_aws_cli.ChainStoreAwsCli(scope['region']), bucket, scope['account'], kms_arn,
                        args.environment, domain, args.cluster,
                        os.environ.get('TLS_CERT', '').encode(), os.environ.get('TLS_KEY', '').encode())
    except Exception as exc:
        code = getattr(exc, 'code', None)
        parser.error('TLS upload failed closed at ' + phase + (' ' + code if isinstance(code, str) and code.isalnum() else ''))
    print('TLS pair stored for %s %s' % (args.environment, args.cluster))


if __name__ == '__main__':
    main()
