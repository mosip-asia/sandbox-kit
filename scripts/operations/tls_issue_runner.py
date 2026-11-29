#!/usr/bin/env python3
"""Issue, reuse or renew an environment's wildcard certificate with ACME DNS-01 through Route 53.

`--server staging` (the default in the workflow) proves the whole path against the Let's Encrypt staging endpoint and
stores nothing, because a staging certificate is not trusted. `--server production` is chosen explicitly:
  * a stored pair that stays valid for more than 30 days is reused and nothing is issued (`--renew-now` overrides it);
  * otherwise one certificate is issued, validated for the environment domain, and installed for every cluster of the
    profile: written once when none is stored, or, when the stored one is nearer its end, replaced only if the new
    certificate expires later (`tls_store.install_if_newer`).
A replacement needs the environment idle (no chain holds it), because the certificate and key are two objects.
Private material stays in a private temporary directory and is never printed; failures print a fixed phase token.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts/operations'))
sys.path.insert(0, str(ROOT / 'scripts/implementation'))

import chain_store_aws_cli
import credential_redaction
import diag_safety
import public_facts
import kit_environments as ke
import masterdata_contract_runner as runner
import tls_store

SERVERS = {'staging': 'https://acme-staging-v02.api.letsencrypt.org/directory',
           'production': 'https://acme-v02.api.letsencrypt.org/directory'}


def certbot_command(domain, server, directory, email_flag):
    return ['certbot', 'certonly', '--non-interactive', '--agree-tos', '--dns-route53', '--server', SERVERS[server],
            '--cert-name', 'kit', '-d', domain, '-d', '*.' + domain,
            '--config-dir', str(Path(directory, 'config')), '--work-dir', str(Path(directory, 'work')),
            '--logs-dir', str(Path(directory, 'logs')), *email_flag]


def issue(domain, server, directory, email=None):
    """Run certbot and return (certificate, private key) bytes of the issued chain."""
    flag = ['--email', email] if email else ['--register-unsafely-without-email']
    result = subprocess.run(certbot_command(domain, server, directory, flag), capture_output=True, timeout=1800)
    if result.returncode:
        # A bounded diagnostic tail with the application's masking applied: this log is public in a public repository.
        credential_redaction.configure_or_protected()
        stderr = (result.stderr or b'').decode('utf-8', 'replace')
        public = not credential_redaction.sensitive_debug_enabled() and public_facts.required()
        for line in public_facts.summary(stderr, 25) if public else diag_safety.bound_lines(stderr, max_lines=25, max_line=300):
            if 'PRIVATE KEY' not in line:
                print('certbot: ' + line, file=sys.stderr)
        raise tls_store.TlsRefused('IssuanceFailed')
    live = Path(directory, 'config/live/kit')
    return (live / 'fullchain.pem').read_bytes(), (live / 'privkey.pem').read_bytes()


def certificate_source(environment, default_issue):
    """Use an optional supplied wildcard pair, or the existing ACME issuer."""
    cert, key = environment.get('TLS_CERT', ''), environment.get('TLS_KEY', '')
    if bool(cert) != bool(key):
        raise tls_store.TlsRefused('SuppliedIncomplete')
    if cert:
        return lambda: (cert.encode(), key.encode()), True
    return default_issue, False


def chain_idle(client, bucket, account, environment):
    """True when no chain holds the environment: no ownership record, or its latest version is `released`."""
    key = 'environments/%s/chain-ownership.json' % environment
    versions = client.list_object_versions(Bucket=bucket, ExpectedBucketOwner=account, Prefix=key)
    if versions.get('IsTruncated') is not False or versions.get('DeleteMarkers'):
        raise tls_store.TlsRefused('OwnershipUnclear')
    rows = versions.get('Versions') or []
    if not rows:
        return True
    if any(row.get('Key') != key for row in rows) or len([row for row in rows if row.get('IsLatest') is True]) != 1:
        raise tls_store.TlsRefused('OwnershipUnclear')
    body = client.get_object(Bucket=bucket, ExpectedBucketOwner=account, Key=key)['Body']
    try:
        record = json.loads(body.read(65536))
    finally:
        if hasattr(body, 'close'):
            body.close()
    return isinstance(record, dict) and record.get('status') == 'released'


def run(environment, server, renew_now, *, client, bucket, account, kms_arn, domain, profile, issue_fn, now=None):
    """The production decision, separated from the workflow plumbing so it can be tested. Returns a fixed token."""
    states = tls_store.reuse_state(client, bucket, account, environment, domain, profile, now)
    if server == 'production' and not renew_now and all(state == 'reuse' for state in states.values()):
        return 'reused'
    cert, private_key = issue_fn()
    tls_store.validate(cert, private_key, domain, now)
    if server != 'production':
        return 'staging-proved'
    if any(state != 'missing' for state in states.values()) and not chain_idle(client, bucket, account, environment):
        raise tls_store.TlsRefused('EnvironmentBusy')
    results = [tls_store.install_if_newer(client, bucket, account, kms_arn, environment, domain, cluster, cert, private_key, now)
               for cluster in tls_store.CLUSTERS[profile]]
    return 'installed:' + ','.join(results)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--server', choices=tuple(SERVERS), required=True)
    parser.add_argument('--renew-now', action='store_true', help='issue even when the stored pair is valid for more than 30 days')
    args = parser.parse_args(argv)
    os.umask(0o077)
    if os.environ.get('GITHUB_ACTIONS') != 'true':
        parser.error('This command requires a GitHub Actions runner')
    phase = 'protected_store_check'
    try:
        config = ke.load()
        selected = config['environments'][args.environment]
        if selected.get('tls', {}).get('mode') != 'provided':
            raise ValueError('TLS is not configured for this environment')
        actions = {'repository': os.environ.get('GITHUB_REPOSITORY'), 'ref': os.environ.get('GITHUB_REF')}
        scope, bucket, kms_arn = runner._protected_store(args.environment, actions)
        domain = args.environment + '.' + selected.get('dns_suffix', config['dns']['dns_suffix'])
        with tempfile.TemporaryDirectory(prefix='tls-issue-') as directory:
            os.chmod(directory, 0o700)
            phase = 'issue'
            client = chain_store_aws_cli.ChainStoreAwsCli(scope['region'])
            issue_fn, supplied = certificate_source(os.environ, lambda: issue(domain, args.server, directory))
            outcome = run(args.environment, args.server, args.renew_now or supplied, client=client, bucket=bucket, account=scope['account'],
                          kms_arn=kms_arn, domain=domain, profile=selected['profile'], issue_fn=issue_fn)
    except Exception as exc:
        code = getattr(exc, 'code', None)
        parser.error('TLS issuance failed closed at ' + phase + (' ' + code if isinstance(code, str) and code.isalnum() else ''))
    print('TLS %s for %s: %s' % (args.server, args.environment, outcome))


if __name__ == '__main__':
    main()
