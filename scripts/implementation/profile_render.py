#!/usr/bin/env python3
"""Render a selection-profile environment's charts locally for review (no cluster, no cloud).

The environment (profile, domain, eSignet captcha setting, default size) comes from
sandbox-kit.config.json; only the size and optional groups can be varied here.

Compiles inputs with offline placeholder credentials, runs `helm template` on
the content-addressed locked chart packages, then pipes each manifest through
the Kit's own post-renderer exactly as the mosip-release module does. Output
files are named <layer>-<release>.locked.yaml, the layout the ledger and
closure tools read. Write them under a git-ignored private directory.

The placeholder credentials are fixtures: they are not secrets and must never
be used for a deployment.
"""
import argparse
import base64
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from kit_environments import environment as declared_environment, kit_configuration, load as load_environments
from profile_selection import KIT, for_environment, kept_names, load, module_components, selection_profiles, with_groups

POSTRENDERER = KIT / 'scripts/operations/pin_manifest_images.py'


def offline_config(environment, workload_values=None):
    """The compiler configuration of a declared environment, marked as an offline fixture."""
    return kit_configuration(environment, cluster_id='offline-fixture', offline_fixture=True, workload_values=workload_values)


def offline_esignet_credentials():
    return {'redis_password': 'F' * 32, 'db_user_password': 'F' * 32, 'hsm_pin': '12345678',
            'minio_root_user': 'fixture', 'minio_root_password': 'F' * 32,
            'application_properties': {k: 'fixture' for k in ['mosip.esignet.misp.key', 'mosip.ida.client.secret',
                                                              'esignet.captcha.site.key', 'esignet.captcha.secret.key']}}


def offline_mosip_credentials(lock, cache):
    from build_mosip_inputs import conf_secret_names
    secrets = {name: 'F' * 16 for name in conf_secret_names(lock, cache)}
    secrets['mosip-ida-kyc-token-secret'] = base64.b64encode(b'F' * 32).decode()
    secrets['mosip-partner-crypto-p12-password'] = 'fixture-' * 8
    return {'conf_secrets': secrets, 'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8}


def offline_external_credentials(lock, cache):
    import tarfile
    from build_external_bootstrap import CAPTCHA_KEYS
    from build_reference_iam_contract import client_secret_names
    from collect_upstream_charts import yaml
    chart = next(c for c in lock['charts'] if c['chart'] == 'keycloak-init' and any(u['layer'] == 'external' for u in c['uses']))
    with tarfile.open(Path(cache) / chart['cache_filename']) as archive:
        names = client_secret_names(yaml(archive.extractfile('keycloak-init/values.yaml').read()), lock)
    credentials = {n: 'fixture-' + n + '-' * 40 for n in ['postgres_root_password', 'dbuser_password', 'keycloak_admin_password',
                                                          'keycloak_management_password', 'keycloak_database_password', 'keycloak_postgres_admin_password']}
    credentials['bootstrap'] = {'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8, 's3_pretext_value': '',
                                'captcha': dict.fromkeys(CAPTCHA_KEYS, '')}
    credentials['keycloak_client_secrets'] = {n: 'fixture-' + n + '-' * 40 for n in names}
    return credentials


def render_external(helm, cache, out, environment, size, selection):
    from profile_external_inputs import compile_profile_external, external_releases
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    lock_path = out / 'external-lock.json'
    lock_path.write_text(json.dumps(lock))
    config = offline_config(environment)
    compiled = compile_profile_external(config, offline_external_credentials(lock, cache), {'installation-domain': config['domain']}, Path(cache), lock, selection, size)
    written = []
    for c in external_releases(selection):
        manifest = render(helm, cache, 'external', c['name'], c['namespace'], compiled[c['name']], lock_path, environment)
        path = out / ('external-%s.locked.yaml' % c['name'])
        path.write_bytes(manifest)
        written.append(path.name)
    (out / 'external-bootstrap-objects.json').write_text(json.dumps(compiled['bootstrap']['resources'], indent=1, sort_keys=True))
    return written


def chart_row(lock, layer, release):
    if layer == 'esignet':
        rows = [r for r in lock['charts'] if r.get('release') == release or any(u.get('layer') == 'esignet' and u.get('release') == release for u in r.get('uses', []))]
    else:
        rows = [r for r in lock['charts'] if any(u['layer'] == layer and u['release'] == release for u in r.get('uses', []))]
    if len(rows) != 1:
        raise ValueError('Expected one locked chart for %s/%s' % (layer, release))
    return rows[0]


def render(helm, cache, layer, release, namespace, compiled, lock_path, environment):
    row = json.loads(Path(lock_path).read_text())
    row = chart_row(row, layer, release)
    package = Path(cache) / row['cache_filename']
    if hashlib.sha256(package.read_bytes()).hexdigest() != row['sha256']:
        raise ValueError('Chart package differs from the lock: ' + release)
    with tempfile.TemporaryDirectory() as folder:
        values = Path(folder) / 'values.json'
        values.write_text(json.dumps(compiled.get('values') or {}))
        command = [str(helm), 'template', release, str(package), '--namespace', namespace, '-f', str(values)]
        for key, value in (compiled.get('sets') or {}).items():
            # The release modules pass sets through Terraform set_sensitive with tostring(), that is helm --set.
            text = ('true' if value else 'false') if isinstance(value, bool) else str(value)
            command += ['--set', key + '=' + text.replace(',', r'\,')]
        result = subprocess.run(command, capture_output=True, timeout=120)
        if result.returncode:
            raise ValueError('helm template failed for %s: %s' % (release, result.stderr.decode(errors='replace').strip()[:800]))
        native = result.stdout
    post = [sys.executable, str(POSTRENDERER), '--lock', str(lock_path), '--environment', environment, '--locked-bootstrap', '--local-ruby-parser']
    if layer == 'esignet':
        post += ['--esignet-namespace', 'esignet']
    return subprocess.run(post, input=native, capture_output=True, timeout=120, check=True).stdout


def esignet_inputs(environment, cache):
    from profile_esignet_inputs import compile_profile_esignet
    base = json.loads((KIT / 'upstream-lock.json').read_bytes())
    supplement = json.loads((KIT / 'terraform/esignet-lock.json').read_bytes())
    captcha = declared_environment(environment)['esignet']['captcha']
    credentials = offline_esignet_credentials()
    if not captcha:
        for key in ('esignet.captcha.site.key', 'esignet.captcha.secret.key'):
            credentials['application_properties'].pop(key)
    return compile_profile_esignet(offline_config(environment), credentials, base, supplement, Path(cache), captcha)


def render_esignet(helm, cache, out, environment, selection):
    result = esignet_inputs(environment, cache)
    lock_path = out / 'esignet-extended-lock.json'
    lock_path.write_text(json.dumps(result['lock']))
    written = []
    for name in sorted(kept_names(selection, 'esignet')):
        manifest = render(helm, cache, 'esignet', name, 'esignet', result['inputs'][name], lock_path, environment)
        path = out / ('esignet-%s.locked.yaml' % name)
        path.write_bytes(manifest)
        written.append(path.name)
    (out / 'esignet-application-properties.json').write_text(json.dumps(
        {k: v for k, v in json.loads(result['retained']['application']['SPRING_APPLICATION_JSON']).items() if 'captcha' in k}, indent=1, sort_keys=True))
    return written, result['lock']


def render_mosip(helm, cache, out, environment, lock, size, selection):
    from profile_mosip_inputs import compile_profile_mosip
    lock_path = out / 'mosip-lock.json'
    lock_path.write_text(json.dumps(lock))
    config = offline_config(environment)
    compiled = compile_profile_mosip(config, offline_mosip_credentials(lock, Path(cache)), Path(cache), lock, selection, size)
    written = []
    for c in module_components(selection):
        manifest = render(helm, cache, 'mosip', c['name'], c['namespace'], compiled[c['name']], lock_path, environment)
        path = out / ('mosip-%s.locked.yaml' % c['name'])
        path.write_bytes(manifest)
        written.append(path.name)
    (out / 'mosip-compiled-onboarder-sets.json').write_text(json.dumps(compiled['partner-onboarder']['sets'], indent=1, sort_keys=True))
    return written


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--helm', type=Path, required=True)
    parser.add_argument('--cache', type=Path, default=KIT / 'private/upstream-artifacts')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--environment', required=True, choices=sorted(load_environments()['environments']),
                        help='a selection-profile environment declared in sandbox-kit.config.json')
    parser.add_argument('--size', help='size tier to compile (default: the environment size); full keeps chart requests')
    parser.add_argument('--enable-group', action='append', default=[], help='switch on an optional group for this render only')
    parser.add_argument('--disable-group', action='append', default=[], help='switch off an optional group for this render only')
    parser.add_argument('--layers', default='external,esignet,mosip', help='comma list of external, esignet and mosip')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    report = {}
    layers = args.layers.split(',')
    env = declared_environment(args.environment)
    if env['profile'] not in selection_profiles():
        parser.error('environment %s uses a reference profile; this tool renders selection profiles' % args.environment)
    size = args.size or env['size']
    selection = with_groups(with_groups(for_environment(env), args.enable_group), args.disable_group, enabled=False)
    report['environment'] = {'id': env['id'], 'profile': env['profile'], 'domain': env['domain'], 'size': size, 'esignet_captcha': env['esignet']['captcha'],
                             'optional_groups': {name: group['enabled'] for name, group in selection['optional_groups'].items()}}
    if kept_names(selection, 'esignet'):
        if 'esignet' in layers:
            report['esignet'], lock = render_esignet(args.helm, args.cache, args.output, args.environment, selection)
        else:
            lock = esignet_inputs(args.environment, args.cache)['lock']
    else:
        lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    if 'external' in layers:
        report['external'] = render_external(args.helm, args.cache, args.output, args.environment, size, selection)
    if 'mosip' in layers:
        report['mosip'] = render_mosip(args.helm, args.cache, args.output, args.environment, lock, size, selection)
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    main()
