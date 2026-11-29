#!/usr/bin/env python3
"""Offline verification of compiled Kit input renders and negative fixtures."""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import sys

from render_reference_charts import documents
from verify_effective_manifests import inspect
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from pin_manifest_images import pin_images, prepare_bootstrap
from esignet_contract import assert_configuration, integration_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'render-audit', 'kit-configuration', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    lock = json.loads(args.lock.read_bytes())
    audit = json.loads(args.render_audit.read_bytes())
    config = json.loads(args.kit_configuration.read_bytes())
    esignet = assert_configuration(config, lock)
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    assert audit['kit_configuration_sha256'] == sha(args.kit_configuration.read_bytes())
    results, assertions = [], []
    for release in audit['results']:
        raw = Path(release['private_manifest_path']).read_bytes()
        assert sha(raw) == release['manifest_sha256']
        docs = documents(raw)
        count = pin_images(docs, lock)
        launcher = Path(__file__).resolve().parents[1].joinpath('operations/locked_source_launcher.sh').read_text()
        bootstraps = prepare_bootstrap(docs, lock, launcher)
        output = Path(release['private_manifest_path']).with_suffix('.locked.yaml')
        output.write_text('\n---\n'.join(json.dumps(doc, sort_keys=True) for doc in docs) + '\n')
        output.chmod(0o600)
        errors = inspect(docs, lock)
        results.append({'group': release['layer'], 'release': release['release'], 'containers_pinned': count,
                        'bootstrap_commands_injected': bootstraps,
                        'private_path': str(output.resolve()), 'sha256': sha(output.read_bytes()),
                        'errors': errors, 'passed_manifest_subset': not errors})
        if release['release'] == 'config-server':
            deployment = next(doc for doc in docs if doc['kind'] == 'Deployment')
            container = deployment['spec']['template']['spec']['containers'][0]
            expected = config['workload_values']['config-server']
            for key, value in expected.items():
                current = container
                for part in key.split('.'):
                    current = current[part]
                assertions.append({'check': 'config_server_workload_path:' + key,
                                   'pass': str(current) == str(value)})
            env = {entry['name']: entry.get('value') for entry in container['env']}
            source = next(row for row in lock['resolved_config_data_sources'] if row['purpose'] == 'config-server')
            assertions.append({'check': 'config_server_exact_commit_label',
                               'pass': env['SPRING_CLOUD_CONFIG_SERVER_COMPOSITE_1_DEFAULT_LABEL'] == source['commit']})
            assertions.append({'check': 'config_server_esignet_env_absent',
                               'pass': esignet or all('esignet' not in entry['name'].lower() for entry in container['env'])})
            from build_kit_values import exclusion_json
            assertions.append({'check': 'config_server_explicit_exclusion_map',
                               'pass': env.get('SPRING_APPLICATION_JSON') == (integration_json(config['domain']) if esignet else exclusion_json(config['domain']))})
            overrides = json.loads(env['SPRING_APPLICATION_JSON'])['spring']['cloud']['config']['server']['overrides']
            assertions.append({'check': 'shared_core_iam_properties_not_globally_overridden',
                               'pass': '[mosip.iam.base.url]' not in overrides and '[mosip.iam.authorization_endpoint]' not in overrides})
            shared = next(doc['data'] for doc in docs if doc['kind'] == 'ConfigMap' and doc['metadata']['name'] == 'config-server-share')
            assertions.append({'check': 'shared_config_label_preserved_with_native_overlay',
                               'pass': shared['spring_config_label_env'] == source['commit'] and
                               all(source['commit'] in shared[key] for key in ['cache_config_url_env', 'hub_config_file_url_env', 'consolidator_config_file_url_env'])})
            damaged = copy.deepcopy(docs)
            target = next(doc for doc in damaged if doc['kind'] == 'Deployment')
            target['spec']['template']['spec']['volumes'] = []
            assertions.append({'check': 'missing_resident_overlay_mount_denied',
                               'pass': bool(inspect(damaged, lock))})
        if release['release'] == 'landing-page':
            html = next(doc['data']['index.html'] for doc in docs if doc['kind'] == 'ConfigMap' and 'index.html' in doc.get('data', {}))
            assertions.append({'check': 'landing_card_follows_capability', 'pass': ('esignet' in html.lower()) == esignet})
    assertions.append({'check': 'core_ida_deployments_retained',
                       'pass': any(row['group'] == 'mosip' and row['release'].startswith('ida-') for row in results)})
    fixtures = []
    image = next(row for row in lock['reference_image_manifests']
                 if 'postgres-init' not in row['image'] and 'masterdata' not in row['image'])
    pinned = image['registry'] + '/' + image['repository'] + '@' + image['linux_amd64_digest']
    base = {'apiVersion': 'v1', 'kind': 'Pod', 'metadata': {'name': 'fixture'},
            'spec': {'containers': [{'name': 'x', 'image': pinned}]}}
    for name, doc, expected in [
        ('exact_image', base, True),
        ('floating_image', dict(base, spec={'containers': [{'name': 'x', 'image': 'nginx:latest'}]}), False),
        ('esignet_env_name', dict(base, spec={'containers': [{'name': 'x', 'image': pinned,
                  'env': [{'name': 'MOSIP_ESIGNET_URL', 'value': 'false'}]}]}), False),
        ('esignet_html', dict(base, data={'index.html': '<a href="https://esignet.fixture.invalid">Login</a>'}), False),
        ('unexpanded_domain', dict(base, data={'host': '${domain_name}'}), False),
    ]:
        actual = not inspect([doc], lock)
        fixtures.append({'name': name, 'pass': actual == expected, 'expected_acceptance': expected, 'actual_acceptance': actual})
    unknown = copy.deepcopy(base)
    unknown['spec']['containers'][0]['image'] = 'unknown.invalid/unlocked:latest'
    try:
        pin_images([unknown], lock)
        denied = False
    except ValueError:
        denied = True
    fixtures.append({'name': 'postrenderer_unknown_image_denied', 'pass': denied})
    report = {'results': results, 'assertions': assertions, 'fixtures': fixtures, 'releases': len(results),
              'containers_pinned': sum(row['containers_pinned'] for row in results),
              'releases_passing_manifest_subset': sum(row['passed_manifest_subset'] for row in results),
              'error_reasons': dict(Counter(error['reason'] for row in results for error in row['errors'])),
              'offline_fixture': config['offline_fixture'], 'configuration_repository_overlay_verified': False,
              'deployment_groups_enabled': [], 'checker_sha256': sha(Path(__file__).read_bytes()),
              'inputs': {name: sha(getattr(args, name).read_bytes()) for name in ['lock', 'render_audit', 'kit_configuration']},
              'manifest_verifier_sha256': sha(Path(__file__).with_name('verify_effective_manifests.py').read_bytes()),
              'image_postrenderer_sha256': sha(Path(__file__).resolve().parents[1].joinpath('operations/pin_manifest_images.py').read_bytes())}
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    passed = all(row['pass'] for row in assertions + fixtures)
    print(json.dumps({'assertions_and_fixtures_passed': passed, 'releases': len(results),
                      'passing_manifest_subset': report['releases_passing_manifest_subset'],
                      'containers_pinned': report['containers_pinned'], 'error_reasons': report['error_reasons']}))
    if not passed or report['releases_passing_manifest_subset'] != len(results):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
