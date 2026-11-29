#!/usr/bin/env python3
"""Fail closed on mutable images, unchecked source consumers or eSignet references.

The report publishes paths and hashes, never manifest values. This is one required
group check, not a substitute for bootstrap/dependency/configuration-source closure.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from pin_manifest_images import operator_image_fields, operator_reference, canonical_digest

from render_reference_charts import documents
from build_kit_values import is_exclusion_json
from esignet_contract import scope, is_integration_json


def inspect(docs, lock):
    errors = []
    enabled = scope(lock)
    # Enabling the capability only admits references in its owned namespace and
    # the exact existing integration owners. Arbitrary workloads remain denied.
    integration_owners = {
        ('ConfigMap', 'global'): {None, 'default'},
        ('ConfigMap', 'config-server-share'): {None, 'config-server'},
        ('Deployment', 'config-server'): {None, 'config-server'},
        ('ConfigMap', 'kit-resident-config'): {None, 'config-server'},
        ('ConfigMap', 'artifactory-share'): {None, 'artifactory'},
        ('ConfigMap', 'onboarder-namespace-partner-onboarder'): {None, 'onboarder'},
        ('Deployment', 'landing-page'): {None, 'landing-page'},
        ('ConfigMap', 'landing-page'): {None, 'landing-page'},
    }
    allowed_reference = False
    images = {row['registry'] + '/' + row['repository'] + '@' + row['linux_amd64_digest']
              for row in lock['reference_image_manifests'] + lock['foundation_vendor_image_manifests']
              if row.get('status') == 'manifest_resolved' and row.get('linux_amd64_digest')}
    # Exact public commits are required, including a matching consumer kind.
    sources = {row['purpose']: row for row in lock['resolved_config_data_sources']}
    if 'esignet-schema:mosip_esignet' in sources:
        sources['schema:mosip_esignet'] = sources['esignet-schema:mosip_esignet']
    try:
        for owner, key, form in operator_image_fields(docs):
            if canonical_digest(operator_reference(owner, key, form)) not in images:
                errors.append({'path': '/operator-images', 'reason': 'Operator-selected image is not an exact locked digest'})
    except (ValueError, KeyError, TypeError):
        errors.append({'path': '/operator-images', 'reason': 'Explicit operator image configuration is incomplete'})

    def fail(path, reason):
        errors.append({'path': path, 'reason': reason})

    def walk(value, path):
        if isinstance(value, dict):
            for key, item in value.items():
                child = path + '/' + str(key)
                if 'esignet' in str(key).lower() and item not in [False, None, 'false', ''] and not allowed_reference:
                    fail(child, 'Unintended eSignet configuration key')
                if key in ['containers', 'initContainers', 'ephemeralContainers'] and isinstance(item, list):
                    for index, container in enumerate(item):
                        if not isinstance(container, dict):
                            fail(child, 'Invalid container entry')
                            continue
                        location = child + '/' + str(index)
                        image = container.get('image', '')
                        if canonical_digest(image) not in images:
                            fail(location + '/image', 'Image is not an exact locked Linux AMD64 digest locator')
                        env = {entry.get('name'): entry for entry in (container.get('env') or [])}
                        literal = lambda key: env.get(key, {}).get('value')
                        if re.search(r'(?:^|/)postgres-init(?::|@)', image):
                            name = literal('DB_SCRIPTS_DIR')
                            source = sources.get('schema:' + str(name))
                            verify_consumer(container, source, 'postgres-init', location)
                        if re.search(r'(?:^|/)masterdata-loader(?::|@)', image):
                            verify_consumer(container, sources.get('masterdata-loader'), 'masterdata-loader', location)
                        if re.search(r'(?:^|/)kernel-config-server(?::|@)', image):
                            source = sources['config-server']
                            if literal('SPRING_CLOUD_CONFIG_SERVER_COMPOSITE_1_DEFAULT_LABEL') != source['commit']:
                                fail(location, 'Configuration server default label is not the exact locked commit')
                            if literal('SPRING_CLOUD_CONFIG_SERVER_COMPOSITE_1_URI') != source['repository']:
                                fail(location, 'Configuration server repository differs from lock')
                            if literal('SPRING_CLOUD_CONFIG_SERVER_COMPOSITE_0_TYPE') != 'native' or literal('SPRING_CLOUD_CONFIG_SERVER_COMPOSITE_0_SEARCH_LOCATIONS') != 'file:/kit-resident-config':
                                fail(location, 'Resident exclusion is not scoped to the native overlay')
                            overlay = 'mosip.iam.base.url=\nmosip.iam.authorization_endpoint=\n'
                            if not any(d.get('kind') == 'ConfigMap' and d.get('metadata', {}).get('name') == 'kit-resident-config' and d.get('data') == {'resident-default.properties': overlay} for d in docs):
                                fail(location, 'Exact Resident-only configuration overlay is missing')
                            if not any(m.get('name') == 'kit-resident-config' and m.get('mountPath') == '/kit-resident-config' and m.get('readOnly') is True for m in container.get('volumeMounts', [])) or not any(v.get('name') == 'kit-resident-config' and v.get('configMap') == {'name': 'kit-resident-config'} for v in value.get('volumes', [])):
                                fail(location, 'Resident-only overlay is not mounted at its exact search location')
                            valid_config = is_integration_json(literal('SPRING_APPLICATION_JSON'), lock) if enabled else is_exclusion_json(literal('SPRING_APPLICATION_JSON'))
                            if not valid_config:
                                fail(location, 'Missing exact configuration-server exclusion overrides')
                walk(item, child)
        elif isinstance(value, list):
            for index, item in enumerate(value):
                walk(item, path + '/' + str(index))
        elif isinstance(value, str):
            if 'esignet' in value.lower() and not is_exclusion_json(value) and not allowed_reference:
                # A false value beside a string-valued environment-variable name
                # must not hide integration URLs, command bodies or HTML links.
                fail(path, 'Unclassified eSignet reference in effective resource')
            if re.search(r'\$\{?(?:domain_name|env_name|CLUSTER_ID)\b|\$WORKDIR\b', value):
                fail(path, 'Unexpanded deployment variable')

    def verify_consumer(container, source, mode, path):
        env = {entry.get('name'): entry.get('value') for entry in (container.get('env') or [])}
        if not source or env.get('KIT_SOURCE_COMMIT') != source['commit'] or env.get('KIT_SOURCE_REPOSITORY') != source['repository']:
            fail(path, 'Missing exact source repository/commit injection')
        launcher = Path(__file__).resolve().parents[1].joinpath('operations/locked_source_launcher.sh').read_text()
        if container.get('command') != ['/bin/sh', '-c'] or container.get('args') != [launcher, 'kit-locked-source', mode, '--execute-reviewed-bootstrap']:
            fail(path, 'Bootstrap command differs from exact Kit launcher and explicit execution mode')

    identities = set()
    for index, doc in enumerate(docs):
        if not isinstance(doc, dict):
            fail('/' + str(index), 'Manifest document is not an object')
            continue
        meta = doc.get('metadata') or {}
        allowed_reference = enabled and (meta.get('namespace') == 'esignet' or
                                        meta.get('namespace') in integration_owners.get((doc.get('kind'), meta.get('name')), set()))
        identity = (doc.get('apiVersion'), doc.get('kind'), meta.get('namespace'), meta.get('name'))
        if identity in identities:
            fail('/' + str(index), 'Duplicate resource identity')
        identities.add(identity)
        walk(doc, '/' + str(index))
    if not docs:
        fail('/', 'No effective resources supplied')
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    raw = args.manifest.read_bytes()
    lock_raw = args.lock.read_bytes()
    errors = inspect(documents(raw), json.loads(lock_raw))
    report = {'manifest_sha256': hashlib.sha256(raw).hexdigest(),
              'lock_sha256': hashlib.sha256(lock_raw).hexdigest(),
              'verifier_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'errors': errors, 'effective_manifest_checks_passed': not errors,
              'bootstrap_and_configuration_closure_checked': False,
              'deployment_group_accepted': False, 'source_values_published': False}
    args.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'effective_manifest_checks_passed': not errors, 'errors': len(errors), 'deployment_group_accepted': False}))
    if errors:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
