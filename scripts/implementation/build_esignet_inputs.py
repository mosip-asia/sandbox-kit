#!/usr/bin/env python3
"""Compile the optional IDA-backed eSignet stack without changing cloud resources.

The baseline lock is never rewritten. The returned extended lock and private
inputs require a fresh review. Initializers are separate from steady-state Helm
owners and must run through the receipt-protected bootstrap path.
"""
import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile

from collect_upstream_charts import INFRA, archive_inventory, yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from esignet_contract import capability

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-esignet'
SERVICES = ('esignet-redis', 'softhsm-esignet', 'artifactory-1202', 'esignet', 'oidc-ui')
INITIALIZERS = ('postgres-init-esignet', 'esignet-keycloak-init', 'esignet-partner-onboarder')
SCHEMA_COMMIT = '4a1055b70c9c1c0ec764b92c9a02d38778d5f509'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def sources(supplement):
    raw = (SOURCE / 'source-manifest.json').read_bytes()
    manifest = json.loads(raw)
    if manifest['commit'] != INFRA or sha(raw) != supplement['source_manifest_sha256']:
        raise ValueError('eSignet source manifest differs from the selected Infra revision')
    files = {}
    for name, digest in manifest['files_sha256'].items():
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('Unsafe eSignet source path')
        raw = (SOURCE / name).read_bytes()
        if sha(raw) != digest:
            raise ValueError('eSignet source bytes changed')
        files[name] = raw
    if set(supplement.get('derived_contracts_sha256', {})) != {'schema-contract.json', 'iam-contract.json', 'onboarder-contract.json'}:
        raise ValueError('All independent eSignet semantic contracts must be locked')
    for name, digest in supplement['derived_contracts_sha256'].items():
        if name not in ('schema-contract.json', 'iam-contract.json', 'onboarder-contract.json') or sha((SOURCE / name).read_bytes()) != digest:
            raise ValueError('Derived eSignet semantic contract changed after review')
    return files


def packages(supplement, cache):
    rows = {r['release']: r for r in supplement['charts']}
    if len(rows) != len(supplement['charts']) or set(rows) != set(SERVICES + INITIALIZERS):
        raise ValueError('Exact eSignet chart selection required')
    for row in rows.values():
        if row['cache_filename'] != row['sha256'] + '.tgz' or not re.fullmatch('[0-9a-f]{64}', row['sha256']):
            raise ValueError('Content-addressed chart required')
        raw = (cache / row['cache_filename']).read_bytes()
        if row['status'] != 'package_verified' or sha(raw) != row['sha256'] or archive_inventory(raw) != row['inventory']:
            raise ValueError('eSignet chart package differs from its reviewed lock')
    return rows


def extended_lock(base, supplement, config, image_records):
    if base['esignet'] != {'deployment': False, 'integration': False}:
        raise ValueError('Extend the unchanged eSignet-excluded baseline only')
    if supplement['infra_commit'] != INFRA or config['profile'] not in ('rdi-reference', 'hackathon'):
        raise ValueError('Unsupported source or profile')
    lock = copy.deepcopy(base)
    lock['profile'] = config['profile']
    lock['esignet'] = {'deployment': True, 'integration': True, 'backend': 'ida', 'domain': config['domain']}
    for row in supplement['charts']:
        # A separate use keeps shared byte-identical packages deduplicated.
        charts = [c for c in lock['charts'] if c['sha256'] == row['sha256']]
        if not charts:
            charts = [{k: v for k, v in row.items() if k not in ('release', 'index_sha256')}]
            charts[0]['uses'] = []
            charts[0]['index_digest_sha256'] = row['sha256']
            lock['charts'].append(charts[0])
        charts[0]['uses'].append({'layer': 'esignet', 'release': row['release'],
                                 'source_path': 'Helmsman/dsf/mosip-platform-java21/esignet-dsf.yaml'})
    lock['resolved_config_data_sources'].append({'purpose': 'esignet-schema:mosip_esignet', 'status': 'resolved',
        'repository': 'https://github.com/mosip/esignet', 'commit': SCHEMA_COMMIT,
        'consumer': 'postgres-init', 'source_ref': 'v1.4.1'})
    # Resolve the actual rendered image set with the existing anonymous resolver.
    # Unknown images stay denied by the existing image postrenderer.
    existing = {r['image']: r for r in lock['reference_image_manifests']}
    for row in image_records:
        if row.get('status') != 'manifest_resolved' or not re.fullmatch(r'sha256:[0-9a-f]{64}', row.get('linux_amd64_digest', '')):
            raise ValueError('Every added image must have a resolved Linux AMD64 digest')
        if row['image'] in existing and any(existing[row['image']].get(k) != row.get(k)
                                           for k in ['registry', 'repository', 'linux_amd64_digest']):
            raise ValueError('An eSignet image would change a baseline image pin')
        if row['image'] not in existing:
            lock['reference_image_manifests'].append(row)
            existing[row['image']] = row
    return lock


def compile_esignet(config, credentials, base, supplement, cache, image_records=(), preparation=False, bootstrap=False):
    if config['profile'] not in ('rdi-reference', 'hackathon'):
        raise ValueError('Only the existing two profiles support eSignet')
    if not capability(config):
        return {'enabled': False, 'inputs': {}, 'retained': {}, 'lock': base}
    if (not re.fullmatch(r'[a-z][a-z0-9-]{1,39}', config['environment']) or
            not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', config['domain']) or len(config['domain']) > 253):
        raise ValueError('Explicit environment identity and DNS domain required')
    required = {'redis_password', 'hsm_pin', 'application_properties', 'db_user_password',
                'minio_root_user', 'minio_root_password'}
    if set(credentials) != required or not isinstance(credentials['application_properties'], dict):
        raise ValueError('Retained credentials and reviewed eSignet application properties required')
    for key in ['redis_password', 'db_user_password', 'minio_root_password']:
        if not isinstance(credentials[key], str) or len(credentials[key]) < 32:
            raise ValueError('Strong retained eSignet/shared credentials required')
    if not isinstance(credentials['minio_root_user'], str) or not credentials['minio_root_user']:
        raise ValueError('Existing S3 user required')
    if not isinstance(credentials['hsm_pin'], str) or not re.fullmatch('[0-9]{8,32}', credentials['hsm_pin']):
        raise ValueError('An explicit retained SoftHSM PIN is required')
    properties = copy.deepcopy(credentials['application_properties'])
    required_properties = {'mosip.esignet.misp.key', 'mosip.ida.client.secret',
                           'esignet.captcha.site.key', 'esignet.captcha.secret.key'}
    startup_properties = required_properties - {'mosip.esignet.misp.key'}
    needed = startup_properties if bootstrap else required_properties
    if (not preparation and not needed.issubset(properties)) or any(not isinstance(v, str) or not v for v in properties.values()):
        raise ValueError('Existing IDA partner credentials and captcha configuration required')
    pending = sorted(required_properties - set(properties))
    fixed = {'mosip.esignet.integration.authenticator': 'IdaAuthenticatorImpl',
             'mosip.esignet.captcha.required': 'send-otp,pwd',
             'spring.cache.type': 'redis', 'spring.redis.host': 'esignet-redis-master.esignet',
             'spring.redis.port': '6379', 'spring.redis.password': credentials['redis_password'],
             'softhsm.kernel.pin': credentials['hsm_pin'], 'softhsm-security-pin': credentials['hsm_pin'],
             'db.dbuser.password': credentials['db_user_password'],
             'mosip.esignet.ui.signup.config': "{'signup.banner': false}",
             'mosip.esignet.ui.forgot-password.config': "{'forgot-password': false}"}
    if set(properties).intersection(fixed):
        raise ValueError('Do not override Kit-owned backend, cache, signing or signup settings')
    properties.update(fixed)
    if not image_records:
        image_records = supplement.get('images', [])
    files = sources(supplement)
    rows = packages(supplement, cache)
    apps = yaml(files['Helmsman/dsf/mosip-platform-java21/esignet-dsf.yaml'])['apps']
    output = {}
    for release in SERVICES + INITIALIZERS:
        source_release = {'esignet-redis': 'redis', 'esignet-partner-onboarder': 'esignet-resident-oidc-partner-onboarder'}.get(release, release)
        reference = apps[source_release]
        row = rows[release]
        if str(reference['version']) != row['version']:
            raise ValueError('eSignet chart version differs from the pinned DSF')
        with tarfile.open(cache / row['cache_filename']) as archive:
            defaults = yaml(archive.extractfile(row['chart'] + '/values.yaml').read())
        values = yaml(files[reference['valuesFile'].replace('$WORKDIR/', 'Helmsman/')]) if reference.get('valuesFile') else {}
        sets = copy.deepcopy(reference.get('set', {}))
        sets = {k: v.replace('${domain_name}', config['domain']) if isinstance(v, str) else v for k, v in sets.items()}
        if release == 'esignet-redis':
            values.update(architecture='standalone', fullnameOverride='esignet-redis',
                          auth={'enabled': True, 'existingSecret': 'kit-esignet-credentials', 'existingSecretPasswordKey': 'redis-password'},
                          master={'persistence': {'enabled': False}, 'resources': {'requests': {'cpu': '100m', 'memory': '128Mi'}, 'limits': {'cpu': '500m', 'memory': '512Mi'}}})
        elif release == 'softhsm-esignet':
            values.update(fullnameOverride='softhsm-esignet', securityPIN=base64.b64encode(credentials['hsm_pin'].encode()).decode(),
                          persistence={'enabled': True, 'existingClaim': 'kit-esignet-signing', 'mountDir': '/softhsm'})
        elif release == 'esignet':
            values.update(extraEnvVarsCM=['global', 'config-server-share', 'artifactory-1202-share', 'softhsm-esignet-share'],
                          extraEnvVarsSecret='kit-esignet-application', enable_insecure=False, rbac={'create': False})
            # Terraform owns the exact hostname route; native API VS is wildcard.
            values['istio'] = {'enabled': False}
            values['extraEnvVars'] = [{'name': 'MOSIP_ESIGNET_MISP_KEY', 'valueFrom': {'secretKeyRef': {
                'name': 'esignet-misp-onboarder-key', 'key': 'mosip-esignet-misp-key'}}},
                {'name': 'SOFTHSM_ESIGNET_SECURITY_PIN', 'valueFrom': {'secretKeyRef': {
                    'name': 'softhsm-esignet', 'key': 'security-pin'}}},
                # The pinned eSignet config otherwise uses an unset
                # ${mosip.hostname} and a route absent from this lab.
                {'name': 'MOSIP_KERNEL_KEYMANAGER_SERVICE_VALIDATE_URL',
                 'value': 'http://keymanager.keymanager/v1/keymanager/validate'},
                # Some Spring Config versions prioritize the remote template
                # over the local override. Its only use is the validate URL.
                {'name': 'MOSIP_HOSTNAME', 'value': 'api-internal.' + config['domain'] + '/v1'}]
            if config.get('licensing_sha256'):
                if not re.fullmatch('[0-9a-f]{64}', config['licensing_sha256']):
                    raise ValueError('A verified licence handoff digest is required')
                values.setdefault('podAnnotations', {})['sandbox-kit/licensing-sha256'] = config['licensing_sha256']
            sets = {}
        elif release == 'oidc-ui':
            values.update(extraEnvVarsCM=['global', 'config-server-share', 'artifactory-1202-share', 'softhsm-esignet-share', 'oidc-ui'],
                          enable_insecure=False, istio={'enabled': False}, rbac={'create': False})
            # The older eSignet artifact image lacks the UI image bundle.
            # The reference Main artifact service contains all UI bundles.
            values['extraEnvVars'] = [{'name': 'artifactory_url_env', 'value': 'http://artifactory.artifactory'}]
            cm = copy.deepcopy(defaults['oidc_ui'])
            cm['configmaps']['oidc-ui'].update(REACT_APP_SBI_DOMAIN_URI='https://esignet.' + config['domain'],
                                             # This is a path segment, not the public origin.
                                             OIDC_UI_PUBLIC_URL='',
                                             SIGN_IN_WITH_ESIGNET_PLUGIN_URL='http://artifactory-1202.esignet/artifactory/libs-release-local/mosip-plugins/sign-in-with-esignet.zip')
            values['oidc_ui'] = cm
            sets = {}
        elif release == 'postgres-init-esignet':
            values['databases'] = {name: {'enabled': False} for name in defaults['databases']}
            values['databases']['mosip_esignet'] = dict(defaults['databases']['mosip_esignet'],
                enabled=True, host='postgres.' + config['domain'], port=5433, branch=SCHEMA_COMMIT)
            values['dbUserPasswords'] = {'dbuserPassword': credentials['db_user_password']}
            sets = {}
        elif release == 'esignet-keycloak-init':
            # Do not replay the full shared IAM realm initializer. Its eSignet
            # clients must be independently provisioned and verified first.
            # Keep this reference input for audit, never steady-state ownership.
            sets = {k: v for k, v in sets.items() if not k.startswith('clientSecrets[')}
        elif release == 'esignet-partner-onboarder':
            # The native hook disables namespace injection for this one-shot
            # Job. Keep service injection enabled and scope that behavior here.
            values.setdefault('commonAnnotations', {})['sidecar.istio.io/inject'] = 'false'
            values['onboarding'] = copy.deepcopy(defaults['onboarding'])
            for module in values['onboarding']['modules']:
                module['enabled'] = module['name'] == 'esignet'
            for key in ('s3-host', 's3-region', 's3-bucket-name'):
                values['onboarding']['configmaps']['s3'][key] = sets['onboarding.configmaps.s3.'+key]
            values['onboarding']['configmaps']['s3']['s3-user-key'] = credentials['minio_root_user']
            # The retained namespace copy already owns s3. The native Job's
            # extraEnvVarsSecret consumes it; Helm must not adopt/overwrite it.
            values['onboarding']['secrets'] = {}
            sets = {}
        for key, value in config.get('workload_values', {}).get(release, {}).items():
            if not re.fullmatch(r'(resources\.(requests|limits)\.(cpu|memory)|startupProbe\.(initialDelaySeconds|periodSeconds|timeoutSeconds|failureThreshold))', key):
                raise ValueError('Unsupported eSignet workload override')
            sets[key] = value
        if re.search(r'\$(?:\{|[A-Z])', json.dumps({'values': values, 'sets': sets})):
            raise ValueError('Unexpanded eSignet reference variable')
        output[release] = {'values': values, 'sets': sets}
    lock = extended_lock(base, supplement, config, image_records)
    retained = {'services_ready': not pending, 'bootstrap_ready': startup_properties.issubset(credentials['application_properties']),
                'misp': {'mosip-esignet-misp-key': credentials['application_properties'].get('mosip.esignet.misp.key', '')}, 'pending_properties': pending,
                'credentials': {'redis-password': credentials['redis_password'], 'security-pin': credentials['hsm_pin']},
                'application': {'SPRING_APPLICATION_JSON': json.dumps(properties, sort_keys=True)}}
    return {'enabled': True, 'inputs': output, 'retained': retained, 'lock': lock}


def write_private(path, value):
    with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        stream.write(json.dumps(value, indent=2) + '\n')
    return {'path': str(path.resolve()), 'sha256': sha(path.read_bytes())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['configuration', 'credentials', 'cache', 'output']:
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--images', type=Path, help='Output of the existing public image resolver')
    parser.add_argument('--storage-class', default='nfs-csi', help='Existing Main storage class; no cloud disk or VM is provisioned')
    parser.add_argument('--bootstrap', action='store_true', help='Allow an unissued MISP key; actual CAPTCHA and IDA inputs are still required')
    args = parser.parse_args()
    if args.credentials.is_symlink() or args.credentials.stat().st_mode & 0o077:
        raise ValueError('Credentials must be an owner-only regular file')
    base_raw = (KIT / 'upstream-lock.json').read_bytes()
    supplement = json.loads((KIT / 'terraform/esignet-lock.json').read_bytes())
    if sha(base_raw) != supplement['baseline_lock_sha256']:
        raise ValueError('Baseline lock changed; explicitly refresh and review the supplement')
    images = json.loads(args.images.read_bytes())['images'] if args.images else []
    result = compile_esignet(json.loads(args.configuration.read_bytes()), json.loads(args.credentials.read_bytes()),
                             json.loads(base_raw), supplement, args.cache, images, bootstrap=args.bootstrap)
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.output.is_symlink() or args.output.stat().st_mode & 0o077:
        raise ValueError('Private eSignet output directory required')
    records = {name: write_private(args.output / (name + '.json'), content) for name, content in result['inputs'].items()}
    records['retained'] = write_private(args.output / 'retained.json', result['retained'])
    records['lock'] = write_private(args.output / 'extended-lock.json', result['lock'])
    if result['enabled']:
        if not re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}', args.storage_class):
            raise ValueError('Explicit existing storage-class name required')
        chart_rows = {r['release']: r for r in supplement['charts']}
        write_private(args.output / 'artifact-handoff.json', {
            'stage': 'storage', 'chart_paths': {name: str((args.cache / chart_rows[name]['cache_filename']).resolve()) for name in result['inputs']},
            'inputs': {name: records[name] for name in result['inputs']}, 'retained': records['retained'],
            'lock_path': records['lock']['path'], 'postrenderer_path': str(KIT / 'scripts/operations/pin_manifest_images.py'),
            'storage_class': args.storage_class, 'initialization': None})
    write_private(args.output / 'bundle.json', {'inputs': records, 'enabled': result['enabled'],
                                               'required_hosts': ['esignet.' + result['lock']['esignet']['domain']] if result['enabled'] else [],
                                               'runtime_accepted': False, 'additional_vms': 0})
    print(json.dumps({'enabled': result['enabled'], 'compiled_inputs': len(result['inputs']),
                      'additional_vms': 0, 'runtime_accepted': False}))


if __name__ == '__main__':
    main()
