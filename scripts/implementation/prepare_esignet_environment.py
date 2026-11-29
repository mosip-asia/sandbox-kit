#!/usr/bin/env python3
"""Prepare an existing environment's private eSignet inputs without cloud calls.

Never edits baseline inputs, invents issued partner credentials or creates an
approval. Missing runtime inputs remain explicit blockers in the handoff.
"""
import argparse
import copy
import json
import os
from pathlib import Path
import secrets
import sys
import subprocess

from build_esignet_inputs import compile_esignet, write_private, sha, KIT
from build_mosip_inputs import compile_mosip
sys.path.insert(0, str(KIT/'scripts/operations'))
from esignet_operation import source_records, PHASES


def private_json(path):
    path = Path(path).absolute()
    if any(p.is_symlink() for p in (path, *path.parents)) or not path.is_file() or path.stat().st_mode & 0o077 or path.parent.stat().st_mode & 0o077:
        raise ValueError('An existing protected regular input and owner-only parent are required')
    return json.loads(path.read_bytes())


CAPTCHA_ENV = {'ESIGNET_CAPTCHA_SITE_KEY': 'esignet.captcha.site.key',
               'ESIGNET_CAPTCHA_SECRET_KEY': 'esignet.captcha.secret.key'}
CAPTCHA_TEST_KEYS = {'6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI',
                     '6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe'}


def merge_properties(retained, supplied=None, captcha_environment=None):
    """Snapshot supplied credentials before compilation; never rotate retained values.

    This checks input shape only. Google must issue and validate the pair/domain.
    With no environment source selected, existing preparation remains available
    for storage-only work with explicitly incomplete CAPTCHA inputs.
    """
    result = copy.deepcopy(retained)
    additions = dict(supplied or {})
    allowed = {'mosip.esignet.misp.key', *CAPTCHA_ENV.values()}
    if set(additions) - allowed or any(not isinstance(v, str) or not v.strip() for v in additions.values()):
        raise ValueError('Supply only actual eSignet partner/license and CAPTCHA properties')
    if captcha_environment is not None:
        values = {key: captcha_environment.get(name, '') for name, key in CAPTCHA_ENV.items()}
        if any(values.values()) and not all(values.values()):
            raise ValueError('Both eSignet CAPTCHA secrets must be configured together')
        for key, value in values.items():
            if value:
                if key in additions and additions[key] != value:
                    raise ValueError('Conflicting eSignet CAPTCHA input sources')
                additions[key] = value
    for key, value in additions.items():
        if key in result and result[key] != value:
            raise ValueError('Previously retained eSignet credentials require explicit rotation review')
        result[key] = value
    for key in CAPTCHA_ENV.values():
        if key in result and (not isinstance(result[key], str) or not result[key].strip()
                             or result[key] != result[key].strip() or any(c.isspace() for c in result[key])
                             or result[key].lower() in {'null', 'undefined', 'test', 'placeholder'}
                             or result[key] in CAPTCHA_TEST_KEYS):
            raise ValueError('Valid eSignet CAPTCHA input format required')
    if captcha_environment is not None and not set(CAPTCHA_ENV.values()).issubset(result):
        raise ValueError('Configure both eSignet CAPTCHA secrets or reuse the complete retained seed')
    return result


def same_release(retained, current):
    """True when two artifact locks differ only in the recorded hash of foundation_support.py."""
    source = 'scripts/operations/foundation_support.py'
    if isinstance(retained, dict) and isinstance(current, dict):
        if set(retained) != set(current):
            return False
        for key in retained:
            if retained[key] == current[key]:
                continue
            if key == source or (key == 'sha256' and retained.get('kit_path') == source == current.get('kit_path')):
                continue
            if not same_release(retained[key], current[key]):
                return False
        return True
    if isinstance(retained, list) and isinstance(current, list):
        return len(retained) == len(current) and all(same_release(a, b) for a, b in zip(retained, current))
    return retained == current


def prepare(input_root, baseline_path, output, cache, existing_seed=None, supplied=None, initialization=None,
            captcha_environment=None, retained_lock=None):
    root, output = Path(input_root), Path(output).absolute()
    baseline = private_json(baseline_path)
    external = private_json(root/'credentials/external.json')
    mosip = private_json(root/'credentials/mosip.json')
    configuration = private_json(root/'terraform-configuration.json')
    if ({k: v for k, v in baseline['configuration'].items() if k != 'capabilities'} !=
            {k: v for k, v in configuration.items() if k != 'capabilities'}):
        raise ValueError('Baseline MOSIP variables differ from the supplied existing environment configuration')
    if baseline.get('esignet') is not None and not existing_seed:
        raise ValueError('An existing capability requires its retained credential seed; never generate replacements')
    if output.exists() or any(p.is_symlink() for p in (output, *output.parents)) or output.parent.stat().st_mode & 0o077:
        raise ValueError('Use a fresh directory under a protected parent; prior inputs must not be overwritten')
    credentials = private_json(existing_seed) if existing_seed else {
        'redis_password': secrets.token_urlsafe(48), 'hsm_pin': ''.join(str(secrets.randbelow(10)) for _ in range(16)),
        'db_user_password': external['dbuser_password'], 'minio_root_user': mosip['minio_root_user'],
        'minio_root_password': mosip['minio_root_password'],
        'application_properties': {'mosip.ida.client.secret': external['keycloak_client_secrets']['mosip_ida_client_secret']}}
    if (credentials['db_user_password'] != external['dbuser_password'] or
            credentials['minio_root_user'] != mosip['minio_root_user'] or credentials['minio_root_password'] != mosip['minio_root_password'] or
            credentials['application_properties'].get('mosip.ida.client.secret') != external['keycloak_client_secrets']['mosip_ida_client_secret']):
        raise ValueError('Retained seed does not match the existing shared credentials')
    credentials['application_properties'] = merge_properties(credentials['application_properties'],
        private_json(supplied) if supplied else None,
        captcha_environment if configuration['profile'] == 'rdi-reference' else None)
    desired = copy.deepcopy(configuration)
    desired['capabilities'] = {'esignet': {'enabled': True}}
    config = {'environment': desired['environment_id'], 'domain': desired['environment_id']+'.'+desired['dns_suffix'],
              'profile': desired['profile'], 'cluster_id': None, 'workload_values': {}, 'offline_fixture': False,
              'capabilities': desired['capabilities']}
    esignet_config = copy.deepcopy(config)
    handoff = private_json(initialization) if initialization else None
    if handoff and 'misp' in handoff:
        from esignet_misp import validate_handoff
        validate_handoff(handoff['misp'])
        esignet_config['licensing_sha256'] = sha((json.dumps(handoff, indent=2)+'\n').encode())
    supplement = json.loads((KIT/'terraform/esignet-lock.json').read_bytes())
    base_raw = (KIT/'upstream-lock.json').read_bytes()
    if sha(base_raw) != supplement['baseline_lock_sha256']: raise ValueError('Review the changed baseline lock first')
    selection_profile = configuration['profile'] != 'rdi-reference'
    if selection_profile:
        from kit_environments import environment as declared_environment
        from profile_selection import for_environment
        from profile_esignet_inputs import compile_profile_esignet
        from profile_mosip_inputs import compile_profile_mosip
        declared = declared_environment(configuration['environment_id'])
        selected = for_environment(declared)
        result = compile_profile_esignet(esignet_config, credentials, json.loads(base_raw), supplement,
                                         Path(cache), declared['esignet']['captcha'], preparation=True)
    else:
        result = compile_esignet(esignet_config, credentials, json.loads(base_raw), supplement, Path(cache), preparation=True)
    if retained_lock:
        deployed = private_json(retained_lock)
        if not same_release(deployed, result['lock']):
            raise ValueError('Retained artifact lock differs from the current release beyond reviewed source-hash metadata')
        result['lock'] = deployed
    main_inputs = (compile_profile_mosip(config, mosip, Path(cache), result['lock'], selected, declared['size'])
                   if selection_profile else compile_mosip(config, mosip, Path(cache), result['lock']))
    output.mkdir(mode=0o700)
    credential_record = write_private(output/'credentials.json', credentials)
    lock = write_private(output/'extended-lock.json', result['lock'])
    retained = write_private(output/'retained.json', result['retained'])
    inputs = {name: write_private(output/(name+'.json'), value) for name, value in result['inputs'].items()}
    app_dir = output/'mosip'; app_dir.mkdir(mode=0o700)
    app_records = {name: write_private(app_dir/(name+'.json'), value) for name, value in main_inputs.items()}
    artifact = {'stage': 'storage', 'chart_paths': {r['release']: str((Path(cache)/r['cache_filename']).resolve()) for r in supplement['charts']},
                'inputs': inputs, 'retained': retained, 'lock_path': lock['path'],
                'postrenderer_path': str(KIT/'scripts/operations/pin_manifest_images.py'), 'storage_class': 'nfs-csi', 'initialization': None}
    if initialization:
        if (handoff.get('status'), handoff.get('environment'), handoff.get('database'), handoff.get('backend'), handoff.get('iam_verified'), handoff.get('lock_sha256')) != (
                'verified', configuration['environment_id'], 'mosip_esignet', 'ida', True, lock['sha256']):
            raise ValueError('Collected database/IAM handoff does not match this environment and artifact lock')
        artifact['initialization'] = write_private(output/'initialization-handoff.json', handoff)
    initializers = {phase: {'chart_path': artifact['chart_paths'][release], 'input': inputs[release],
                          'lock_path': lock['path'], 'postrenderer_path': artifact['postrenderer_path']}
                    for phase, release in [('database', 'postgres-init-esignet'), ('partner', 'esignet-partner-onboarder')]}
    candidates = {}
    for phase in PHASES:
        variables = copy.deepcopy(baseline)
        variables['configuration'] = desired
        variables['esignet'] = copy.deepcopy(artifact)
        variables['esignet_initializers'] = {k: v for k, v in initializers.items()
                                           if k == 'database' and phase not in ('storage', 'integration') or k == 'partner' and phase in ('partner', 'licensing', 'services', 'verify')}
        if phase in ('bootstrap', 'partner', 'licensing'): variables['esignet']['stage'] = 'bootstrap'
        if phase in ('services', 'verify'): variables['esignet']['stage'] = 'services'
        # The reference prepares storage before any integration. A selection environment integrates first, so its
        # storage candidate keeps the integrated shape and the storage plan stays create-only.
        if phase != 'storage' or selection_profile:
            application = variables['selection' if selection_profile else 'applications']
            # Every release's post-render lock argument comes from this one path in the selection module, so a selection
            # environment keeps the path its applications were deployed with; only the two owners below get new inputs.
            if not (selection_profile and application.get('integration_lock_path')):
                application['integration_lock_path'] = lock['path']
            # Only the two integration owners get new inputs/lock arguments.
            for name in ('config-server', 'artifactory'):
                application['inputs'][name] = app_records[name]
        candidates[phase] = write_private(output/(phase+'.candidate.tfvars.json'), variables)
    pending = [key for key in result['retained']['pending_properties'] if key != 'mosip.esignet.misp.key' or not (handoff and handoff.get('misp'))]
    missing = [*pending, 'fresh live environment/state-lineage/ownership inspection',
               'authenticated runtime kubeconfigs and cluster identities', 'fresh saved Linux plans and execution review',
               'database/IAM verification handoff', 'reviewed pod budgets including Istio and placement',
               'eSignet DNS/TLS/support-host route verification', 'source-derived partner freshness and semantic contracts']
    sources = source_records(configuration['environment_id'])
    def record(path, private=True):
        path = Path(path).absolute()
        return {'path': str(path), 'sha256': sha(path.read_bytes()), 'private': private}
    source_paths = {r['path'] for r in sources}
    private_paths = sorted({r['path'] for r in [credential_record, lock, retained, *inputs.values(), *app_records.values()]})
    if artifact['initialization']: private_paths.append(artifact['initialization']['path'])
    bound = sources + [record(p) for p in private_paths if p not in source_paths]
    main_credentials = record(root/'credentials/main.json')
    bound.append(main_credentials)
    templates = {}
    for phase, candidate in candidates.items():
        spec = {'name': 'esignet', 'phase': phase, 'lock': lock,
                'schema_contract': record(KIT/'terraform/upstream/infra-esignet/schema-contract.json', False),
                'iam_contract': record(KIT/'terraform/upstream/infra-esignet/iam-contract.json', False),
                'main_credentials': {k: main_credentials[k] for k in ('path', 'sha256')}}
        if phase in initializers: spec['initializer_input'] = initializers[phase]['input']
        if phase in ('licensing', 'services', 'verify'): spec['initializer_input'] = initializers['partner']['input']
        if artifact['initialization']: spec['initialization_handoff'] = artifact['initialization']
        stage = {'approved': False, 'capacity_apply_allowed': False, 'capability': spec,
                 'tfvars_path': candidate['path'], 'tfvars_sha256': candidate['sha256'],
                 'bound_files': [*bound, dict(candidate, private=True)]}
        templates[phase] = write_private(output/(phase+'.candidate-stage.json'), {'environment': configuration['environment_id'],
            'kit_revision': subprocess.check_output(['git', '-C', str(KIT), 'rev-parse', 'HEAD'], text=True).strip(), 'stages': {'mosip': stage}})
    report = {'schema_version': 1, 'environment': configuration['environment_id'], 'profile': configuration['profile'],
              'phase_order': list(PHASES), 'candidates': candidates, 'credentials': credential_record,
              'stage_templates': templates, 'source_records': sources, 'baseline': {'path': str(Path(baseline_path).absolute()), 'sha256': sha(Path(baseline_path).read_bytes())},
              'bootstrap_inputs_complete': result['retained']['bootstrap_ready'],
              'services_inputs_complete': result['retained']['bootstrap_ready'] and bool(handoff and handoff.get('misp')), 'captcha_policy': result.get('captcha_policy', 'required'), 'missing_before_execution': missing,
              'runtime_accepted': False, 'approved': False, 'cloud_calls': False, 'additional_vms': 0,
              'note': 'Candidate tfvars retain baseline runtime paths. Refresh and bind runtime handoffs and plans after resume; never apply candidates directly.'}
    write_private(output/'preparation.json', report)
    return {'environment': configuration['environment_id'], 'prepared_phases': list(PHASES),
            'bootstrap_inputs_complete': report['bootstrap_inputs_complete'],
            'services_inputs_complete': report['services_inputs_complete'], 'captcha_policy': report['captcha_policy'], 'missing_before_execution': missing,
            'additional_vms': 0, 'approved': False, 'cloud_calls': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('input-root', 'baseline-tfvars', 'output', 'cache'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--retained-seed', type=Path)
    parser.add_argument('--supplied-properties', type=Path)
    parser.add_argument('--initialization-handoff', type=Path)
    parser.add_argument('--captcha-from-environment', action='store_true',
                        help='Snapshot the named CAPTCHA secrets before review; require a complete pair or retained seed')
    args = parser.parse_args()
    print(json.dumps(prepare(args.input_root, args.baseline_tfvars, args.output, args.cache,
                             args.retained_seed, args.supplied_properties, args.initialization_handoff,
                             os.environ if args.captcha_from_environment else None), indent=2))


if __name__ == '__main__': main()
