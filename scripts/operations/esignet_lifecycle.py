"""Optional capability plan guards and semantic collectors. No automatic cloud actions."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

INTEGRATION_TARGETS = {
    'module.applications[0].module.' + name + '.helm_release.application'
    for name in ('config_server', 'artifactory')
}
KIT = Path(__file__).resolve().parents[2]
SELECTED_PLAN = KIT / 'terraform/profiles/hackathon/tiers.otp.json'
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import operation_scope, reference_identity

REFERENCE_ID = reference_identity()['id']  # default for callers that do not name an environment


def selection_environment(environment):
    return operation_scope(environment)['profile'] != 'rdi-reference'


def selected_integration_targets():
    plan = json.loads(SELECTED_PLAN.read_bytes())
    if not {'artifactory', 'config-server'} <= set(plan['tiers']['01']):
        raise ValueError('Selected eSignet integration producers moved from the reviewed first tier')
    return sorted('module.selection_applications[0].module.tier_01["' + name + '"].helm_release.application'
                  for name in ('artifactory', 'config-server'))


def selected_artifact_copy_targets():
    plan = json.loads(SELECTED_PLAN.read_bytes())
    copies = plan['copies']['shared']
    keys = [key for key, row in copies.items()
            if (row.get('kind'), row.get('name'), row.get('source')) == ('ConfigMap', 'artifactory-share', 'artifactory')]
    if not keys:
        raise ValueError('Selected eSignet integration needs an artifactory copy')
    return sorted('module.selection_applications[0].module.shared_copies.kubernetes_config_map_v1.target["' + key + '"]'
                  for key in keys)
WRAPPER_KEY = 'esignet_wrapper_url_env'
WRAPPER_URL = 'http://artifactory.artifactory:80/artifactory/libs-release-local/esignet/esignet-wrapper.zip'


def artifact_copy_targets(group):
    """Derive exact existing copy owners from the source-bound native selection."""
    if group not in ('common_copies', 'resident_copies'):
        raise ValueError('Unknown artifact copy group')
    source = Path(__file__).resolve().parents[2]/'terraform/modules/mosip-applications/main.tf'
    section = source.read_text().split('module "'+group+'" {', 1)[1].split('\nmodule "', 1)[0]
    match = re.search(r'copies = jsondecode\(<<-JSON\n(.*?)\nJSON', section, re.S)
    if not match: raise ValueError('Native copy inventory must remain explicit')
    copies = json.loads(match.group(1))
    targets = []
    for key, row in copies.items():
        if (row.get('kind'), row.get('name'), row.get('source')) != ('ConfigMap', 'artifactory-share', 'artifactory'):
            continue
        if key != 'ConfigMap/'+row['target']+'/artifactory-share':
            raise ValueError('Native artifact-copy identity differs')
        targets.append('module.applications[0].module.'+group+'.kubernetes_config_map_v1.target["'+key+'"]')
    if not targets or (group == 'resident_copies' and len(targets) != 1):
        raise ValueError('Expected existing native artifact copies')
    return sorted(targets)


def artifact_copy_completion(row, environment=REFERENCE_ID):
    """Only add the pinned wrapper URL; retain every existing value and UID."""
    if (row.get('type') != 'kubernetes_config_map_v1' or row['change']['actions'] != ['update'] or
            row['address'] not in (selected_artifact_copy_targets() if selection_environment(environment) else
                                   artifact_copy_targets('common_copies') + artifact_copy_targets('resident_copies'))):
        return False
    try:
        before, after = row['change']['before'], row['change']['after']
        old, new = before['data'], after['data']
        bm, = before['metadata']; am, = after['metadata']
        stable_metadata = lambda value: {k: v for k, v in value.items() if k not in ('generation', 'resource_version')}
        return (isinstance(old, dict) and isinstance(new, dict) and WRAPPER_KEY not in old and
                new == dict(old, **{WRAPPER_KEY: WRAPPER_URL}) and bm.get('uid') and
                stable_metadata(bm) == stable_metadata(am) and bm['name'] == 'artifactory-share' and
                {k: v for k, v in before.items() if k not in ('data', 'metadata')} ==
                {k: v for k, v in after.items() if k not in ('data', 'metadata')})
    except (KeyError, ValueError, TypeError):
        return False


COPY_TARGET = re.compile(r'module\.applications\[0\]\.module\.(?:common|onboarder|resident|config)_copies\.kubernetes_(?:config_map|secret)_v1\.target\["[^"]+"\]'
                         r'|module\.selection_applications\[0\]\.module\.(?:shared|config)_copies\.kubernetes_(?:config_map|secret)_v1\.target\["[^"]+"\]'
                         r'|module\.esignet\[0\]\.module\.shared_copies\.kubernetes_(?:config_map|secret)_v1\.target\["[^"]+"\]'
                         r'|module\.esignet\[0\]\.kubernetes_config_map_v1\.global')


def copy_refresh(row):
    """An in-place refresh of a copy of an existing source object: same identity and UID,
    only the copied data re-read at apply time. A copy mirrors its source, so it cannot
    rotate a credential; eSignet's own generated secrets are not copy targets."""
    if (row.get('type') not in ('kubernetes_config_map_v1', 'kubernetes_secret_v1') or row['change']['actions'] != ['update'] or
            not COPY_TARGET.fullmatch(row['address'])):
        return False
    try:
        change = row['change']
        before, after, unknown = change['before'], change['after'], change.get('after_unknown') or {}
        bm, = before['metadata']; am, = after['metadata']
        stable = lambda value: {k: v for k, v in value.items() if k not in ('generation', 'resource_version')}
        if not bm.get('uid') or stable(bm) != stable(am):
            return False
        if unknown.get('data') is not True or after.get('data') is not None:
            return False
        ignored = ('data', 'binary_data', 'metadata')
        return ({k: v for k, v in before.items() if k not in ignored} == {k: v for k, v in after.items() if k not in ignored})
    except (KeyError, ValueError, TypeError):
        return False


def integration_targets(review, environment=REFERENCE_ID):
    """Partial plans require an explicit fixed eSignet integration scope.

    A subsequent full phase plan must converge before initialization/services.
    Never accept caller-selected addresses or reuse this for ordinary stages.
    """
    config = review.get('capability', {})
    scope = config.get('integration_scope')
    if scope is None:
        if review.get('plan_targets'):
            raise ValueError('Plan targets require an explicit shared-release integration scope')
        return []
    if (config.get('name'), config.get('phase')) != ('esignet', 'integration'):
        raise ValueError('Only eSignet integration can use a partial plan')
    selected = selection_environment(environment)
    if scope == 'shared_releases': targets = selected_integration_targets() if selected else sorted(INTEGRATION_TARGETS)
    elif scope == 'shared_artifact_copies': targets = selected_artifact_copy_targets() if selected else artifact_copy_targets('common_copies')
    elif scope == 'resident_artifact_copy' and not selected: targets = artifact_copy_targets('resident_copies')
    else: raise ValueError('Unknown fixed integration scope')
    if 'plan_targets' in review and review['plan_targets'] != targets:
        raise ValueError('Integration targets differ from the fixed existing owner scope')
    return targets


def assert_integration_targets(plan, targets, environment=REFERENCE_ID):
    selected = selection_environment(environment)
    releases = targets == (selected_integration_targets() if selected else sorted(INTEGRATION_TARGETS))
    copies = [selected_artifact_copy_targets()] if selected else [artifact_copy_targets('common_copies'), artifact_copy_targets('resident_copies')]
    if not releases and targets not in copies:
        raise ValueError('Only fixed integration owners can use a partial plan')
    for row in plan.get('resource_changes', []):
        if row.get('mode') != 'managed' or row['change']['actions'] == ['no-op']: continue
        if (row['address'] not in targets or row['change']['actions'] != ['update'] or
                (not releases and not artifact_copy_completion(row, environment))):
            raise ValueError('Partial integration cannot create, delete or change any other owner or value')

WORKLOAD_ADDRESSES = {
    'module.esignet[0].module.' + name + '[0].helm_release.application'
    for name in ('redis', 'signing', 'artifactory', 'backend', 'ui')
} | {'module.esignet[0].kubernetes_manifest.route[0]'}


def is_disable_delete(plan, row):
    """Only workload owners may be uninstalled by the feature toggle."""
    configuration = plan.get('variables', {}).get('configuration', {}).get('value', {})
    # Missing/null/unknown configuration cannot authorize deletion.
    setting = configuration.get('capabilities', {}).get('esignet', {})
    if setting.get('enabled') is not False or row['address'] not in WORKLOAD_ADDRESSES:
        return False
    before = row['change'].get('before') or {}
    if row['type'] == 'helm_release':
        return before.get('namespace') == 'esignet' and before.get('name') in {
            'esignet-redis', 'softhsm-esignet', 'artifactory-1202', 'esignet', 'oidc-ui'}
    manifest = before.get('manifest')
    if isinstance(manifest, str):
        manifest = json.loads(manifest)
    return (isinstance(manifest, dict) and manifest.get('kind') == 'VirtualService' and
            manifest.get('metadata', {}).get('namespace') == 'esignet' and
            manifest['metadata'].get('name') == 'kit-esignet')


def complete_disposal(plan, disposal):
    """A reviewed whole-layer teardown: every managed owner is deleted, nothing else changes."""
    managed = [r for r in plan.get('resource_changes', []) if r.get('mode') == 'managed']
    return disposal is True and bool(managed) and all(r['change']['actions'] == ['delete'] for r in managed)


def protect_retained(plan, disposal=False):
    # The approved environment teardown is the separate explicit permanent cleanup.
    if complete_disposal(plan, disposal):
        return
    for row in plan.get('resource_changes', []):
        if row.get('mode') != 'managed' or not row['address'].startswith('module.esignet[0].'):
            continue
        actions = row['change']['actions']
        if row['type'] in ('kubernetes_namespace_v1', 'kubernetes_persistent_volume_claim_v1', 'kubernetes_secret_v1'):
            if 'delete' in actions:
                raise ValueError('eSignet namespace, keys and credentials require separate explicit permanent cleanup')
            # Do not silently rotate a live PIN, app credential or signing PVC.
            if actions == ['update'] and row['type'] in ('kubernetes_secret_v1', 'kubernetes_persistent_volume_claim_v1'):
                if completes_application_secret(row) or copy_refresh(row):
                    continue
                raise ValueError('Retained eSignet credential/storage changes require a separate rotation or migration review')


def completes_application_secret(row):
    """Allow filling previously absent live inputs, never rotating retained values."""
    if row['address'] != 'module.esignet[0].kubernetes_secret_v1.application': return False
    change = row['change']
    try:
        before = change['before']; after = change['after']
        for values in (before, after):
            meta, = values['metadata']
            if (meta['namespace'], meta['name']) != ('esignet', 'kit-esignet-application'): return False
            if set(values['data']) != {'SPRING_APPLICATION_JSON'}: return False
        old = json.loads(before['data']['SPRING_APPLICATION_JSON'])
        new = json.loads(after['data']['SPRING_APPLICATION_JSON'])
        allowed = {'mosip.esignet.misp.key', 'esignet.captcha.site.key', 'esignet.captcha.secret.key'}
        added = set(new)-set(old)
        return bool(added) and added.issubset(allowed) and all(new.get(k) == v for k, v in old.items()) and all(isinstance(new[k], str) and new[k] for k in added)
    except (KeyError, ValueError, TypeError):
        return False


def protect_initializers(plan, disposal=False):
    if complete_disposal(plan, disposal):
        return  # Removing an initializer is never a reinitialization.
    expected = {
        'module.esignet_initializers["' + phase + '"].module.release.helm_release.application': phase
        for phase in ('database', 'partner')
    }
    changed = [r for r in plan.get('resource_changes', []) if r.get('mode') == 'managed' and r['change']['actions'] != ['no-op']]
    for row in changed:
        if row['address'] not in expected:
            continue
        phase = expected[row['address']]
        if (row['change']['actions'] != ['create'] or len(changed) != 1 or
                os.environ.get('KIT_ESIGNET_INITIALIZATION') != phase):
            raise ValueError('eSignet initializers require an isolated create-only receipt-protected phase; reinitialization is denied')


def initialization_handoff(environment, lock_raw, database_report, iam_report):
    """Bind independently collected database and existing IAM evidence for services."""
    lock = json.loads(lock_raw)
    schema, = [r for r in lock['resolved_config_data_sources'] if r['purpose'] == 'esignet-schema:mosip_esignet']
    if (database_report.get('status') != 'verified' or database_report.get('environment') != environment or database_report.get('database') != 'mosip_esignet' or
            database_report.get('source_commit') != schema['commit'] or
            iam_report.get('status') != 'verified' or iam_report.get('environment') != environment or
            iam_report.get('esignet_clients_verified') is not True):
        raise ValueError('Independent eSignet database and IAM-client verification required')
    return {'status': 'verified', 'environment': environment, 'database': 'mosip_esignet',
            'backend': 'ida', 'lock_sha256': hashlib.sha256(lock_raw).hexdigest(), 'iam_verified': True,
            'runtime_accepted': False}


def prove_database_fresh(collector):
    from reference_postgres import PostgresCollector
    if type(collector) is not PostgresCollector:
        raise ValueError('Concrete protected PostgreSQL collector required')
    result = collector._query("SELECT json_build_object('database_exists', EXISTS(SELECT 1 FROM pg_database WHERE datname='mosip_esignet'), 'role_exists', EXISTS(SELECT 1 FROM pg_roles WHERE rolname='esignetuser'));")
    return result == {'database_exists': False, 'role_exists': False}


def verify_database(collector, contract, version):
    """Read actual columns/keys/checks against an independently derived Git contract."""
    from reference_postgres import PostgresCollector
    if type(collector) is not PostgresCollector or contract.get('database') != 'mosip_esignet':
        raise ValueError('Concrete eSignet schema collector and source contract required')
    from pathlib import Path
    expected = json.loads(Path(__file__).resolve().parents[2].joinpath('terraform/upstream/infra-esignet/schema-contract.json').read_bytes())
    if contract != expected:
        raise ValueError('Use the independently derived pinned eSignet schema contract')
    collector.verify_schema(contract)
    return json.dumps({'status': 'verified', 'applied_version': version,
                       'environment': collector.commands.environment,
                       'database': 'mosip_esignet', 'source_commit': contract['version']}, sort_keys=True).encode()


def verify_iam(collector, contract):
    from reference_iam import IAMCollector
    if type(collector) is not IAMCollector:
        raise ValueError('Concrete protected Main IAM collector required')
    from pathlib import Path
    expected = json.loads(Path(__file__).resolve().parents[2].joinpath('terraform/upstream/infra-esignet/iam-contract.json').read_bytes())
    if contract != expected:
        raise ValueError('Use the independent IAM contract derived from the pinned eSignet values')
    raw = collector.verify(contract)
    if json.loads(raw).get('status') != 'verified':
        raise ValueError('eSignet IAM dependencies are not verified')
    return {'status': 'verified', 'environment': collector.commands.environment,
            'esignet_clients_verified': True, 'functional_login_accepted': False}
