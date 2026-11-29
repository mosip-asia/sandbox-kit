#!/usr/bin/env python3
"""Build the eSignet compiler and phase templates for a selection environment.

The fresh eSignet chain starts from one compiler review and one template per phase. The reference keeps ten
digests of reviews from an earlier two-cluster deployment. A selection environment has one cluster, so these
are built here from what is already deployed: the credentials are recovered from the deployed platform and
MOSIP bundles (nothing is regenerated, because the running services were created with them), and the live
contracts come from the checked-in hackathon workload contracts. Only digests and file names are printed.
"""
import argparse
import base64
import configparser
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import operation_scope, runner_source_path
from reference_runtime import digest

KIT = Path(__file__).resolve().parents[2]
BUNDLE = '/home/runner/work/_temp/reference/'
SOURCE = runner_source_path()
PLACEHOLDER_IP = '10.255.255.254'
PLACEHOLDER_UID = 'REPLACE-WITH-LIVE-CLUSTER-UID'
PLACEHOLDER_LOCK = 'a' * 64
PLACEHOLDER_PASSWORD = 'P' * 40
VALIDITY_HOURS = 12
# A template key can stand for another phase, and each integration key has its own fixed partial scope.
PHASE_OF = {'copies': 'integration'}
SCOPE_OF = {'integration': 'shared_releases', 'copies': 'shared_artifact_copies'}
# Which contract fields each phase template carries (read from the reference templates).
PHASES = {
    'storage': ('baseline_contract',),
    'integration': ('baseline_contract', 'integration_scope'),
    'copies': ('baseline_contract', 'integration_scope'),  # The integration phase again, for the artifact copies.
    'database': ('baseline_contract', 'postgres'),
    'iam': ('baseline_contract', 'http'),
    'dependencies': ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract'),
    'bootstrap': ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract'),
    'partner': ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract'),
    'licensing': ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract'),
    'services': ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract'),
    'verify': ('baseline_contract', 'capacity_requirements', 'http', 'postgres', 'workload_contract'),
}


def encode(content):
    return (json.dumps(content, indent=2, sort_keys=True) + '\n').encode()


def recover_credentials(platform, mosip, postgres_admin_password):
    """The three credential files `prepare-esignet` reads, rebuilt from the deployed inputs."""
    auth = platform['keycloak']['values']['auth']
    secrets_ = {row['name']: row['secret'] for row in platform['keycloak-init']['values']['clientSecrets']}
    minio = platform['minio']['values']['auth']
    captcha = {}
    for resource in platform['bootstrap']['resources']:
        for key, value in resource.get('data', {}).items():
            if 'captcha' in key:
                captcha[key] = base64.b64decode(value).decode() if resource.get('kind') == 'Secret' or len(value) % 4 == 0 else value
    external = {'postgres_root_password': postgres_admin_password,
                'dbuser_password': platform['postgres-init']['sets']['dbUserPasswords.dbuserPassword'],
                'keycloak_admin_password': auth['adminPassword'], 'keycloak_management_password': auth['managementPassword'],
                'keycloak_database_password': platform['keycloak']['values']['postgresql']['auth']['password'],
                'keycloak_postgres_admin_password': platform['keycloak']['values']['postgresql']['auth']['postgresPassword'],
                'bootstrap': {'minio_root_user': minio['rootUser'], 'minio_root_password': minio['rootPassword'],
                              's3_pretext_value': '', 'captcha': captcha},
                'keycloak_client_secrets': secrets_}
    conf = mosip['conf-secrets']['data']
    mosip_credentials = {'conf_secrets': conf, 'minio_root_user': minio['rootUser'], 'minio_root_password': minio['rootPassword']}
    main = {'keycloak_admin_user': auth.get('adminUser', 'admin'), 'keycloak_admin_password': auth['adminPassword'],
            'keycloak_client_secrets': secrets_}
    return {'external': external, 'mosip': mosip_credentials, 'main': main}


def kubeconfig():
    return ('apiVersion: v1\nkind: Config\nclusters:\n- name: main\n  cluster:\n    server: https://%s:6443\n'
            '    certificate-authority-data: placeholder\nusers:\n- name: main\n  user:\n    token: placeholder\n'
            'contexts:\n- name: main\n  context: {cluster: main, user: main}\ncurrent-context: main\n' % PLACEHOLDER_IP).encode()


def postgres_services(dbuser_password):
    """Service file in the reference format. The host and admin password are placeholders `esignet-phase` rebinds."""
    def service(name, user, dbname, password):
        return '[%s]\nhost=%s\nport=5433\nuser=%s\ndbname=%s\npassword=%s\nconnect_timeout=15\n' % (
            name, PLACEHOLDER_IP, user, dbname, password)
    return '\n'.join([service('esignet_admin', 'postgres', 'postgres', PLACEHOLDER_PASSWORD),
                      service('esignet_schema', 'esignetuser', 'mosip_esignet', dbuser_password),
                      service('esignet_partner', 'postgres', 'mosip_pms', PLACEHOLDER_PASSWORD),
                      service('esignet_certificate', 'postgres', 'mosip_keymgr', PLACEHOLDER_PASSWORD)]).encode()


def compiler_template(environment, configuration, credentials, chart_rows, revision, now, admin_password=None):
    """The unapproved compiler review. `chart_rows` is [(cache_filename, bytes)] for every chart of both locks."""
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment keeps its own compiler review')
    files, rows = {}, []

    def add(name, raw, private=True):
        files[name] = raw
        rows.append({'path': BUNDLE + name, 'sha256': digest(raw), 'private': private})

    add('bootstrap-inputs/terraform-configuration.json', encode(configuration))
    if admin_password:  # `esignet-phase` rebinds the phases' placeholder admin password to this one.
        add('postgres-services.conf', ('[postgres-admin]\nuser = postgres\npassword = %s\n' % admin_password).encode())
    for kind in ('external', 'mosip', 'main'):
        add('bootstrap-inputs/credentials/%s.json' % kind, encode(credentials[kind]))
    for name, raw in chart_rows:
        add('charts/' + name, raw, private=False)
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False,
                                   'esignet_preparation': {'input_root': BUNDLE + 'bootstrap-inputs',
                                                           'baseline_tfvars': BUNDLE + 'mosip.tfvars.json',
                                                           'cache': BUNDLE + 'charts'},
                                   'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def phase_template(environment, phase, contracts, http_rows, revision, now):
    """One unapproved phase template carrying only the live contracts the phase takes from its template."""
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment keeps its own phase templates')
    wanted = PHASES[phase]
    files, rows = {'main.kubeconfig': kubeconfig()}, []
    capability = {'name': 'esignet', 'phase': PHASE_OF.get(phase, phase), 'state_lineage': '00000000-0000-0000-0000-000000000000',
                  'lock': {'path': SOURCE + 'terraform/esignet-lock.json', 'sha256': PLACEHOLDER_LOCK},
                  'guard': {'account': operation_scope(environment)['account'], 'region': operation_scope(environment)['region'], 'clusters': {
                      'main': {'kube_system_uid': PLACEHOLDER_UID,
                               'kubeconfig': {'path': BUNDLE + 'main.kubeconfig', 'sha256': digest(files['main.kubeconfig'])}}}}}
    names = {'baseline_contract': 'mosip-workload-contract.json', 'capacity_requirements': 'bootstrap-capacity-requirements.json',
             'workload_contract': 'bootstrap-workload-contract.json'}
    for field in wanted:
        if field in names:
            files[names[field]] = contracts[names[field]]
            capability[field] = {'path': BUNDLE + names[field], 'sha256': digest(contracts[names[field]])}
        elif field == 'postgres':
            files['esignet-postgres-services.conf'] = contracts['esignet-postgres-services.conf']
            service = {'service_file': {'path': BUNDLE + 'esignet-postgres-services.conf',
                                        'sha256': digest(files['esignet-postgres-services.conf'])},
                       'admin_service': 'esignet_admin', 'database_service': 'esignet_schema', 'in_cluster': True}
            if phase in ('partner', 'licensing', 'services', 'verify'):
                service.update(partner_service='esignet_partner', certificate_service='esignet_certificate')
            capability['postgres'] = service
        elif field == 'integration_scope':
            # A selection integration plan is partial: first the shared producer releases, then the artifact copies.
            capability['integration_scope'] = SCOPE_OF[phase]
        elif field == 'http':
            for name, raw in http_rows.items():
                files['iam-http/' + name] = raw
            capability['http'] = {'record': {'path': BUNDLE + 'iam-http/record.json', 'sha256': digest(http_rows['record.json'])},
                                  'artifacts': BUNDLE + 'iam-http'}
    for name, raw in files.items():
        rows.append({'path': BUNDLE + name, 'sha256': digest(raw), 'private': True})
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False, 'capability': capability,
                                   'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def write_bundle(output, review, files):
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    for name, raw in files.items():
        target = output / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    raw = encode(review)
    fd = os.open(output / 'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def read_inputs(root):
    """Compiled inputs of a deployed bundle, by release name: inputs/<name>.json, inputs/<group>/<name>.json."""
    root = Path(root)
    found = {}
    for path in sorted((root / 'inputs').rglob('*.json')):
        found[path.stem] = json.loads(path.read_bytes())
    return found


def admin_password(bundle):
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string((Path(bundle) / 'postgres-services.conf').read_text())
    found = {parser[s]['password'] for s in parser.sections() if parser[s].get('user') == 'postgres'}
    if len(found) != 1:
        raise ValueError('Expected exactly one PostgreSQL admin password in the deployed platform bundle')
    return found.pop()


def locked_charts():
    cache = KIT / 'private/upstream-artifacts'
    seen, rows = set(), []
    for lock_path in (KIT / 'upstream-lock.json', KIT / 'terraform/esignet-lock.json'):
        for row in json.loads(lock_path.read_bytes())['charts']:
            if row['cache_filename'] in seen:
                continue
            raw = (cache / row['cache_filename']).read_bytes()
            if digest(raw) != row['sha256']:
                raise ValueError('Cached chart differs from its lock: ' + row['cache_filename'])
            seen.add(row['cache_filename'])
            rows.append((row['cache_filename'], raw))
    return rows


def build(args):
    environment = args.environment
    revision = subprocess.check_output(['git', '-C', str(KIT), 'rev-parse', 'HEAD'], text=True).strip()
    now = datetime.datetime.now(datetime.timezone.utc)
    platform, mosip = read_inputs(args.platform_bundle), read_inputs(args.mosip_bundle)
    credentials = recover_credentials(platform, mosip, admin_password(args.platform_bundle))
    configuration = json.loads(Path(args.tfvars).read_bytes())['configuration']
    configuration = dict(configuration, capabilities={'esignet': {'enabled': False}})
    out = Path(args.output)
    record = {'environment': environment, 'phases': {}}
    review, files = compiler_template(environment, configuration, credentials, locked_charts(), revision, now,
                                      admin_password=credentials['external']['postgres_root_password'])
    record['compiler'] = write_bundle(out / 'compiler', review, files)
    reference = Path(args.reference_templates)
    baseline = (KIT / 'private' / environment / 'workload-contract.pre-esignet.template.json').read_bytes()
    bootstrap = json.loads((reference / 'bootstrap-workload-contract.json').read_bytes())
    bootstrap.update(cluster_uid=PLACEHOLDER_UID, version=environment + '-esignet-bootstrap')
    capacity = json.loads((reference / 'bootstrap-capacity-requirements.json').read_bytes())
    capacity['lock_sha256'] = PLACEHOLDER_LOCK
    contracts = {'mosip-workload-contract.json': baseline, 'bootstrap-workload-contract.json': encode(bootstrap),
                 'bootstrap-capacity-requirements.json': encode(capacity),
                 'esignet-postgres-services.conf': postgres_services(credentials['external']['dbuser_password'])}
    http_rows = {p.name: p.read_bytes() for p in (reference / 'iam-http').iterdir() if p.is_file()}
    for phase in PHASES:
        review, files = phase_template(environment, phase, contracts, http_rows, revision, now)
        record['phases'][phase] = write_bundle(out / 'phases' / phase, review, files)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--tfvars', required=True, type=Path)
    parser.add_argument('--platform-bundle', required=True, type=Path, help='the deployed platform review bundle directory')
    parser.add_argument('--mosip-bundle', required=True, type=Path, help='the deployed MOSIP review bundle directory')
    parser.add_argument('--reference-templates', required=True, type=Path,
                        help='a directory holding bootstrap-workload-contract.json, bootstrap-capacity-requirements.json and iam-http/')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args), indent=2))


if __name__ == '__main__':
    main()
