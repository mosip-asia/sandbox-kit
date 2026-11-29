"""Add/inspect eSignet through the existing reviewed MOSIP stage.

This entry point is also the boundary for a future capability Action. It never
resumes hosts, creates compute, adopts foreign resources or replays bootstrap.
All collected command output stays in the existing protected command ledger.
"""
import contextlib
import json
import os
from pathlib import Path
import re
import sys
import time

from reference_runtime import SavedPlan, read_bound, decode_json, digest, next_read_phase
from reference_first_run import InitializationRecord, initialize_stage
from reference_collectors import KubernetesCollector, reference_kit_workloads
from reference_postgres import PostgresCollector, ClusterPostgresClient
from reference_release import ReleaseCollector
from esignet_contract import verify_extension
from esignet_lifecycle import prove_database_fresh, verify_database, verify_iam, initialization_handoff

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import environment as registered_environment, operation_scope, reference_identity

REFERENCE_ID = reference_identity()['id']  # default for callers that do not name an environment
PHASES = ('storage', 'integration', 'database', 'iam', 'dependencies', 'bootstrap', 'partner', 'licensing', 'services', 'verify')
RELEASES = {'esignet-redis', 'softhsm-esignet', 'artifactory-1202', 'esignet', 'oidc-ui'}
INITIALIZER = {p: 'module.esignet_initializers["'+p+'"].module.release.helm_release.application'
               for p in ('database', 'partner')}
INTEGRATION = {'module.applications[0].module.'+name+'.helm_release.application'
               for name in ('config_server', 'artifactory')}


def source_records(environment=REFERENCE_ID):
    names = ('esignet_operation.py', 'esignet_iam.py', 'esignet_capacity.py', 'esignet_lifecycle.py', 'esignet_contract.py', 'esignet_misp.py', 'esignet_partner_recovery.py',
             'reference_stages.py', 'reference_first_run.py', 'reference_bootstrap.py', 'reference_runtime.py',
             'reference_initialization.py', 'reference_collectors.py', 'reference_postgres.py',
             'reference_release.py', 'reference_iam.py', 'rancher_http.py', 'destroy_guard.py',
             'pin_manifest_images.py', 'locked_source_launcher.sh')
    paths = {KIT/'scripts/operations'/name for name in names}
    for name in ('esignet', 'esignet-initializer', 'mosip-applications', 'mosip-applications-profile',
                 'mosip-release', 'mosip-copy', 'environment-contract', 'host-contract'):
        paths.update(p for p in (KIT/'terraform/modules'/name).rglob('*.tf') if '.terraform' not in p.parts)
    paths.update((KIT/'terraform/layers/mosip').glob('*.tf'))
    paths.update([KIT/'upstream-lock.json', KIT/'terraform/esignet-lock.json',
                  KIT/'sandbox-kit.config.json', KIT/'scripts/implementation/kit_environments.py'])
    if operation_scope(environment)['profile'] != 'rdi-reference':
        paths.update((KIT/'scripts/implementation').glob('*.py'))
        paths.update((KIT/'terraform/profiles').glob('*.json'))
        paths.update((KIT/'terraform/profiles/hackathon').glob('*.json'))
    paths.update(p for p in (KIT/'terraform/upstream/infra-esignet').rglob('*') if p.is_file())
    return [{'path': str(p), 'sha256': digest(p.read_bytes()), 'private': False} for p in sorted(paths)]


@contextlib.contextmanager
def initializer_scope(phase):
    """Only the receipt coordinator calls apply; preflight/plan use this read-only."""
    if phase not in ('database', 'partner'):
        yield
        return
    if 'KIT_ESIGNET_INITIALIZATION' in os.environ:
        raise ValueError('Nested eSignet initialization scope is forbidden')
    os.environ['KIT_ESIGNET_INITIALIZATION'] = phase
    try:
        yield
    finally:
        os.environ.pop('KIT_ESIGNET_INITIALIZATION', None)


def assert_phase_plan(plan, phase, environment=REFERENCE_ID):
    """Constrain the whole saved plan, including unchanged baseline owners."""
    if phase not in PHASES:
        raise ValueError('Unknown eSignet phase')
    changed = [r for r in plan.get('resource_changes', [])
               if r.get('mode') == 'managed' and r['change']['actions'] != ['no-op']]
    for row in changed:
        address, actions = row['address'], row['change']['actions']
        if row['type'].startswith('aws_') or 'delete' in actions:
            raise ValueError('Adding eSignet cannot add/change compute or delete/replace resources')
        if phase in INITIALIZER:
            allowed = address == INITIALIZER[phase] and actions == ['create'] and len(changed) == 1
        elif phase == 'integration':
            from esignet_lifecycle import completes_application_secret, artifact_copy_completion, copy_refresh, selected_integration_targets
            owners = set(selected_integration_targets()) if operation_scope(environment)['profile'] != 'rdi-reference' else INTEGRATION
            allowed = actions == ['update'] and (address in owners or completes_application_secret(row) or artifact_copy_completion(row, environment) or copy_refresh(row))
        elif phase in ('storage', 'bootstrap', 'services'):
            allowed = address.startswith('module.esignet[0].') and actions in (['create'], ['update'])
            if address == 'terraform_data.esignet_contract' and actions == ['create']:
                allowed = True
            if phase == 'bootstrap' and row['type'] == 'helm_release' and actions != ['create']:
                allowed = False
            if phase == 'storage' and ('.helm_release.' in address or row['type'] == 'kubernetes_manifest'):
                allowed = False
        else:
            allowed = False
        if not allowed:
            raise ValueError('eSignet phase would change an unrelated or already initialized owner: ' + address)
    return {'changed_owners': len(changed), 'additional_vms': 0}


def assert_phase_inputs(decoded, phase, environment, lock_record):
    variables = decoded.get('variables', {})
    configuration = variables.get('configuration', {}).get('value', {})
    artifact = variables.get('esignet', {}).get('value') or {}
    if (configuration.get('environment_id') != environment or
            configuration.get('capabilities', {}).get('esignet', {}).get('enabled') is not True or
            artifact.get('lock_path') != lock_record['path']):
        raise ValueError('Saved plan does not enable the reviewed eSignet capability for this environment')
    expected = 'services' if phase in ('services', 'verify') else 'bootstrap' if phase in ('bootstrap', 'partner', 'licensing') else 'storage'
    if artifact.get('stage') != expected:
        raise ValueError('Saved-plan application stage differs from the reviewed capability phase')


def state_inventory(state, environment, lineage):
    if state.get('lineage') != lineage or not lineage:
        raise ValueError('MOSIP state lineage differs from the reviewed existing deployment')
    contract = state.get('outputs', {}).get('contract', {}).get('value', {})
    if contract.get('environment_id') != environment or contract.get('state_keys', {}).get('mosip') != 'environments/'+environment+'/mosip/terraform.tfstate':
        raise ValueError('Capability state is not the existing environment MOSIP state')
    owned, releases = {}, set()
    for row in state.get('resources', []):
        module = row.get('module', '')
        if row.get('mode') != 'managed' or not (module.startswith('module.esignet[0]') or module.startswith('module.esignet_initializers[')):
            continue
        for instance in row.get('instances', []):
            if instance.get('deposed'):
                raise ValueError('Incomplete/deposed eSignet owners require reconciliation')
            values = instance.get('attributes', {})
            if row['type'] == 'helm_release':
                if values.get('namespace') != 'esignet' or values.get('name') not in RELEASES | {'postgres-init-esignet', 'esignet-partner-onboarder'}:
                    raise ValueError('Unknown eSignet Helm owner in Terraform state')
                releases.add(values['name'])
            elif row['type'] == 'kubernetes_manifest':
                obj = values.get('manifest') or values.get('object') or {}
                if isinstance(obj, str): obj = decode_json(obj)
                if isinstance(obj, dict) and 'value' in obj and 'type' in obj:
                    obj = obj['value']
                metadata = obj.get('metadata', {})
                if (obj.get('apiVersion') != 'networking.istio.io/v1alpha3' or metadata.get('namespace') != 'esignet' or
                        (obj.get('kind'), metadata.get('name')) not in {
                            ('VirtualService', 'kit-esignet'), ('Gateway', 'kit-esignet-gateway')}):
                    raise ValueError('Unknown eSignet manifest owner in Terraform state')
                owned[(row['type'], metadata['name'])] = {'manifest': obj}
            elif row['type'].startswith('kubernetes_') and row['type'] != 'kubernetes_manifest':
                metadata = values.get('metadata') or []
                if metadata:
                    meta = metadata[0]
                    owned[(row['type'], meta.get('name'))] = meta.get('uid')
    return owned, releases


def platform_namespace_object(obj, references):
    """Recognize only namespace defaults matching the authenticated Main API.

    These controller-created objects have no Terraform capability owner. Never
    use their names alone to exempt an application or an altered trust bundle.
    """
    meta = obj.get('metadata', {})
    key = (obj.get('kind'), meta.get('name'))
    if key not in {('ConfigMap', 'kube-root-ca.crt'), ('ConfigMap', 'istio-ca-root-cert'),
                   ('ServiceAccount', 'default')} or meta.get('namespace') != 'esignet':
        return False
    reference = references.get(key)
    if not reference or meta.get('ownerReferences') or meta.get('finalizers'):
        return False
    labels, annotations = meta.get('labels', {}), meta.get('annotations', {})
    if any(k.startswith(('sandbox-kit-', 'created-by-sandbox-kit', 'app.kubernetes.io/')) for k in labels):
        return False
    if any(k.startswith('meta.helm.sh/') for k in annotations):
        return False
    if (obj.get('apiVersion') != 'v1' or labels != reference.get('metadata', {}).get('labels', {}) or
            annotations != reference.get('metadata', {}).get('annotations', {})):
        return False
    # Compare every non-metadata field, including unexpected credential links,
    # imagePullSecrets, automount overrides and certificate/binary data.
    body = lambda value: {k: v for k, v in value.items() if k != 'metadata'}
    return body(obj) == body(reference) and (key[0] != 'ConfigMap' or bool(obj.get('data')))


def classify_presence(state_owners, state_releases, namespace, objects, environment, platform_references=None):
    """Never infer ownership from a Helm name or an enabled config flag alone."""
    if namespace is None:
        return 'absent' if not state_owners and not state_releases else 'drifted'
    labels = namespace.get('metadata', {}).get('labels', {})
    expected = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': environment+'-sandbox-kit'}
    if any(labels.get(k) != v for k, v in expected.items()):
        return 'foreign'
    uid = state_owners.get(('kubernetes_namespace_v1', 'esignet'))
    if not uid or uid != namespace['metadata'].get('uid'):
        return 'foreign'
    seen = {('kubernetes_namespace_v1', 'esignet')}
    observed_releases = set()
    kinds = {'PersistentVolumeClaim': 'kubernetes_persistent_volume_claim_v1',
             'Secret': 'kubernetes_secret_v1', 'ConfigMap': 'kubernetes_config_map_v1',
             'VirtualService': 'kubernetes_manifest', 'Gateway': 'kubernetes_manifest', 'Role': 'kubernetes_role_v1',
             'RoleBinding': 'kubernetes_role_binding_v1'}
    for obj in objects:
        meta = obj.get('metadata', {}); name = meta.get('name'); labels = meta.get('labels', {})
        if platform_namespace_object(obj, platform_references or {}):
            continue
        if obj.get('type') == 'helm.sh/release.v1':
            if labels.get('owner') != 'helm' or labels.get('name') not in state_releases:
                return 'foreign'
            observed_releases.add(labels['name'])
            continue
        if any(labels.get(k) != v for k, v in expected.items()):
            return 'foreign'
        key = (kinds.get(obj.get('kind')), name)
        if key in state_owners:
            owner = state_owners[key]
            if isinstance(owner, dict) and 'manifest' in owner:
                desired = owner['manifest']
                if (obj.get('apiVersion') not in ('networking.istio.io/v1', 'networking.istio.io/v1beta1',
                                                  'networking.istio.io/v1alpha3') or
                        obj.get('kind') != desired.get('kind') or
                        meta.get('namespace') != desired['metadata'].get('namespace') or meta.get('ownerReferences') or
                        obj.get('spec') != desired.get('spec')):
                    return 'drifted'
            elif not owner or owner != meta.get('uid'):
                return 'drifted'
            seen.add(key)
        else:
            release = labels.get('app.kubernetes.io/instance')
            annotations = meta.get('annotations', {})
            if (release not in state_releases or labels.get('app.kubernetes.io/managed-by') != 'Helm' or
                    annotations.get('meta.helm.sh/release-name') != release or
                    annotations.get('meta.helm.sh/release-namespace') != 'esignet'):
                return 'foreign'
            observed_releases.add(release)
    if set(state_owners) - seen:
        return 'drifted'
    if state_releases - observed_releases:
        return 'drifted'
    return 'present_owned' if RELEASES.issubset(state_releases) else 'partial_owned' if state_releases else 'retained_owned'


class Operation:
    def __init__(self, commands, review):
        self.commands, self.review, self.config = commands, review, review['capability']
        self.phase = self.config.get('phase')
        if self.config.get('name') != 'esignet' or self.phase not in PHASES:
            raise ValueError('An explicit eSignet capability phase is required')
        self.bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in review['bound_files']}
        for record in source_records(commands.environment):
            self.read(record, private=False)
        self.lock_raw = self.read(self.config['lock'], private=True)
        self.lock = decode_json(self.lock_raw)
        verify_extension(self.lock, decode_json((KIT/'upstream-lock.json').read_bytes()))
        self.plan = SavedPlan(commands, KIT/'terraform/layers/mosip', review)
        self.plan._capability_operation = self
        self.generation = digest(json.dumps({k: v['kube_system_uid'] for k, v in self.config['guard']['clusters'].items()}, sort_keys=True).encode())
        self.action = None

    def read(self, record, private=True):
        if (str(Path(record['path']).absolute()), record['sha256']) not in self.bound:
            raise ValueError('Capability input is not bound by the reviewed source/input inventory')
        return read_bound(record['path'], record['sha256'], private=private)

    def obj(self, record, private=True):
        return decode_json(self.read(record, private))

    def iam_origin(self):
        return 'https://iam.' + registered_environment(self.commands.environment)['domain']

    def inspect(self):
        from destroy_guard import check_live
        review = dict(self.review, capability_guard=self.config['guard'])
        live = check_live(self.commands, review, purpose='esignet', allow_paused=True, config_key='capability_guard')
        if live.get('inspection', {}).get('power_state') == 'paused':
            return {'power_state': 'paused', 'presence': 'unknown_while_paused', 'next_action': 'resume_and_verify', 'execution_allowed': False}
        kubectl = self.config['guard']['kubectl']
        self.read(kubectl, private=False)
        configs = {k: v['kubeconfig'] for k, v in self.config['guard']['clusters'].items()}
        self.kube = KubernetesCollector(self.commands, kubectl['path'], configs,
                                        main_only=operation_scope(self.commands.environment)['profile'] != 'rdi-reference')
        state = decode_json(self.commands.invoke(next_read_phase(self.commands, 'esignet-state'),
            ['terraform', '-chdir='+str(self.plan.root), 'state', 'pull'], timeout=60))
        owners, releases = state_inventory(state, self.commands.environment, self.config['state_lineage'])
        raw = self.kube.call('main', ['get', 'namespace', 'esignet', '--ignore-not-found', '-o', 'json'])
        namespace = decode_json(raw) if raw.strip() else None
        objects = [] if namespace is None else self.kube.obj('main', ['get',
            'deployments,statefulsets,services,persistentvolumeclaims,secrets,configmaps,virtualservices,gateways,jobs,serviceaccounts,roles,rolebindings', '-n', 'esignet'])['items']
        references = {}
        if namespace is not None:
            for kind, name in [('configmap', 'kube-root-ca.crt'), ('configmap', 'istio-ca-root-cert'),
                               ('serviceaccount', 'default')]:
                raw = self.kube.call('main', ['get', kind, name, '-n', 'default', '--ignore-not-found', '-o', 'json'])
                if raw.strip():
                    obj = decode_json(raw)
                    if obj.get('metadata', {}).get('namespace') != 'default' or obj['metadata'].get('name') != name:
                        raise ValueError('Namespace default reference identifies another resource')
                    references[(obj['kind'], name)] = obj
        presence = classify_presence(owners, releases, namespace, objects, self.commands.environment, references)
        self.state_owners = owners
        self.presence = presence
        return {'power_state': 'running', 'presence': presence, 'execution_allowed': presence not in ('foreign', 'drifted'),
                'next_action': 'reconcile_ownership' if presence in ('foreign', 'drifted') else self.phase,
                'runtime_accepted': False}

    @contextlib.contextmanager
    def database_session(self):
        pg = self.config['postgres']; self.read(pg['service_file'])
        if any(k.startswith('PG') for k in os.environ):
            raise ValueError('Capability SQL collection forbids inherited libpq settings')
        os.environ['PGSERVICEFILE'] = str(Path(pg['service_file']['path']).absolute())
        try:
            client = ClusterPostgresClient(self.kube, self.commands, pg['service_file']['path'], pg['service_file']['sha256'], self.lock) if pg.get('in_cluster') else None
            with client.session() if client else contextlib.nullcontext():
                def collector(service):
                    return PostgresCollector(self.commands, pg['service_file']['path'], pg['service_file']['sha256'], service,
                                             command_prefix=client.prefix if client else None)
                self.admin = collector(pg['admin_service']); self.database = collector(pg['database_service'])
                if self.phase in ('partner', 'licensing', 'services', 'verify'):
                    self.partner_database = collector(pg['partner_service'])
                    self.certificate_database = collector(pg['certificate_service'])
                yield
        finally:
            os.environ.pop('PGSERVICEFILE', None)

    def admit_database(self):
        from esignet_capacity import admit, database_requirements
        # The native database Job disables injection; the SQL reader runs in
        # kube-system. A mesh-enabled reader namespace needs a new budget.
        namespace = self.kube.obj('main', ['get', 'namespace', 'kube-system'])
        labels = namespace['metadata'].get('labels', {})
        if labels.get('istio-injection') == 'enabled' or labels.get('istio.io/rev'):
            raise ValueError('Database SQL reader namespace must not inject Istio')
        nodes = self.kube.obj('main', ['get', 'nodes'])
        pods = self.kube.obj('main', ['get', 'pods', '--all-namespaces'])
        return admit(nodes, pods, database_requirements(self.config['lock']['sha256']),
                     self.config['lock']['sha256'], replace_esignet=False)

    def version(self):
        return 'esignet-'+self.phase+'-'+self.config['initializer_input']['sha256']

    def verify(self):
        if self.phase == 'iam':
            return verify_iam(self.iam_collector(), self.obj(self.config['iam_contract'], private=False))
        if self.phase == 'database':
            self.wait_database_job()
            contract = self.obj(self.config['schema_contract'], private=False)
            return verify_database(self.database, contract, self.version())
        if self.phase == 'partner':
            if self.config.get('partner_resume_allowed') is not True:
                self.wait_partner_job()  # The Helm release returns before the onboarder issues the licence.
                if getattr(self, 'action', None) in ('deploy', 'recover'):
                    self.remove_temporary_onboarding_user()
            return self.misp_report()
        if self.phase in ('bootstrap', 'services', 'verify'):
            record = self.config['workload_contract']; self.read(record)
            ReleaseCollector(self.kube, record['path'], record['sha256'], convergence_seconds=self.convergence_seconds(),
                             kit_workloads=reference_kit_workloads(self.commands.environment, 'main')).verify()
        if self.phase in ('services', 'verify'):
            # Convergence alone never proved IDA could resolve a credential.
            from ida_credential_path import IdaCredentialPath
            self.ida_credential_path = IdaCredentialPath(self).verify()
        return json.dumps({'status': 'verified', 'runtime_accepted': False}).encode()

    def convergence_seconds(self):
        """Verify may follow a resume while workloads still start; mutation keeps the short bound."""
        return 1800 if getattr(self, 'action', None) == 'verify' else 300

    def wait_database_job(self):
        """Verify only after the exact native Job has actually completed."""
        deadline = time.monotonic() + 1200
        uid = None
        while True:
            job = self.kube.obj('main', ['get', 'job', 'db-esignet-init-job', '-n', 'esignet'])
            meta = job.get('metadata', {})
            if (meta.get('name') != 'db-esignet-init-job' or meta.get('namespace') != 'esignet' or
                    not meta.get('uid') or meta.get('annotations', {}).get('meta.helm.sh/release-name') != 'postgres-init-esignet' or
                    meta.get('labels', {}).get('sandbox-kit-environment') != self.commands.environment+'-sandbox-kit'):
                raise ValueError('Native database Job ownership differs')
            if uid is not None and uid != meta['uid']:
                raise ValueError('Native database Job identity changed during verification')
            uid = meta['uid']
            status = job.get('status', {})
            conditions = {row['type']: row['status'] for row in status.get('conditions', [])}
            if conditions.get('Failed') == 'True':
                raise ValueError('Native database Job failed; initialization must not be replayed')
            if conditions.get('Complete') == 'True' and status.get('succeeded') == 1 and not status.get('active'):
                return
            if time.monotonic() >= deadline:
                raise ValueError('Native database Job verification deadline exceeded')
            time.sleep(5)

    def wait_partner_job(self, timeout=1800):
        """Verify the MISP licence only after the native onboarder Job has finished."""
        from esignet_partner_recovery import NATIVE_JOB
        deadline = time.monotonic() + timeout
        uid = None
        while True:
            raw = self.kube.call('main', ['get', 'job', NATIVE_JOB, '-n', 'esignet', '--ignore-not-found', '-o', 'json'])
            if not raw.strip():
                return  # Already removed after success; the licence checks decide.
            job = json.loads(raw)
            meta = job.get('metadata', {})
            if (meta.get('annotations', {}).get('meta.helm.sh/release-name') != 'esignet-partner-onboarder' or not meta.get('uid')):
                raise ValueError('Native partner onboarder Job ownership differs')
            if uid is not None and uid != meta['uid']:
                raise ValueError('Native partner onboarder Job identity changed during verification')
            uid = meta['uid']
            status = job.get('status', {})
            conditions = {row['type']: row['status'] for row in status.get('conditions', [])}
            if conditions.get('Failed') == 'True':
                raise ValueError('Native partner onboarder Job failed; use the reviewed partner recovery, never a replay')
            if conditions.get('Complete') == 'True' and not status.get('active'):
                return
            if time.monotonic() >= deadline:
                raise ValueError('Native partner onboarder Job verification deadline exceeded')
            time.sleep(10)

    def remove_temporary_onboarding_user(self):
        """The native onboarder leaves its temporary IAM user after issuing the licence; remove exactly that user.

        Only after the licence is proven issued, and only the single user the pinned contract names.
        """
        from urllib.parse import quote
        from esignet_misp import contract, issued_licence
        origin = self.iam_origin()
        name = contract()['temporary_iam_user']
        iam = self.iam_collector()
        users = iam._get('realms/mosip/users?username='+quote(name, safe='')+'&exact=true&first=0&max=2')
        if users == []:
            return {'temporary_iam_user_removed': False}
        if not isinstance(users, list) or len(users) != 1 or users[0].get('username') != name or not users[0].get('id'):
            raise ValueError('Expected exactly one native temporary IAM user')
        issued_licence(self.partner_database, self.kube, self.commands,
                       self.state_owners.get(('kubernetes_secret_v1', 'esignet-misp-onboarder-key')))
        response = iam.http.delete(origin+'/auth/admin/realms/mosip/users/'+quote(users[0]['id'], safe=''),
                                   headers={'Authorization': 'Bearer '+iam._token()})
        if response.status_code != 204:
            raise RuntimeError('Temporary IAM user removal failed with HTTP status %s' % response.status_code)
        (self.commands.work/'esignet-temporary-user-removed.json').write_text(json.dumps({'username': name, 'id': users[0]['id']}))
        return {'temporary_iam_user_removed': True}

    def iam_collector(self):
        """Authenticate once per bounded operation; all semantics are re-read."""
        if hasattr(self, '_iam'): return self._iam
        from reference_first_run import FirstRun
        from reference_iam import IAMCollector, _token_metadata
        credentials = self.obj(self.config['main_credentials'])
        origin = self.iam_origin()
        http = FirstRun.http_client(self, self.config['http'], {origin.removeprefix('https://')})

        def authenticate():
            response = http.post(origin+'/auth/realms/master/protocol/openid-connect/token', data={
                'grant_type': 'password', 'client_id': 'admin-cli', 'username': credentials['keycloak_admin_user'],
                'password': credentials['keycloak_admin_password']})
            if response.status_code != 200:
                raise ValueError('Main IAM authentication failed; inspect protected diagnostics')
            token = response.json().get('access_token')
            if not isinstance(token, str) or not token or any(c.isspace() for c in token):
                raise ValueError('Main IAM did not return a valid runtime token')
            return token

        def admin_status(token):
            response = http.get(origin+'/auth/admin/realms/master', headers={'Authorization': 'Bearer '+token})
            if len(response.content) > 2 * 1024 * 1024:
                raise ValueError('Main IAM Admin API response exceeds the bounded read')
            if response.status_code == 200:
                realm = response.json()
                if not isinstance(realm, dict) or realm.get('realm') != 'master':
                    raise ValueError('Main IAM Admin API returned a different realm')
            return response.status_code

        token = authenticate()
        status = admin_status(token)
        if status != 200:
            metadata = _token_metadata(token)
            repairable = (self.action == 'deploy' and self.config.get('iam_recovery_allowed') is True
                          and status in (401, 403) and metadata.get('realm_role_count') == 0
                          and metadata.get('authorized_party') == 'admin-cli'
                          and metadata.get('issuer') == origin+'/auth/realms/master')
            if not repairable:
                raise ValueError('Main IAM Admin API read failed; repair conditions are not met')
            self.repair_iam_admin()
            token = authenticate()
            if admin_status(token) != 200:
                raise ValueError('Main IAM Admin API read failed after recovery')
        sequence = 0
        def store_token(value):
            nonlocal sequence
            sequence += 1
            path = self.commands.work/('esignet-iam-'+str(sequence)+'.token')
            with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream:
                if not hasattr(self, '_iam_token_paths'):
                    self._iam_token_paths = []
                self._iam_token_paths.append(path)
                stream.write(value)
            return path, digest(value.encode())

        def refresh_token():
            value = authenticate()
            if admin_status(value) != 200:
                raise ValueError('Main IAM Admin API read failed during token refresh')
            return store_token(value)

        path, token_sha = store_token(token)
        self._iam = IAMCollector(http, self.commands, path, token_sha, refresh_token=refresh_token, origin=origin)
        return self._iam

    def repair_iam_admin(self):
        """Restore the demo admin role mapping after a retained Keycloak resume.

        The external admin credential can still authenticate while losing the
        master-realm admin mapping after a database restore or chart restart.
        This is an idempotent, reviewed repair against the existing Keycloak
        PostgreSQL owner. It can create a master-realm management client and
        copy role definitions. It does not recreate application data.
        """
        if getattr(self, '_iam_repaired', False):
            return
        pods = self.kube.obj('main', ['get', 'pods', '-n', 'keycloak', '-o', 'json'])
        candidates = [row for row in pods.get('items', [])
                      if row.get('metadata', {}).get('labels', {}).get('app.kubernetes.io/name') == 'postgresql'
                      and row.get('metadata', {}).get('labels', {}).get('app.kubernetes.io/instance') == 'keycloak'
                      and row.get('status', {}).get('phase') == 'Running']
        if len(candidates) != 1:
            raise ValueError('Exactly one running retained Keycloak PostgreSQL pod is required')
        pod = candidates[0].get('metadata', {}).get('name')
        if not isinstance(pod, str) or not pod:
            raise ValueError('Retained Keycloak PostgreSQL pod identity is missing')
        keycloak = [row for row in pods.get('items', [])
                    if row.get('metadata', {}).get('labels', {}).get('app.kubernetes.io/name') == 'keycloak'
                    and row.get('metadata', {}).get('labels', {}).get('app.kubernetes.io/instance') == 'keycloak'
                    and row.get('status', {}).get('phase') == 'Running']
        if len(keycloak) != 1:
            raise ValueError('Exactly one running retained Keycloak pod is required')
        keycloak_pod = keycloak[0].get('metadata', {}).get('name')
        if not isinstance(keycloak_pod, str) or not keycloak_pod:
            raise ValueError('Retained Keycloak pod identity is missing')
        role_metadata_sql = (
            "SELECT 'iam-role|' || r.name || '|client-role=' || r.client_role "
            "|| '|realm=' || COALESCE(r.realm_id, '<null>') "
            "|| '|client=' || COALESCE(c.client_id, '<realm>') "
            "|| '|client-realm=' || COALESCE(c.realm_id, '<null>') "
            "FROM keycloak_role r LEFT JOIN client c ON c.id = r.client "
            "WHERE r.name IN ('admin', 'realm-admin') "
            "OR c.client_id = 'realm-management' ORDER BY r.name, c.client_id;"
        )
        realm_metadata_sql = (
            "SELECT 'iam-realm|id=' || id || '|name=' || name "
            "FROM realm WHERE name = 'master' "
            "OR id IN (SELECT realm_id FROM client WHERE client_id = 'realm-management') "
            "ORDER BY name, id;"
        )
        user_metadata_sql = (
            "SELECT 'iam-user|admin|count=' || count(*) || '|realms=' || "
            "COALESCE(string_agg(DISTINCT u.realm_id, ',' ORDER BY u.realm_id), '<none>') "
            "FROM user_entity u WHERE u.username = 'admin'; "
        )
        candidate_metadata_sql = (
            "SELECT 'iam-candidate|realm-admin|users=' || count(DISTINCT u.id) "
            "|| '|roles=' || count(DISTINCT r.id) || '|mappings=' || count(DISTINCT m.role_id) "
            "FROM user_entity u "
            "LEFT JOIN keycloak_role r ON r.name = 'realm-admin' AND r.client_role = true "
            "LEFT JOIN client c ON c.id = r.client AND c.client_id = 'realm-management' "
            "AND r.realm_id = c.realm_id "
            "LEFT JOIN user_role_mapping m ON m.user_id = u.id AND m.role_id = r.id "
            "WHERE u.username = 'admin';"
        )
        self.kube.call('main', ['exec', '-n', 'keycloak', pod, '--', 'sh', '-ec',
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "$1"',
            'keycloak-admin-role-metadata', role_metadata_sql])
        for label, probe in (
                ('keycloak-admin-realm-metadata', realm_metadata_sql),
                ('keycloak-admin-user-metadata', user_metadata_sql),
                ('keycloak-admin-candidate-metadata', candidate_metadata_sql)):
            self.kube.call('main', ['exec', '-n', 'keycloak', pod, '--', 'sh', '-ec',
                'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "$1"',
                label, probe])
        sql = (
            "DO $$ "
            "DECLARE master_realm_id text; source_client_id text; target_client_id text; "
            "client_columns text; role_columns text; "
            "BEGIN "
            "SELECT id INTO master_realm_id FROM realm WHERE name = 'master' ORDER BY id LIMIT 1; "
            "SELECT c.id INTO source_client_id FROM client c JOIN realm r ON r.id = c.realm_id "
            "WHERE c.client_id = 'realm-management' AND r.name <> 'master' ORDER BY c.id LIMIT 1; "
            "IF master_realm_id IS NULL OR source_client_id IS NULL THEN "
            "RAISE EXCEPTION 'retained realm-management source or master realm is missing'; END IF; "
            "SELECT id INTO target_client_id FROM client WHERE client_id = 'realm-management' AND realm_id = master_realm_id; "
            "IF target_client_id IS NULL THEN "
            "target_client_id := md5('mosip-sandbox-kit:realm-management:' || master_realm_id); "
            "SELECT string_agg(format('%I', column_name), ', ' ORDER BY ordinal_position) INTO client_columns "
            "FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'client' "
            "AND column_name NOT IN ('id', 'client_id', 'realm_id'); "
            "EXECUTE format('INSERT INTO client (id, client_id, realm_id, %s) "
            "SELECT %L, %L, %L, %s FROM client source "
            "WHERE source.id = %L AND NOT EXISTS "
            "(SELECT 1 FROM client existing WHERE existing.client_id = %L AND existing.realm_id = %L)', "
            "client_columns, target_client_id, 'realm-management', master_realm_id, client_columns, "
            "source_client_id, 'realm-management', master_realm_id); "
            "END IF; "
            "SELECT id INTO target_client_id FROM client WHERE client_id = 'realm-management' AND realm_id = master_realm_id; "
            "IF target_client_id IS NULL THEN RAISE EXCEPTION 'master realm-management client was not restored'; END IF; "
            "CREATE TEMP TABLE retained_role_map (source_id text PRIMARY KEY, target_id text NOT NULL) ON COMMIT DROP; "
            "SELECT string_agg(format('%I', column_name), ', ' ORDER BY ordinal_position) INTO role_columns "
            "FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'keycloak_role' "
            "AND column_name NOT IN ('id', 'realm_id', 'client'); "
            "INSERT INTO retained_role_map (source_id, target_id) "
            "SELECT source.id, COALESCE(target.id, md5('mosip-sandbox-kit:master-role:' || source.name)) "
            "FROM keycloak_role source LEFT JOIN keycloak_role target ON target.name = source.name "
            "AND ((target.client = target_client_id AND target.realm_id = master_realm_id) "
            "OR target.client_realm_constraint = source.client_realm_constraint) "
            "WHERE source.client = source_client_id AND source.client_role = true; "
            "EXECUTE format('INSERT INTO keycloak_role (id, realm_id, client, %s) "
            "SELECT map.target_id, %L, %L, %s FROM keycloak_role source "
            "JOIN retained_role_map map ON map.source_id = source.id "
            "WHERE source.client = %L AND NOT EXISTS "
            "(SELECT 1 FROM keycloak_role existing WHERE existing.id = map.target_id)', "
            "role_columns, master_realm_id, target_client_id, role_columns, source_client_id); "
            "INSERT INTO composite_role (composite, child_role) "
            "SELECT parent.target_id, child.target_id FROM composite_role edge "
            "JOIN retained_role_map parent ON parent.source_id = edge.composite "
            "JOIN retained_role_map child ON child.source_id = edge.child_role "
            "WHERE NOT EXISTS (SELECT 1 FROM composite_role existing "
            "WHERE existing.composite = parent.target_id AND existing.child_role = child.target_id); "
            "INSERT INTO user_role_mapping (user_id, role_id) "
            "SELECT u.id, r.id FROM user_entity u JOIN keycloak_role r ON r.realm_id = master_realm_id "
            "AND r.name = 'admin' AND r.client_role = false "
            "WHERE u.username = 'admin' AND u.realm_id = master_realm_id "
            "AND NOT EXISTS (SELECT 1 FROM user_role_mapping m WHERE m.user_id = u.id AND m.role_id = r.id); "
            "INSERT INTO user_role_mapping (user_id, role_id) "
            "SELECT u.id, r.id FROM user_entity u JOIN keycloak_role r ON r.client = target_client_id "
            "AND r.realm_id = master_realm_id AND r.name = 'realm-admin' AND r.client_role = true "
            "WHERE u.username = 'admin' AND u.realm_id = master_realm_id "
            "AND NOT EXISTS (SELECT 1 FROM user_role_mapping m WHERE m.user_id = u.id AND m.role_id = r.id); "
            "END $$; "
            "SELECT 'iam-master-management|clients=' || count(DISTINCT c.id) || '|roles=' || count(DISTINCT r.id) "
            "|| '|mappings=' || count(DISTINCT m.role_id) FROM realm master_realm "
            "JOIN client c ON c.realm_id = master_realm.id AND c.client_id = 'realm-management' "
            "LEFT JOIN keycloak_role r ON r.client = c.id AND r.realm_id = master_realm.id "
            "AND r.name = 'realm-admin' AND r.client_role = true "
            "LEFT JOIN user_entity u ON u.username = 'admin' AND u.realm_id = master_realm.id "
            "LEFT JOIN user_role_mapping m ON m.user_id = u.id AND m.role_id = r.id "
            "WHERE master_realm.name = 'master'; "
            "SELECT CASE WHEN EXISTS (SELECT 1 FROM user_entity u "
            "JOIN user_role_mapping m ON m.user_id = u.id "
            "JOIN keycloak_role r ON r.id = m.role_id "
            "JOIN client c ON c.id = r.client "
            "JOIN realm rr ON rr.id = c.realm_id "
            "WHERE u.username = 'admin' AND rr.name = 'master' "
            "AND c.client_id = 'realm-management' AND r.realm_id = c.realm_id "
            "AND r.name = 'realm-admin' AND r.client_role = true) "
            "THEN 'iam-admin-authority-present' ELSE 'iam-admin-authority-missing' END; "
        )
        output = self.kube.call('main', ['exec', '-n', 'keycloak', pod, '--', 'sh', '-ec',
            'PGPASSWORD="$POSTGRES_PASSWORD" psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "$1"',
            'keycloak-admin-repair', sql])
        if b'iam-admin-authority-present' not in output.split():
            raise ValueError('Keycloak admin authority repair did not verify')
        self.kube.call('main', ['delete', 'pod', keycloak_pod, '-n', 'keycloak', '--wait=true', '--timeout=120s'])
        deadline = time.monotonic() + 300
        while True:
            current = self.kube.obj('main', ['get', 'pods', '-n', 'keycloak', '-o', 'json'])
            ready = [row for row in current.get('items', [])
                     if row.get('metadata', {}).get('labels', {}).get('app.kubernetes.io/name') == 'keycloak'
                     and row.get('metadata', {}).get('labels', {}).get('app.kubernetes.io/instance') == 'keycloak'
                     and row.get('status', {}).get('phase') == 'Running'
                     and any(condition.get('type') == 'Ready' and condition.get('status') == 'True'
                             for condition in row.get('status', {}).get('conditions', []))]
            if len(ready) == 1:
                break
            if time.monotonic() >= deadline:
                raise ValueError('Keycloak did not become ready after the reviewed admin repair restart')
            time.sleep(5)
        self._iam_repaired = True

    def misp_report(self):
        from esignet_misp import verify
        return verify(self.partner_database, self.database, self.certificate_database, self.kube,
            self.iam_collector(), self.commands, self.state_owners.get(('kubernetes_secret_v1', 'esignet-misp-onboarder-key')),
            'esignet-partner-'+self.config['initializer_input']['sha256'])

    def sealed_misp(self):
        record = InitializationRecord(self.commands, 'esignet-partner', self.generation)
        record.path = self.commands.work/(next_read_phase(self.commands, 'esignet-partner-readback')+'.json')
        record.restore()
        if not record.path.exists(): raise ValueError('Native MISP initialization receipt is missing')
        prior = decode_json(record.path.read_bytes())
        binding = {'environment': self.commands.environment, 'version': 'esignet-partner-'+self.config['initializer_input']['sha256'],
                   'inputs_sha256': self.config['initializer_input']['sha256']}
        with self.database_session(): raw = self.misp_report()
        if prior.get('binding') != binding or prior.get('status') != 'verified' or prior.get('report_sha256') != digest(raw):
            raise ValueError('Issued MISP outcome differs from its durable initialization receipt')
        return decode_json(raw)

    def dependencies(self, collect_only=False):
        """Collect live evidence again, including the sealed licence after onboarding."""
        iam = verify_iam(self.iam_collector(), self.obj(self.config['iam_contract'], private=False))
        with self.database_session():
            database = decode_json(verify_database(self.database, self.obj(self.config['schema_contract'], private=False), 'esignet-dependencies'))
        handoff = initialization_handoff(self.commands.environment, self.lock_raw, database, iam)
        if self.phase in ('licensing', 'services', 'verify'):
            handoff['misp'] = self.sealed_misp()
        # This record must already have been collected and bound by the separate
        # verification handoff used to prepare/review the services saved plan.
        if collect_only:
            path = self.commands.work/'esignet-initialization-handoff.json'
            with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream: json.dump(handoff, stream)
            return {'path': str(path), 'sha256': digest(path.read_bytes())}
        if self.obj(self.config['initialization_handoff']) != handoff:
            raise ValueError('Actual eSignet DB/IAM handoff differs from the reviewed services inputs')

    def fresh(self):
        if self.phase == 'database': return prove_database_fresh(self.admin)
        from esignet_misp import fresh
        return fresh(self.partner_database, self.iam_collector())

    def record_status(self, stage):
        record = InitializationRecord(self.commands, stage, self.generation)
        record.path = self.commands.work/(next_read_phase(self.commands, 'esignet-diagnosis-'+stage)+'.json')
        record.restore()
        return decode_json(record.path.read_bytes()).get('status') if record.path.exists() else 'absent'

    def partner_diagnosis(self):
        """Read-only counts and booleans for an interrupted partner continuation."""
        from esignet_misp import diagnose
        from esignet_partner_recovery import JOB
        with self.database_session():
            result = diagnose(self.partner_database, self.database, self.certificate_database, self.kube, self.iam_collector(),
                              self.state_owners.get(('kubernetes_secret_v1', 'esignet-misp-onboarder-key')))
        result['resume_job_present'] = bool(self.kube.call('main', ['get', 'job', JOB, '-n', 'esignet', '--ignore-not-found', '-o', 'name']).strip())
        result['receipt_status'] = self.record_status('esignet-partner')
        result['continuation_marker_status'] = self.record_status('esignet-partner-recovery')
        return result

    def run(self, action):
        if action not in ('deploy', 'reapply', 'verify', 'inspect', 'recover'):
            raise ValueError('Capability operations do not support capacity, cleanup or lifecycle actions')
        self.action = action
        inspection = self.inspect()
        if not inspection['execution_allowed']:
            if action == 'inspect': return inspection
            raise ValueError('Capability execution blocked: '+inspection['next_action'])
        if action == 'inspect':
            if self.phase == 'partner' and self.config.get('partner_diagnosis') is True:
                inspection['partner_diagnosis'] = self.partner_diagnosis()
            if self.phase == 'iam' and not self.config.get('iam_change_plan'):
                inspection['iam_change_plan'] = self.write_iam_change_plan()
            return inspection
        baseline = self.config['baseline_contract']; self.read(baseline)
        ReleaseCollector(self.kube, baseline['path'], baseline['sha256'], convergence_seconds=self.convergence_seconds(),
                             kit_workloads=reference_kit_workloads(self.commands.environment, 'main')).verify()
        if action == 'recover' and self.phase not in INITIALIZER:
            raise ValueError('Capability recovery only verifies interrupted initializer outcomes')
        with initializer_scope(self.phase):
            decoded = self.plan.verify_binary('esignet-'+self.phase+'-preflight')
            planned = assert_phase_plan(decoded, self.phase, self.commands.environment)
            assert_phase_inputs(decoded, self.phase, self.commands.environment, self.config['lock'])
        if self.phase == 'iam' and action != 'verify':
            if action != 'deploy':
                raise ValueError('IAM repair requires a separately reviewed deploy, never implicit reapply')
            from esignet_iam import apply
            result = apply(self.iam_collector(), self.obj(self.config['iam_contract'], private=False),
                self.obj(self.config['iam_change_plan']), self.commands.environment,
                allowed=self.config.get('iam_apply_allowed') is True)
            return dict(inspection, **result)
        if action == 'verify' and self.phase not in INITIALIZER:
            if any(r.get('mode') == 'managed' and r['change']['actions'] != ['no-op'] for r in decoded['resource_changes']):
                raise ValueError('Verify requires a converged no-change capability plan')
            if self.phase in ('dependencies', 'licensing'):
                return dict(inspection, initialization_handoff=self.dependencies(collect_only=True), runtime_accepted=False)
            if self.phase in ('bootstrap', 'services', 'verify'): self.dependencies()
            self.verify()
            return dict(inspection, verified=True, runtime_accepted=False, **self.ida_outcome())
        if self.phase in INITIALIZER:
            if self.phase == 'database': self.admit_database()
            if self.phase == 'partner' and action != 'recover': self.dependencies()
            self.read(self.config['initializer_input'])
            actual = decoded.get('variables', {}).get('esignet_initializers', {}).get('value', {}).get(self.phase, {})
            if (actual.get('input') != self.config['initializer_input'] or
                    actual.get('lock_path') != self.config['lock']['path']):
                raise ValueError('Initializer receipt input differs from the actual saved-plan variables')
            with self.database_session(), initializer_scope(self.phase):
                record = InitializationRecord(self.commands, 'esignet-'+self.phase, self.generation)
                recovery_apply = None
                recovery_binding = None
                if action == 'recover' and self.phase == 'partner' and self.config.get('partner_resume_allowed') is True:
                    from esignet_partner_recovery import resume
                    recovery_apply = lambda: resume(self)
                    recovery_binding = {'environment': self.commands.environment, 'version': self.version(),
                                        'inputs_sha256': self.config['initializer_input']['sha256']}
                result = initialize_stage(action, self.plan, record, self.version(), self.config['initializer_input']['sha256'], self.fresh, self.verify,
                                          recovery_apply=recovery_apply, recovery_binding=recovery_binding,
                                          immutable_report=self.phase == 'partner')
            return dict(inspection, initialization=result, runtime_accepted=False)
        if self.phase in ('dependencies', 'licensing', 'verify'):
            raise ValueError('Dependency collection and verify phases cannot apply a plan')
        if self.phase in ('bootstrap', 'services'):
            self.dependencies()
            from esignet_capacity import admit
            requirements = self.obj(self.config['capacity_requirements'])
            nodes = self.kube.obj('main', ['get', 'nodes'])
            pods = self.kube.obj('main', ['get', 'pods', '--all-namespaces'])
            admit(nodes, pods, requirements, self.config['lock']['sha256'])
        # No VM changes or implicit resume. Recheck live power/auth/ownership at apply boundary.
        current = self.inspect()
        if not current['execution_allowed']: raise ValueError('Environment changed before capability apply')
        if planned['changed_owners'] == 0:
            self.refresh_config_consumers()
            self.seed_ida_credential_path()
            self.verify()
            return dict(current, already_present=True, applied=False, additional_vms=0, runtime_accepted=False, **self.ida_outcome())
        self.plan.apply('esignet-'+self.phase+'-'+action)
        self.refresh_config_consumers()
        self.seed_ida_credential_path()
        self.verify()
        return dict(current, applied=True, additional_vms=0, runtime_accepted=False, **self.ida_outcome())

    # Consumer namespace -> the namespace whose current pods mark the change it must pick up.
    # IDA and resident read `mosip.esignet.host` from the config server only at startup; PMS caches its
    # mosip-pms-client token, issued before the IAM phase added the client-management scopes eSignet requires.
    CONFIG_CONSUMERS = {'ida': 'config-server', 'resident': 'config-server', 'pms': 'esignet'}

    def refresh_config_consumers(self):
        """Restart the consumers whose pods started before the change they depend on."""
        if self.phase not in ('integration', 'services'):
            return
        def started(pods):
            return sorted(p['status']['startTime'] for p in pods if p.get('status', {}).get('startTime'))
        references = {}
        for source in sorted(set(self.CONFIG_CONSUMERS.values())):
            running = [p for p in self.kube.obj('main', ['get', 'pods', '-n', source])['items'] if p.get('status', {}).get('phase') == 'Running']
            if running:
                references[source] = started(running)[-1]
        if 'config-server' not in references:
            raise ValueError('The config server must be running before its consumers are refreshed')
        since = references['config-server']
        restarted = []
        for namespace, source in self.CONFIG_CONSUMERS.items():
            if source not in references:
                continue  # eSignet is not running yet in this phase.
            for deployment in self.kube.obj('main', ['get', 'deployments', '-n', namespace])['items']:
                name = deployment['metadata']['name']
                selector = ','.join(k+'='+v for k, v in sorted(deployment['spec']['selector']['matchLabels'].items()))
                starts = started(self.kube.obj('main', ['get', 'pods', '-n', namespace, '-l', selector])['items'])
                if starts and starts[0] < references[source]:
                    self.kube.call('main', ['rollout', 'restart', 'deployment/'+name, '-n', namespace])
                    restarted.append((namespace, name))
        kubeconfig = '--kubeconfig=' + str(Path(self.kube.kubeconfigs['main']['path']).absolute())
        for namespace, name in restarted:
            self.commands.invoke(next_read_phase(self.commands, 'config-consumer-rollout'),
                                 [self.kube.kubectl, kubeconfig, 'rollout', 'status', 'deployment/'+name, '-n', namespace, '--timeout=900s'], timeout=960)
        self.config_refresh = {'config_server_started': since, 'restarted': [n+'/'+d for n, d in restarted]}
        (self.commands.work/'esignet-config-consumers.json').write_text(json.dumps(self.config_refresh, indent=2))
        return self.config_refresh

    def write_iam_change_plan(self):
        """Read-only: the reviewed IAM changes against the live realms, for the next IAM review to bind."""
        from esignet_iam import collect, plan
        contract = self.obj(self.config['iam_contract'], private=False)
        change = plan(collect(self.iam_collector(), contract), contract, self.commands.environment)
        path = self.commands.work/'esignet-iam-change-plan.json'
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            json.dump(change, stream, indent=2)
        return {'path': str(path), 'sha256': digest(path.read_bytes()), 'actions': len(change['actions'])}

    def seed_ida_credential_path(self):
        """Guarded services step: seed only an empty IDA salt table, rerun the onboarder ida module only when
        its keymanager certificates are missing, then verify."""
        if self.phase != 'services':
            return
        from esignet_journey import Journey
        from ida_credential_path import IdaCredentialPath
        self.ida_seeding = IdaCredentialPath(self).ensure(rerun_ida_module=Journey(self, self.commands).upload_ida_certificates)

    def ida_outcome(self):
        outcome = {}
        if hasattr(self, 'config_refresh'): outcome['config_refresh'] = self.config_refresh
        if hasattr(self, 'ida_seeding'): outcome['ida_seeding'] = self.ida_seeding
        if hasattr(self, 'ida_credential_path'): outcome['ida_credential_path'] = self.ida_credential_path
        return outcome


def execute(action, review, commands):
    operation = Operation(commands, review)
    try:
        result = operation.run(action)
        return dict(result, action=action, stages=['mosip'], capacity_applied=False)
    finally:
        for path in getattr(operation, '_iam_token_paths', []):
            path.unlink(missing_ok=True)


def before_apply(plan, decoded):
    operation = getattr(plan, '_capability_operation', None)
    if type(operation) is not Operation or operation.plan is not plan:
        raise ValueError('Capability applies must run through the guarded operation dispatcher')
    current = operation.inspect()
    if not current['execution_allowed']:
        raise ValueError('Capability apply blocked by fresh environment/ownership inspection')
    if operation.phase in ('bootstrap', 'services'):
        operation.dependencies()
    if operation.phase == 'partner' and any(r.get('mode') == 'managed' and r['change']['actions'] == ['create'] for r in decoded.get('resource_changes', [])):
        if operation.fresh() is not True: raise ValueError('Native MISP destination changed before initialization apply')
    assert_phase_plan(decoded, operation.phase, operation.commands.environment)
    assert_phase_inputs(decoded, operation.phase, operation.commands.environment, operation.config['lock'])
