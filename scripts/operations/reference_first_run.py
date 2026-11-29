"""First-run handoffs around existing collectors and one-shot initialization.

Ordinary encrypted S3 records survive a runner failure. Recovery verifies actual
outcomes without applying Terraform. No new database, bucket or journal service.
"""
import contextlib
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time

from reference_initialization import run_initialization, _verify
from reference_runtime import read_bound, decode_json, digest
from reference_collectors import reference_kit_workloads, KubernetesCollector
from reference_postgres import PostgresCollector, SchemaSetCollector, ClusterPostgresClient
from reference_masterdata import MasterdataCollector
from reference_iam import IAMCollector, ORIGIN
import rancher_http
import rancher_integration

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity
import diag_safety

REF = reference_identity()

EGRESS_COMMAND = 'wget -q --spider --timeout=20 --tries=1 https://github.com https://registry.k8s.io/v2/pause/manifests/3.9'
ACCOUNT = REF['account']
BUCKET = REF['bucket']


class InitializationRecord:
    """One environment/generation record in the existing versioned state bucket."""
    def __init__(self, commands, stage, generation, run=subprocess.run):
        if stage not in ('observation', 'platform', 'mosip', 'esignet-database', 'esignet-partner', 'esignet-partner-recovery') or len(generation) != 64:
            raise ValueError('Explicit initialization stage and cluster generation required')
        self.commands, self.stage, self.run = commands, stage, run
        self.environment = commands.environment
        self.path = commands.work / (stage + '-initialization.json')
        self.key = 'environments/' + self.environment + '/initialization/' + generation + '/' + stage + '.json'
        self.etag = None

    def aws(self, arguments):
        if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + self.environment or self.commands.now() >= self.commands.expiry:
            raise ValueError('Initialization record requires the live guard and deadline')
        return self.run(['aws', '--region', REF['region'], '--no-cli-pager', 's3api', *arguments,
                         '--bucket', BUCKET, '--key', self.key, '--expected-bucket-owner', ACCOUNT,
                         '--output', 'json'], capture_output=True, check=False, timeout=30)

    def restore(self):
        if self.path.exists(): raise ValueError('Use a fresh command directory')
        result = self.aws(['get-object', str(self.path)])
        if result.returncode:
            # Only a definite missing object is absence. Access/network errors stop.
            if b'(NoSuchKey)' not in result.stderr: raise RuntimeError('Initialization record read failed')
            self.path.unlink(missing_ok=True)
            return
        self.path.chmod(0o600)
        decode_json(self.path.read_bytes())
        self.etag = json.loads(result.stdout)['ETag']

    def publish(self):
        condition = ['--if-match', self.etag] if self.etag else ['--if-none-match', '*']
        result = self.aws(['put-object', '--body', str(self.path), '--server-side-encryption', 'AES256', *condition])
        if result.returncode: raise RuntimeError('Initialization record persistence failed; do not retry initialization')
        self.etag = json.loads(result.stdout)['ETag']


def initialize_stage(action, plan, record, version, inputs_sha256, prove_fresh, verify, recovery_apply=None, recovery_binding=None, immutable_report=False):
    """Persist started before mutation; interrupted runs may only verify/reconcile."""
    record.restore()
    environment = record.environment
    binding = {'environment': environment, 'version': version, 'inputs_sha256': inputs_sha256}
    if action == 'recover':
        if not record.path.exists(): raise ValueError('Recovery requires a retained initialization record')
        prior = decode_json(record.path.read_bytes())
        expected = recovery_binding if recovery_apply is not None else binding
        if (recovery_apply is not None and (not isinstance(expected, dict) or
                expected.get('environment') != binding['environment'] or expected.get('inputs_sha256') != inputs_sha256)):
            raise ValueError('Repair must retain the original environment and initializer inputs')
        if prior.get('binding') != expected or prior.get('status') not in ('started', 'verified'):
            raise ValueError('Initialization recovery binding differs')
        if recovery_apply is not None:
            if record.stage not in ('observation', 'platform', 'mosip', 'esignet-partner') or prior['status'] != 'started':
                raise ValueError('Scoped repair requires its interrupted started record')
            recovery_apply()
        raw = verify(); _verify(raw, version)
        if immutable_report and prior['status'] == 'verified' and prior.get('report_sha256') != digest(raw):
            raise ValueError('Previously verified initialization outcome changed; explicit reconciliation required')
        record.path.write_text(json.dumps({'binding': binding, 'status': 'verified', 'report_sha256': digest(raw)}))
        record.publish()
        return {'initialized': False, 'recovered': True}
    if action != 'deploy' and not record.path.exists():
        raise ValueError('Only first deploy may create an initialization record')
    existed = record.path.exists()
    if existed:
        from reference_bootstrap import assert_bootstrap_reapply
        assert_bootstrap_reapply(plan.verify_binary(record.stage + '-record-check'))
    def apply_once():
        record.publish()  # run_initialization has already fsynced the started file.
        plan.apply(record.stage + '-first-initialization')
    result = run_initialization(record.path, environment, version, inputs_sha256, prove_fresh, apply_once, verify, immutable_report=immutable_report)
    if not existed: record.publish()
    # A verified receipt never authorizes mutating initializer owners. The outer
    # dispatcher enforces no-op initialization on normal reapply before this call.
    if existed and action != 'verify':
        plan.apply(record.stage + '-verified-reapply')
        _verify(verify(), version)
    return result


# Keycloak's token endpoint answers with the OAuth 2.0 error codes of RFC 6749 plus a few of its own. Only these exact words are ever repeated:
# any other server-provided value, lowercase or not, is left out.
IAM_ERROR_CODES = frozenset({'invalid_request', 'invalid_client', 'invalid_grant', 'unauthorized_client', 'unsupported_grant_type',
                             'invalid_scope', 'access_denied', 'server_error', 'temporarily_unavailable', 'unknown_error'})
REALM_PROBE_TIMEOUT = 5          # seconds, the whole request: the diagnostic must never hold a failing run for long


SERVER_CLASSES = (('istio-envoy', 'envoy'), ('envoy', 'envoy'), ('nginx', 'nginx'), ('openresty', 'nginx'), ('keycloak', 'keycloak'), ('undertow', 'keycloak'),
                  ('wildfly', 'keycloak'))


def _answered_by(response):
    """Which layer produced a response, as a fixed word from its `server` header (never the header's text): `envoy` (the Istio gateway answered; with
    `envoy-upstream` when it forwarded the request to a backend, which only a routed request carries), `nginx` (the host proxy), `keycloak`, `other`, `none`.
    `unknown` when the headers cannot be read. Chain 45112880177 could not say whether its 404 came from the gateway, the proxy or Keycloak."""
    try:
        headers = {str(k).lower(): str(v).lower() for k, v in response.headers.items()}
        server = headers.get('server', '')
        for needle, label in SERVER_CLASSES:
            if needle in server:
                return label + ('-upstream' if label == 'envoy' and 'x-envoy-upstream-service-time' in headers else '')
        return 'other' if server else 'none'
    except Exception:
        return 'unknown'


def _via(response):
    label = _answered_by(response)
    return '' if label == 'unknown' else ' via ' + label


def _status(value):
    return str(value) if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599 else 'unknown'


def _failure_kind(exc):
    """A fixed word for why the realm read failed, from the exception's class names; never its text."""
    names = {cls.__name__ for cls in type(exc).__mro__}
    if names & {'Timeout', 'TimeoutError', 'ReadTimeout', 'ConnectTimeout'}:
        return 'timeout'
    if 'SSLError' in names:
        return 'tls'
    if names & {'ConnectionError', 'ConnectError'}:
        return 'connection'
    return 'error'


def iam_handoff_failure(http, response):
    """The message for a refused Main IAM token request: what the server answered, never a value.

    Run 45076650658 stopped after the platform apply with only "Main IAM token handoff failed", so the retained evidence could not tell a
    refused credential (401) from a route or gateway that was not serving Keycloak (404, 502, 503) or a realm still starting. The message
    now carries the token endpoint's HTTP status, Keycloak's `error` code only when it is one of IAM_ERROR_CODES, and the status of one
    unauthenticated read of the master realm bounded by REALM_PROBE_TIMEOUT. It never includes a response body, a header, a URL, an
    exception's text or a credential, and no failure inside it can replace the original error."""
    try:
        detail = 'token HTTP ' + _status(getattr(response, 'status_code', None)) + _via(response)
        try:
            code = response.json().get('error')
            if isinstance(code, str) and code in IAM_ERROR_CODES:
                detail += ' ' + code
        except Exception:
            pass
        try:
            realm = http.get(ORIGIN + '/auth/realms/master', timeout=REALM_PROBE_TIMEOUT)
            detail += '; realm HTTP ' + _status(getattr(realm, 'status_code', None)) + _via(realm)
        except Exception as exc:
            detail += '; realm read ' + _failure_kind(exc)
        return 'Main IAM token handoff failed (' + detail + ')'
    except Exception:
        return 'Main IAM token handoff failed'


def handoff_lock_accepted(handoff, lock_sha256, lock, generation):
    """The Rancher handoff names the lock it was produced under. It is accepted under the current lock, or under a predecessor the current lock lists in
    `reference_execution_preparation.handoff_lock_lineage` FOR THE SAME CLUSTER GENERATION: a later fix to a source-pinned file changes the lock's own hash, and a held
    environment's handoff (written once, at its setup) cannot be rewritten. Found live (chain-45256486141, 24 Nov): the first pinned-source fix after the setup refused it.
    An entry is {'lock_sha256': <64 hex>, 'generation': <64 hex digest of that environment's cluster identities>}; a handoff for any other generation, or with any other
    lock hash, is refused. A normal chain writes its handoff under its own lock and never needs an entry."""
    recorded = handoff.get('lock_sha256') if isinstance(handoff, dict) else None
    if not isinstance(recorded, str) or not recorded:
        return False
    if recorded == lock_sha256:
        return True
    prep = lock.get('reference_execution_preparation') if isinstance(lock, dict) else None
    lineage = prep.get('handoff_lock_lineage') if isinstance(prep, dict) else None
    if not isinstance(lineage, list) or not isinstance(generation, str) or not generation:
        return False
    return any(isinstance(e, dict) and set(e) == {'lock_sha256', 'generation'} and e['lock_sha256'] == recorded and e['generation'] == generation for e in lineage)


def handoff_acceptable(handoff, uids, lock_sha256, lock, generation):
    """Every condition the main platform and MOSIP stages place on the handoff: the same cluster identities, an accepted lock, and the Rancher proofs."""
    return (isinstance(handoff, dict) and handoff.get('cluster_uids') == uids and handoff_lock_accepted(handoff, lock_sha256, lock, generation)
            and handoff.get('saml_configuration_verified') is True and handoff.get('rancher_cluster_active') is True and handoff.get('generated_images_verified') is True)


class FirstRun:
    """Concrete platform/schema/IAM and MOSIP/masterdata adapters, no callback registry."""
    def __init__(self, commands, stage, review):
        self.commands, self.stage, self.review = commands, stage, review
        self.config = review['bootstrap']
        self.bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in review['bound_files']}
        k = self.config['kubernetes']
        self.read(k['kubectl'], False)
        for record in k['kubeconfigs'].values(): self.read(record)
        self.kube = KubernetesCollector(commands, k['kubectl']['path'], k['kubeconfigs'])
        self.uids = k['cluster_uids']
        if set(self.uids) != {'main', 'observ'} or any(not isinstance(v, str) or not v for v in self.uids.values()):
            raise ValueError('Both authenticated cluster identities required')
        self.generation = digest(json.dumps(self.uids, sort_keys=True).encode())
        self.lock_record = self.config['lock']
        self.lock = self.obj(self.lock_record, False)
        if self.lock_record['sha256'] != digest((Path(__file__).resolve().parents[2] / 'upstream-lock.json').read_bytes()):
            raise ValueError('Bootstrap lock differs from current Kit source')
        self.identity()
        if stage in ('rancher', 'observation'):
            self.http = self.http_client(self.config['http'], rancher_http.HOSTS)
            if stage == 'observation':
                self.credentials = self.obj(self.config['observation_credentials'])
                self.version = digest(json.dumps(self.lock['observation_bootstrap'], sort_keys=True).encode())
            return
        handoff = self.obj(self.config['rancher_handoff'])
        if not handoff_acceptable(handoff, self.uids, self.lock_record['sha256'], self.lock, self.generation):
            raise ValueError('Main platform and MOSIP require the actual preceding Rancher handoff')
        if stage == 'platform':
            variables = decode_json(read_bound(review['tfvars_path'], review['tfvars_sha256']))
            reference = variables['reference']
            if reference.get('stage', 'complete') != 'complete':
                raise ValueError('Main platform requires the complete stage')
            monitoring = self.obj(reference['prerequisites']['inputs']['rancher-monitoring'])
            if any(monitoring['sets'].get(k) != handoff['cluster_id'] for k in ('global.cattle.clusterId', 'grafana.global.cattle.clusterId')):
                raise ValueError('Monitoring must use the actual Rancher cluster ID')
        pg = self.config['postgres']
        self.read(pg['service_file'])
        path = str(Path(pg['service_file']['path']).absolute())
        if any(k.startswith('PG') and k != 'PGSERVICEFILE' for k in os.environ):
            raise ValueError('Inherited libpq overrides are unsupported')
        os.environ['PGSERVICEFILE'] = path
        self.postgres_client = ClusterPostgresClient(self.kube, commands, path, pg['service_file']['sha256'], self.lock) if pg.get('in_cluster') else None
        def collector(service): return PostgresCollector(commands, path, pg['service_file']['sha256'], service,
            command_prefix=self.postgres_client.prefix if self.postgres_client else None)
        if stage == 'platform':
            contracts = self.obj(self.config['schemas'], False)
            self.schemas = SchemaSetCollector(self.config['schemas']['path'], self.config['schemas']['sha256'],
                self.lock_record['path'], self.lock_record['sha256'],
                {db: collector(pg['services'][db]) for db in contracts['contracts']}, collector(pg['freshness_service']))
            self.iam_contract = self.obj(self.config['iam_contract'], False)
            self.credentials = self.obj(self.config['external_credentials'])
            self.http = self.http_client(self.config['http'], {'iam.' + REF['domain']})
            self.version = digest((self.schemas.version + self.iam_contract['version']).encode())
        elif stage == 'mosip':
            for field in ('contract', 'schema'): self.read(self.config['masterdata'][field], False)
            m = self.config['masterdata']
            self.masterdata = MasterdataCollector(collector(pg['services']['mosip_master']), m['contract'], m['schema'], self.lock_record, m['window'])
            self.version = self.masterdata.version
        else: raise ValueError('Unknown initialization stage')

    def database_session(self):
        client = getattr(self, 'postgres_client', None)
        return client.session() if client else contextlib.nullcontext()

    def read(self, record, private=True):
        if (str(Path(record['path']).absolute()), record['sha256']) not in self.bound:
            raise ValueError('Bootstrap input absent from saved-plan binding')
        return read_bound(record['path'], record['sha256'], private=private)

    def obj(self, record, private=True): return decode_json(self.read(record, private))

    def http_client(self, config, hosts):
        artifact_record = self.obj(config['record'], False)
        if config['record']['sha256'] != self.lock['observation_bootstrap']['http_artifacts_sha256']:
            raise ValueError('HTTP dependencies differ from the lock')
        for wheel in artifact_record['wheels']:
            self.read({'path': str(Path(config['artifacts']) / (wheel['sha256'] + '.whl')), 'sha256': wheel['sha256']}, False)
        destination = self.commands.work / 'http'
        if not destination.exists():
            rancher_http.prepare(artifact_record, Path(config['artifacts']), destination)
        return rancher_http.consumer(destination, allowed_hosts=hosts)

    def identity(self):
        for cluster, uid in self.uids.items():
            if self.kube.obj(cluster, ['get', 'namespace', 'kube-system'])['metadata']['uid'] != uid:
                raise ValueError('Bootstrap target cluster identity differs')

    def prove_fresh(self):
        self.identity()
        if self.stage == 'mosip':
            self.masterdata.prove_fresh(); self.egress('main'); return True
        if self.stage == 'platform': self.schemas.prove_fresh()
        # Both bundled Keycloak databases must receive new PVCs. Reject old or
        # released claims too; an absent pod is not a fresh storage assertion.
        for cluster in (('observ',) if self.stage == 'observation' else ('main',)):
            raw = self.kube.call(cluster, ['get', 'namespace', 'keycloak', '--ignore-not-found', '-o', 'json'])
            if raw.strip(): raise ValueError('Keycloak namespace already exists; reconcile instead of initializing')
            volumes = self.kube.obj(cluster, ['get', 'persistentvolumes'])
            if any(p.get('spec', {}).get('claimRef', {}).get('namespace') == 'keycloak' for p in volumes['items']):
                raise ValueError('Retained Keycloak volume prevents first initialization')
        self.egress('observ' if self.stage == 'observation' else 'main')
        return True

    def verify(self):
        self.identity()
        if self.stage == 'observation': return self.verify_observation()
        # Reported however the verification ends. The MOSIP check comes long after the Job's own deadline, so a Job still unfinished at the platform check
        # shows its final result there.
        try:
            return self.verify_mosip() if self.stage == 'mosip' else self.verify_platform()
        finally:
            self.report_logging_initializer()

    def verify_platform(self):
        self.wait_platform_initializers()
        schema = self.schemas.verify()
        # Obtain a short-lived token only after the actual Main Keycloak exists.
        response = self.http.post(ORIGIN + '/auth/realms/master/protocol/openid-connect/token',
            data={'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'admin',
                  'password': self.credentials['keycloak_admin_password']})
        if response.status_code != 200: raise RuntimeError(iam_handoff_failure(self.http, response))
        token = response.json().get('access_token')
        if not isinstance(token, str) or not token or any(c.isspace() for c in token): raise ValueError('Invalid runtime IAM token')
        path = self.commands.work / 'main-iam.token'
        with open(path, 'w', opener=lambda p,f: os.open(p,f,0o600)) as stream: stream.write(token)
        iam = IAMCollector(self.http, self.commands, path, digest(token.encode()))
        from reference_identity import IdentityCollector
        service = self.kube.obj('main', ['get', 'service', 'keycloak', '-n', 'keycloak'])
        result = IdentityCollector(iam, self.kube, self.config['iam_contract'], self.lock_record,
            self.config['external_credentials'], {'cluster_uid': self.uids['main'], 'namespace': 'keycloak',
                'service': 'keycloak', 'service_uid': service['metadata']['uid']}, self.config['http']).verify()
        return json.dumps({'status': 'verified', 'applied_version': self.version,
                           'schema_report_sha256': digest(schema), 'iam_report_sha256': digest(result)}).encode()

    def report_logging_initializer(self):
        """The Elasticsearch policy and dashboard Job is awaited by nothing and nothing reads its result. Record its state for the run summary, which warns
        when it has not succeeded. One read; it never fails or delays the stage, because a failed platform stage forces a rebuild."""
        try:
            jobs = [job for job in self.kube.obj('main', ['get', 'jobs', '-n', 'cattle-logging-system'])['items']
                    if job['metadata']['name'].startswith('kit-logging-init-')]
            names = [job['metadata']['name'] for job in jobs]
            statuses = [job.get('status') or {} for job in jobs]
            if not jobs:
                state = 'absent'
            elif any(c.get('type') == 'Failed' and c.get('status') == 'True' for s in statuses for c in s.get('conditions') or []):
                state = 'failed'
            else:
                state = 'succeeded' if all(s.get('succeeded') for s in statuses) else 'unfinished'
        except Exception:
            state = 'unreadable'
        try:
            (self.commands.work / 'logging-initializer.json').write_text(json.dumps({'state': state}))
        except (OSError, AttributeError):          # a report that cannot be written never replaces the verification's own result
            pass
        if state in ('failed', 'unfinished'):
            self._keep_logging_output(names)
        return state

    def _keep_logging_output(self, names):
        """The Job's own output, masked, beside the run's other protected files. The script writes server responses to files in the pod, so the output is the
        failing command's message. A Job stopped at its deadline has no pod left to read."""
        try:
            sections = []
            for name in sorted(names):
                try:
                    raw = self.kube.call('main', ['logs', 'job/' + name, '-n', 'cattle-logging-system', '--tail=200'])
                    text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else str(raw)
                except Exception as error:
                    text = 'The output could not be read: %s' % type(error).__name__
                sections.append('== %s ==\n%s' % (name, text.strip() or '(no output)'))
            (self.commands.work / 'logging-initializer.log').write_text(diag_safety.protect('\n'.join(sections)) + '\n')
        except Exception:
            pass

    def wait_platform_initializers(self, seconds=600, interval=10, clock=time.monotonic, sleep=time.sleep):
        """The database and Main IAM checks read what the initializer Jobs write, and a first Helm install does not wait for those Jobs. Wait until every Job in
        both namespaces has succeeded; a failed Job, or one still unfinished at the limit, fails the verification. A read that fails is tried again until the same
        limit, which stays inside the platform job's time budget. Reads only."""
        deadline = clock() + seconds
        while True:
            try:
                jobs = self.kube.obj('main', ['get', 'jobs', '-A'])['items']
            except Exception as error:
                if clock() >= deadline:
                    raise ValueError('Platform initializer Jobs could not be read for %d seconds: %s' % (seconds, type(error).__name__)) from None
                sleep(interval)
                continue
            pending = []
            for namespace in ('postgres', 'keycloak'):
                rows = [job for job in jobs if job.get('metadata', {}).get('namespace') == namespace]
                if not rows:
                    pending.append(namespace + ' (no Job yet)')
                for job in rows:
                    name, status = namespace + '/' + job['metadata']['name'], job.get('status') or {}
                    if any(c.get('type') == 'Failed' and c.get('status') == 'True' for c in status.get('conditions') or []):
                        raise ValueError('Platform initializer Job failed: ' + name)
                    if not status.get('succeeded'):
                        pending.append(name)
            if not pending:
                return
            if clock() >= deadline:
                raise ValueError('Platform initializer Jobs did not succeed in %d seconds: %s' % (seconds, ', '.join(sorted(pending))[:400]))
            sleep(interval)

    def verify_mosip(self):
        """Verify rendered Main and Observation workloads, then the master data."""
        from reference_release import ReleaseCollector
        record = self.config.get('workload_contract')
        if not isinstance(record, dict):
            raise ValueError('The reference MOSIP verification needs its reviewed workload contract')
        self.read(record)
        main_report = json.loads(ReleaseCollector(self.kube, record['path'], record['sha256'], convergence_seconds=1800,
                                                 kit_workloads=reference_kit_workloads(self.commands.environment, 'main'),
                                                 evidence_path=self.commands.work / 'mosip-workload-status.json').verify())
        observation_record = self.config.get('observation_workload_contract')
        if not isinstance(observation_record, dict):
            raise ValueError('The reference MOSIP verification needs its reviewed Observation workload contract')
        observation_raw = self.read(observation_record)
        observation_contract = json.loads(observation_raw)
        if (observation_contract.get('cluster') != 'observ' or
                observation_contract.get('cluster_uid') != 'REPLACE-WITH-LIVE-CLUSTER-UID' or
                not observation_contract.get('resources')):
            raise ValueError('The reviewed Observation workload contract has an unexpected cluster identity')
        observation_contract['cluster_uid'] = self.uids['observ']
        observation_path = self.commands.work / 'observation-workload-contract.json'
        fd = os.open(observation_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        observation_bytes = (json.dumps(observation_contract, indent=2) + '\n').encode()
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(observation_bytes)
        except BaseException:
            observation_path.unlink(missing_ok=True)
            raise
        try:
            observation_report = json.loads(ReleaseCollector(
                self.kube, str(observation_path), digest(observation_bytes), convergence_seconds=1800,
                kit_workloads=reference_kit_workloads(self.commands.environment, 'observ'),
                evidence_path=self.commands.work / 'observation-workload-status.json').verify())
        finally:
            observation_path.unlink(missing_ok=True)
        report = {'status': 'verified', 'main': main_report, 'observation': observation_report,
                  'workloads': main_report['workloads'] + observation_report['workloads'],
                  'reviewed_observation_contract_sha256': observation_record['sha256'],
                  'observation_cluster_uid': self.uids['observ'], 'runtime_accepted': False}
        path = self.commands.work / 'mosip-workload-verification.json'
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream: json.dump(report, stream, indent=2)
        masterdata = self.masterdata.verify()
        self.workload_verification = {'workload_contract_verified': True, 'workloads': len(report['workloads']), 'runtime_accepted': False}
        return json.dumps({'status': 'verified', 'applied_version': self.version, 'workloads': len(report['workloads']),
                           'masterdata_report_sha256': digest(masterdata)}).encode()

    def refresh_rancher_runtime(self, existing_only=False):
        config = self.config
        if config.get('bootstrap_access'):
            from rancher_runtime import collect
            def record(label, value):
                path = self.commands.work / 'rancher-runtime-diagnostics.jsonl'
                with open(path, 'a', opener=lambda p,f: os.open(p,f,0o600)) as stream:
                    stream.write(json.dumps({'phase': label, 'response': value}) + '\n')
            token, registration, manifest = collect(self.http, self.obj(config['bootstrap_access']), record, existing_only=existing_only)
            for field, name, raw in [('token', 'rancher-api.token', token.encode()),
                                     ('registration', 'rancher-registration.json', json.dumps(registration).encode()),
                                     ('import_manifest', 'rancher-import.yaml', manifest)]:
                path = self.commands.work / name
                with open(path, 'xb', opener=lambda p,f: os.open(p,f,0o600)) as stream: stream.write(raw)
                config[field] = {'path': str(path), 'sha256': digest(raw)}
                self.bound.add((str(path), digest(raw)))

    def rancher(self):
        """Execute existing pinned SAML classes and reviewed import recipe."""
        self.identity()
        config = self.config
        self.refresh_rancher_runtime()
        for field in ('admin_identity', 'token', 'signing_key', 'signing_certificate', 'registration'):
            self.read(config[field])
        credentials = rancher_integration.bind_runtime_configuration(self.commands,
            config['admin_identity']['path'], config['admin_identity']['sha256'],
            config['token']['path'], config['token']['sha256'])
        self.configure_rancher_generated(credentials['rancher_token'])
        saml = rancher_integration.reconcile(self.http, credentials, Path(config['signing_key']['path']),
            Path(config['signing_certificate']['path']), self.commands.work / 'saml')
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
        from render_reference_charts import documents
        def apply(objects):
            self.kube.call('main', ['apply', '-f', str(self.manifest(objects))])
        def rollout(namespace, name, timeout):
            # KubernetesCollector has a short read timeout; rollout itself gets
            # its reviewed wait bound through the existing command executor.
            k = self.kube.kubeconfigs['main']
            self.read(k)
            self.commands.invoke('rancher-agent-rollout', [self.kube.kubectl,
                '--kubeconfig=' + k['path'], '-n', namespace, 'rollout', 'status',
                'deployment/' + name, '--timeout=' + str(timeout) + 's'], timeout=timeout + 30)
        try:
            imported = rancher_integration.reconcile_import(self.http, credentials['rancher_token'],
                self.obj(config['registration']), self.lock, apply, rollout, documents, self.rancher_status, self.read_rancher_agent)
        except Exception:
            with contextlib.suppress(Exception):
                self.kube.call('main', ['get','pods','-n','cattle-system','-o','json'])
                self.kube.call('main', ['logs','deployment/cattle-cluster-agent','-n','cattle-system','--all-containers=true','--tail=100'])
            raise
        snapshots = self.generated_images()
        return self.rancher_handoff(imported, saml['saml_configuration_verified'], snapshots)

    def configure_rancher_generated(self, token):
        """Use Rancher's native inputs; never install competing controller charts."""
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
        from build_rancher_system_inputs import compile_system_inputs
        from pin_manifest_images import ownership_labels
        values = compile_system_inputs(self.lock)
        shell, = [r['value'] for r in values['root_environment'] if r['name'] == 'CATTLE_SHELL_IMAGE']
        headers = {'Authorization': 'Bearer ' + token}
        url = rancher_integration.HOST + '/v3/settings/shell-image'
        response = self.http.get(url, headers=headers)
        if response.status_code != 200: raise RuntimeError('Rancher shell-image setting lookup failed')
        if response.json().get('value') != shell:
            response = self.http.put(url, headers=headers, json={'name': 'shell-image', 'value': shell})
            if response.status_code != 200: raise RuntimeError('Rancher shell-image setting update failed')
        if self.http.get(url, headers=headers).json().get('value') != shell:
            raise ValueError('Rancher shell-image setting was not retained')
        labels = ownership_labels(REF['id'])
        existing = self.kube.call('main', ['get','configmap','rancher-config','-n','cattle-system','--ignore-not-found','-o','json'])
        if existing and any(json.loads(existing).get('metadata',{}).get('labels',{}).get(k) != v for k,v in labels.items()):
            raise ValueError('Downstream rancher-config belongs to another owner')
        objects = [
            {'apiVersion':'v1','kind':'Namespace','metadata':{'name':'cattle-system','labels':labels}},
            {'apiVersion':'v1','kind':'ConfigMap','metadata':{'name':'rancher-config','namespace':'cattle-system','labels':labels},
             'data':{'rancher-webhook':json.dumps(values['controller_values']['rancher-webhook'],sort_keys=True)}}]
        path = self.commands.work / 'rancher-downstream-values.json'
        with open(path,'x',opener=lambda p,f:os.open(p,f,0o600)) as stream:
            json.dump({'apiVersion':'v1','kind':'List','items':objects},stream)
        self.kube.call('main',['apply','-f',str(path)])

    def manifest(self, objects):
        path = self.commands.work / 'rancher-import.json'
        with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream:
            json.dump({'apiVersion': 'v1', 'kind': 'List', 'items': objects}, stream)
        return path

    def inspect_rancher(self):
        """Read actual agent/server/ingress diagnostics without reconciling resources."""
        self.identity()
        for cluster in ('main','observ'):
            self.kube.obj(cluster,['get','nodes'])
            items=self.kube.obj(cluster,['get','deployments,daemonsets,statefulsets,jobs,pods','-A'])['items']
            prefixes={'cattle-system':('cattle-cluster-agent-' if cluster=='main' else 'rancher-'),
                      'ingress-nginx':'ingress-nginx-controller-'}
            for pod in items:
                m=pod.get('metadata',{});prefix=prefixes.get(m.get('namespace',''))
                if pod.get('kind')=='Pod' and prefix and m['name'].startswith(prefix):
                    with contextlib.suppress(Exception):
                        self.kube.call(cluster,['logs',m['name'],'-n',m['namespace'],'--all-containers=true','--tail=200'])
        registration=self.obj(self.config['registration'])
        token=self.read(self.config['token']).decode().strip()
        response=self.http.get(rancher_integration.HOST+'/v3/clusters/'+registration['cluster_id'],
            headers={'Authorization':'Bearer '+token})
        if response.status_code!=200 or response.json().get('id')!=registration['cluster_id'] or response.json().get('name')!=REF['id']:
            raise ValueError('Rancher diagnostic cluster identity differs')
        self.rancher_status(response.json())
        return {'read_only':True}

    def read_rancher_agent(self):
        raw = self.kube.call('main', ['get', 'deployment', 'cattle-cluster-agent', '-n', 'cattle-system', '--ignore-not-found', '-o', 'json'])
        return json.loads(raw) if raw.strip() else None

    def reconnect_rancher_agent(self):
        """Restore removed native agent features, or restart reviewed transport only."""
        self.refresh_rancher_runtime(existing_only=True)
        self.inspect_rancher()
        current=json.loads((self.commands.work/'rancher-cluster-status.json').read_text())
        if current['state']=='active': return self.verify_rancher()
        agent = self.read_rancher_agent()
        if agent and not rancher_integration.agent_management_enabled(agent):
            if agent.get('metadata', {}).get('uid') != self.config['restart_agent_uid']:
                raise ValueError('Reviewed Rancher agent deployment identity changed')
            token = self.read(self.config['token']).decode().strip()
            def patch_agent(operations):
                self.kube.call('main', ['patch', 'deployment', 'cattle-cluster-agent', '-n', 'cattle-system',
                                       '--type=json', '-p', json.dumps(operations)])
            rancher_integration.recover_agent_features(self.http, token, self.obj(self.config['registration']),
                                                       agent, self.config['restart_agent_uid'], patch_agent)
            try:
                for attempt in range(60):
                    repaired = self.read_rancher_agent()
                    if not repaired or repaired.get('metadata', {}).get('uid') != self.config['restart_agent_uid']:
                        raise ValueError('Rancher agent identity changed during feature recovery')
                    if rancher_integration.agent_management_enabled(repaired):
                        break
                    if attempt < 59: time.sleep(2)
                else:
                    raise RuntimeError('Rancher agent did not retain restored controller features within 120s')
                return self.verify_rancher()
            finally:
                with contextlib.suppress(Exception): self.inspect_rancher()
        if self.config.get('agent_features_only'):
            raise ValueError('Agent features are already enabled; feature-only recovery will not restart transport')
        targets=[]
        if self.config.get('restart_server_uid'):
            targets.append(('observ','rancher',self.config['restart_server_uid'],600))
        targets.append(('main','cattle-cluster-agent',self.config['restart_agent_uid'],300))
        # Check both exact existing deployment identities before any restart.
        for cluster,name,uid,timeout in targets:
            obj=self.kube.obj(cluster,['get','deployment',name,'-n','cattle-system'])
            if obj['metadata']['uid']!=uid: raise ValueError('Reviewed Rancher transport deployment identity changed')
        for cluster,name,uid,timeout in targets:
            self.kube.call(cluster,['rollout','restart','deployment/'+name,'-n','cattle-system'])
            record=self.kube.kubeconfigs[cluster];self.read(record)
            self.commands.invoke(cluster+'-transport-reconnect',[self.kube.kubectl,'--kubeconfig='+record['path'],
                '-n','cattle-system','rollout','status','deployment/'+name,'--timeout='+str(timeout)+'s'],timeout=timeout+30)
        try:
            return self.verify_rancher()
        finally:
            with contextlib.suppress(Exception): self.inspect_rancher()

    def verify_rancher(self):
        if self.config.get('bootstrap_access') and not self.config.get('token'):
            self.refresh_rancher_runtime(existing_only=True)
        self.identity()
        token = self.read(self.config['token']).decode().strip()
        headers = {'Authorization': 'Bearer ' + token}
        registration = self.obj(self.config['registration'])
        # Reuse the existing registration validation without writing resources.
        def no_apply(objects):
            pass
        def agent(namespace, name, timeout):
            value = self.kube.obj('main', ['get', 'deployment', name, '-n', namespace])
            if value.get('status', {}).get('availableReplicas', 0) < 1:
                raise ValueError('Rancher agent is not available')
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
        from render_reference_charts import documents
        imported = rancher_integration.reconcile_import(self.http, token, registration, self.lock, no_apply, agent, documents, self.rancher_status, self.read_rancher_agent)
        response = self.http.get(rancher_integration.HOST + '/v3/keyCloakConfigs/keycloak', headers=headers)
        if response.status_code != 200 or response.json().get('enabled') is not True or response.json().get('rancherApiHost') != rancher_integration.HOST:
            raise ValueError('Rancher SAML is not configured')
        result = self.rancher_handoff(imported, True, self.generated_images())
        if self.config.get('workload_contracts'):
            from reference_release import ReleaseCollector
            reports = []
            for record in self.config['workload_contracts']:
                self.read(record)
                reports.append(json.loads(ReleaseCollector(self.kube, record['path'], record['sha256']).verify()))
            path = self.commands.work / 'workload-verification.json'
            with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream: json.dump(reports, stream)
            for cluster in ('main', 'observ'):
                with contextlib.suppress(Exception): self.kube.call(cluster, ['top', 'nodes'])
                with contextlib.suppress(Exception): self.kube.call(cluster, ['top', 'pods', '-A', '--containers'])
        if self.config.get('login_smoke'):
            from reference_login import verify_logins, MAIN_IAM
            records = self.config['login_smoke']
            http = self.http_client(self.config['http'], rancher_http.HOSTS | {MAIN_IAM.removeprefix('https://')})
            def trace(row):
                path = self.commands.work / 'login-smoke-trace.jsonl'
                with open(path, 'a', opener=lambda p,f: os.open(p,f,0o600)) as stream: stream.write(json.dumps(row) + '\n')
            report = verify_logins(http, self.obj(records['observation_credentials']),
                                   self.obj(records['main_credentials']), self.obj(records['iam_contract']), trace)
            path = self.commands.work / 'login-smoke.json'
            with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream: json.dump(report, stream)
            result['functional_logins_verified'] = True
        return result

    def rancher_status(self, value):
        path = self.commands.work / 'rancher-cluster-status.json'
        with open(path, 'w', opener=lambda p,f: os.open(p,f,0o600)) as stream:
            json.dump({key: value.get(key) for key in ('id','name','state','conditions','transitioning','transitioningMessage')}, stream)

    def rancher_handoff(self, imported, saml_verified, snapshots):
        report = {'cluster_uids': self.uids, 'lock_sha256': self.lock_record['sha256'],
                  'cluster_id': imported['cluster_id'], 'rancher_cluster_active': imported['rancher_cluster_active'],
                  'saml_configuration_verified': saml_verified, 'browser_sso_accepted': False,
                  'generated_images_verified': True, 'generated_snapshot_sha256': snapshots}
        path = self.commands.work / 'rancher-handoff.json'
        with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream: json.dump(report, stream)
        return {'handoff_path': str(path), 'handoff_sha256': digest(path.read_bytes()), 'runtime_accepted': False}

    def recover_observation_before_initialization(self, plan):
        """Resume a fresh OBS install that stopped before Rancher or Keycloak was created."""
        from reference_bootstrap import initializer_changes
        if self.stage != 'observation':
            raise ValueError('Only OBS pre-initialization recovery is supported')
        decoded = plan.verify_binary('observation-unstarted-recovery-review')
        if decoded.get('variables', {}).get('reference', {}).get('value', {}).get('stage') != 'observation':
            raise ValueError('OBS recovery requires an observation-only plan')
        if any(r['change']['actions'] not in (['create'], ['no-op']) for r in decoded['resource_changes'] if r.get('mode') == 'managed'):
            raise ValueError('OBS pre-initialization recovery permits only creates and no-ops')
        prefix = 'module.reference[0].module.observation.helm_release.'
        changes = initializer_changes(decoded)
        rancher = [r['change']['actions'] for r in decoded['resource_changes'] if r.get('address') == prefix + 'rancher']
        if changes.get(prefix + 'keycloak') != ['create'] or rancher != [['create']]:
            raise ValueError('Rancher and Keycloak must both still be uncreated')
        self.identity()
        for namespace in ('cattle-system', 'keycloak'):
            rows = self.kube.obj('observ', ['get', 'deployments,statefulsets,daemonsets,jobs,pods,persistentvolumeclaims', '-n', namespace])['items']
            if rows: raise ValueError('OBS recovery cannot repeat existing application initialization')
            secrets = self.kube.obj('observ', ['get', 'secrets', '-n', namespace, '-l', 'owner=helm'])['items']
            if secrets: raise ValueError('OBS recovery requires both Helm releases to be absent')
        volumes = self.kube.obj('observ', ['get', 'persistentvolumes'])['items']
        if any(r.get('spec', {}).get('claimRef', {}).get('namespace') == 'keycloak' for r in volumes):
            raise ValueError('Retained Keycloak volume prevents OBS recovery')
        self.egress('observ')
        plan.apply('observation-unstarted-initializers')

    def recover_platform_before_initialization(self, plan):
        """Resume only when no Main database or IAM initializer has run."""
        from reference_bootstrap import initializer_changes
        decoded = plan.verify_binary('platform-unstarted-recovery-review')
        mesh = 'module.reference[0].module.prerequisites[0].module.mesh.helm_release.manifests'
        for row in decoded['resource_changes']:
            change = row['change']
            if change['actions'] in (['create'], ['no-op']):
                continue
            # The reviewed native injector/readiness correction changes only this non-initializer owner.
            if (row['address'] == mesh and row.get('type') == 'helm_release' and change['actions'] == ['update']
                    and all((change.get(side) or {}).get('name') == 'kit-istio-mesh' for side in ('before', 'after'))):
                continue
            raise ValueError('Pre-initialization recovery permits only creates, no-ops and the reviewed mesh update')
        changes = initializer_changes(decoded)
        main = {name: actions for name, actions in changes.items() if '.module.external' in name}
        if len(main) != 3 or any(actions != ['create'] for actions in main.values()):
            raise ValueError('Every Main database and IAM owner must still be uncreated')
        if self.prove_fresh() is not True:  # Actual SQL database set and Main Keycloak namespace/PVs.
            raise ValueError('Unstarted Main recovery requires live freshness proof')
        jobs = self.kube.obj('main', ['get', 'jobs', '-A'])['items']
        if any(job.get('metadata', {}).get('namespace') in ('postgres', 'keycloak') for job in jobs):
            raise ValueError('A retained initializer Job prevents pre-initialization recovery')
        plan.apply('platform-unstarted-initializers')

    def complete_platform_after_initializer(self, plan):
        """Finish a first Main platform apply that stopped AFTER its database and IAM initializers ran.

        The initializers (the three Main owners: PostgreSQL initialization, Keycloak initialization and the Keycloak release) are never repeated: the fresh plan
        must show all three unchanged, the cluster must show their Jobs completed, and the database outcome must verify now. What is applied is only what the fresh
        plan still creates from ordinary resources (releases, namespaces, secrets and config maps); anything it would change or delete refuses. Leftovers of an
        interrupted install of a planned release (a pending or failed Helm record, its hook Jobs, a Kit-labelled copy) are removed so the saved plan can create them;
        a deployed release or an unowned object in a planned name refuses.
        """
        if self.stage != 'platform':
            raise ValueError('Only Main platform completion recovery is supported')
        import re
        from reference_bootstrap import initializer_changes
        decoded = plan.verify_binary('platform-completion-review')
        main = {name: actions for name, actions in initializer_changes(decoded).items() if '.module.external' in name}
        if len(main) != 3 or any(actions != ['no-op'] for actions in main.values()):
            raise ValueError('Platform completion requires every Main database and IAM initializer to be created and unchanged')
        managed = [row for row in decoded['resource_changes'] if row.get('mode') == 'managed']
        if any(row['change']['actions'] not in (['create'], ['no-op']) for row in managed):
            raise ValueError('Platform completion permits only creates and no-ops')
        creates = [row for row in managed if row['change']['actions'] == ['create']]
        if not creates:
            raise ValueError('Platform completion has nothing left to create')
        initializer_owner = re.compile(r'\.module\.(postgres_init|keycloak_init|keycloak)(\[[^\]]+\])?\.')
        allowed = {'helm_release', 'kubernetes_namespace_v1', 'kubernetes_secret_v1', 'kubernetes_config_map_v1', 'kubernetes_storage_class_v1'}
        for row in creates:
            if row['type'] not in allowed or initializer_owner.search(row['address'] + '.'):
                raise ValueError('Platform completion only finishes ordinary releases and copied inputs, never an initializer')
        self.identity()
        jobs = self.kube.obj('main', ['get', 'jobs', '-A'])['items']
        for namespace in ('postgres', 'keycloak'):
            rows = [job for job in jobs if job.get('metadata', {}).get('namespace') == namespace]
            if not rows or any((job.get('status') or {}).get('succeeded', 0) < 1 for job in rows):
                raise ValueError('The Main initializer Jobs must all have completed before platform completion')
        self.schemas.verify()                                                   # the database initializers' outcome, now, not assumed
        releases, copies = set(), set()
        for row in creates:
            after = row['change'].get('after') or {}
            if row['type'] == 'helm_release':
                releases.add((after['namespace'], after['name']))
            elif row['type'] in ('kubernetes_config_map_v1', 'kubernetes_secret_v1'):
                metadata, = after['metadata']
                copies.add(('configmap' if row['type'] == 'kubernetes_config_map_v1' else 'secret', metadata['namespace'], metadata['name']))
        removed = []
        for namespace, name in sorted(releases):
            for record in self.kube.obj('main', ['get', 'secrets', '-n', namespace, '-l', 'owner=helm,name=' + name])['items']:
                labels = record['metadata'].get('labels') or {}
                if record.get('type') != 'helm.sh/release.v1' or labels.get('status') not in ('pending-install', 'failed'):
                    raise ValueError('An existing Helm release occupies a planned name; platform completion will not touch it')
                self.kube.call('main', ['delete', 'secret', '-n', namespace, record['metadata']['name']])
                removed.append('Secret/' + namespace + '/' + record['metadata']['name'])
            for job in self.kube.obj('main', ['get', 'jobs', '-n', namespace])['items']:
                annotations = job['metadata'].get('annotations') or {}
                if (annotations.get('meta.helm.sh/release-name'), annotations.get('meta.helm.sh/release-namespace')) == (name, namespace):
                    self.kube.call('main', ['delete', 'job', '-n', namespace, job['metadata']['name'], '--cascade=foreground', '--wait=true', '--timeout=25s'])
                    removed.append('Job/' + namespace + '/' + job['metadata']['name'])
        for resource, namespace, name in sorted(copies):
            raw = self.kube.call('main', ['get', resource, '-n', namespace, name, '--ignore-not-found', '-o', 'json'])
            if not raw.strip():
                continue
            labels = json.loads(raw)['metadata'].get('labels') or {}
            if labels.get('created-by-sandbox-kit') != 'true' or labels.get('sandbox-kit-environment') != REF['label']:
                raise ValueError('An unowned object occupies a planned platform copy')
            self.kube.call('main', ['delete', resource, '-n', namespace, name])
            removed.append(resource + '/' + namespace + '/' + name)
        (self.commands.work / 'platform-completion-removed.json').write_text(json.dumps(removed, indent=2))
        plan.apply('platform-completion')

    def recover_mosip_before_initialization(self, plan):
        """Resume the first configuration-server failure only while all application Jobs are absent."""
        if self.stage != 'mosip':
            raise ValueError('Only MOSIP pre-initialization recovery is supported')
        from reference_bootstrap import initializer_changes
        decoded = plan.verify_binary('mosip-unstarted-recovery-review')
        changes = initializer_changes(decoded)
        if len(changes) != 1 or any(actions != ['create'] for actions in changes.values()):
            raise ValueError('The masterdata owner must still be uncreated')
        managed = [row for row in decoded['resource_changes'] if row.get('mode') == 'managed']
        target = 'module.applications[0].module.config_copies.kubernetes_config_map_v1.target["ConfigMap/config-server/postgres-setup-config"]'
        keys = {'mosip-database-hostname-override', 'mosip-database-port-override'}
        for row in managed:
            change = row['change']
            if change['actions'] in (['create'], ['no-op']):
                continue
            before, after = change.get('before') or {}, change.get('after') or {}
            if (row['address'] == target and row['type'] == 'kubernetes_config_map_v1' and change['actions'] == ['update']
                    and before.get('data') in (None, {}) and set(after.get('data') or {}) == keys
                    and all(isinstance(value, str) and value for value in after['data'].values())):
                continue
            raise ValueError('MOSIP unstarted recovery permits only creates/no-ops and the missing database interface copy')
        namespaces = {row['change']['after']['metadata'][0]['name'] for row in managed
                      if row['type'] == 'kubernetes_namespace_v1'}
        jobs = self.kube.obj('main', ['get', 'jobs', '-A'])['items']
        if not namespaces or any(job.get('metadata', {}).get('namespace') in namespaces for job in jobs):
            raise ValueError('Existing application Jobs prevent this narrowly unstarted recovery')
        if self.prove_fresh() is not True:
            raise ValueError('Actual masterdata freshness is required')
        plan.apply('mosip-unstarted-initializer')

    def complete_mosip_after_initializer(self, plan):
        """Finish a first MOSIP apply that stopped after its masterdata owner was created.

        A timed-out apply can leave in-flight Helm installs or copies in the
        cluster without Terraform state. Only release records, release Jobs and
        Kit-labelled copies matching planned creates are removed, so the saved
        plan can create them again; the initializer itself must be unchanged.
        """
        if self.stage != 'mosip':
            raise ValueError('Only MOSIP completion recovery is supported')
        from reference_bootstrap import initializer_changes
        decoded = plan.verify_binary('mosip-completion-review')
        changes = initializer_changes(decoded)
        if not changes or any(actions != ['no-op'] for actions in changes.values()):
            raise ValueError('MOSIP completion requires the created initializer owner to stay unchanged')
        managed = [row for row in decoded['resource_changes'] if row.get('mode') == 'managed']
        if any(row['change']['actions'] not in (['create'], ['no-op']) for row in managed):
            raise ValueError('MOSIP completion permits only creates and no-ops')
        creates = [row for row in managed if row['change']['actions'] == ['create']]
        if not creates:
            # Converged: the interrupted apply had already created everything the recovery plan would. Nothing is applied and nothing is removed; the verification that
            # follows this step is the proof that the actual outcome is sound, and the record is marked verified only if it passes. (Found live on chain-45256486141,
            # attempt 6: all 181 resources existed and only the verification was outstanding, and this step refused.)
            (self.commands.work / 'mosip-completion-removed.json').write_text('[]')
            (self.commands.work / 'mosip-completion-converged.json').write_text(json.dumps({'creates': 0, 'unchanged': len(managed)}))
            return
        releases, copies = set(), set()
        for row in creates:
            after = row['change'].get('after') or {}
            if row['type'] == 'helm_release':
                releases.add((after['namespace'], after['name']))
            elif row['type'] in ('kubernetes_config_map_v1', 'kubernetes_secret_v1'):
                metadata, = after['metadata']
                copies.add(('configmap' if row['type'] == 'kubernetes_config_map_v1' else 'secret', metadata['namespace'], metadata['name']))
            else:
                raise ValueError('MOSIP completion only finishes application releases and copied inputs')
        removed = []
        for namespace, name in sorted(releases):
            for record in self.kube.obj('main', ['get', 'secrets', '-n', namespace, '-l', 'owner=helm,name=' + name])['items']:
                if record.get('type') != 'helm.sh/release.v1':
                    raise ValueError('Unexpected object carries a Helm release label')
                self.kube.call('main', ['delete', 'secret', '-n', namespace, record['metadata']['name']])
                removed.append('Secret/' + namespace + '/' + record['metadata']['name'])
            for job in self.kube.obj('main', ['get', 'jobs', '-n', namespace])['items']:
                annotations = job['metadata'].get('annotations') or {}
                if (annotations.get('meta.helm.sh/release-name'), annotations.get('meta.helm.sh/release-namespace')) == (name, namespace):
                    self.kube.call('main', ['delete', 'job', '-n', namespace, job['metadata']['name'], '--cascade=foreground', '--wait=true', '--timeout=25s'])
                    removed.append('Job/' + namespace + '/' + job['metadata']['name'])
        for resource, namespace, name in sorted(copies):
            raw = self.kube.call('main', ['get', resource, '-n', namespace, name, '--ignore-not-found', '-o', 'json'])
            if not raw.strip():
                continue
            labels = json.loads(raw)['metadata'].get('labels') or {}
            if labels.get('created-by-sandbox-kit') != 'true' or labels.get('sandbox-kit-environment') != REF['label']:
                raise ValueError('An unowned object occupies a planned MOSIP copy')
            self.kube.call('main', ['delete', resource, '-n', namespace, name])
            removed.append(resource + '/' + namespace + '/' + name)
        (self.commands.work / 'mosip-completion-removed.json').write_text(json.dumps(removed, indent=2))
        self.refresh_keymanager_after_keygen()
        # Atomic Helm rollback deletes a failed release's pods; keep their state and logs while it waits.
        import threading
        stop = threading.Event()
        watcher = threading.Thread(target=self.watch_pending, args=(sorted({ns for ns, _ in releases} | {'onboarder'}), stop), daemon=True)
        watcher.start()
        try:
            plan.apply('mosip-completion')
        finally:
            stop.set(); watcher.join(timeout=120)

    def refresh_keymanager_after_keygen(self):
        """Keymanager reads the HSM keystore when it starts; keys the keygen Job wrote later stay invisible
        (KER-KMA-004 No such alias) until it restarts. Restart it once, only when it started before keygen completed."""
        job = self.kube.obj('main', ['get', 'job', 'kernel-keygen', '-n', 'keymanager'])
        deployment = self.kube.obj('main', ['get', 'deployment', 'keymanager', '-n', 'keymanager'])
        selector = ','.join(k+'='+v for k, v in sorted(deployment['spec']['selector']['matchLabels'].items()))
        pods = self.kube.obj('main', ['get', 'pods', '-n', 'keymanager', '-l', selector])['items']
        completed = job.get('status', {}).get('completionTime')
        started = sorted(p['status']['startTime'] for p in pods if p.get('status', {}).get('startTime'))
        record = {'keygen_completed': completed, 'keymanager_started': started, 'restarted': False}
        if completed and started and started[0] < completed:
            self.kube.call('main', ['rollout', 'restart', 'deployment/keymanager', '-n', 'keymanager'])
            self.commands.invoke('keymanager-rollout', [self.kube.kubectl, '--kubeconfig=' + str(Path(self.kube.kubeconfigs['main']['path']).absolute()),
                                 'rollout', 'status', 'deployment/keymanager', '-n', 'keymanager', '--timeout=900s'], timeout=960)
            record['restarted'] = True
        (self.commands.work / 'mosip-completion-keymanager.json').write_text(json.dumps(record, indent=2))
        return record

    def watch_pending(self, namespaces, stop, interval=180):
        """Read-only: snapshot not-ready pods, their container logs and events in the namespaces being installed."""
        out = self.commands.work / 'mosip-completion-watch'
        out.mkdir(mode=0o700, exist_ok=True)
        snapshot = 0
        while not stop.wait(interval):
            snapshot += 1
            for namespace in namespaces:
                try:
                    pods = self.kube.obj('main', ['get', 'pods', '-n', namespace])['items']
                    (out / ('%02d-%s-events.txt' % (snapshot, namespace))).write_text(self.kube.call('main', ['get', 'events', '-n', namespace, '--sort-by=.lastTimestamp']).decode(errors='replace'))
                    for pod in pods:
                        status = pod.get('status', {})
                        containers = status.get('initContainerStatuses', []) + status.get('containerStatuses', [])
                        if containers and all(c.get('ready') or (c.get('state', {}).get('terminated', {}).get('exitCode') == 0) for c in containers):
                            continue
                        name = pod['metadata']['name']
                        (out / ('%02d-%s-%s.status.json' % (snapshot, namespace, name))).write_text(json.dumps(status, indent=1))
                        for container in containers:
                            try:  # A container that has not started yet has no log.
                                raw = self.kube.call('main', ['logs', '-n', namespace, name, '-c', container['name'], '--tail=300'])
                            except RuntimeError:
                                continue
                            (out / ('%02d-%s-%s-%s.log' % (snapshot, namespace, name, container['name']))).write_bytes(raw)
                except Exception as error:
                    (out / ('%02d-%s-error.txt' % (snapshot, namespace))).write_text(repr(error))
            # The services a starting release calls report the reason for a refused request.
            for namespace in ('keymanager',):
                try:
                    (out / ('%02d-%s-jobs.txt' % (snapshot, namespace))).write_bytes(self.kube.call('main', ['get', 'jobs,pods', '-n', namespace, '-o', 'wide']))
                    (out / ('%02d-%s.log' % (snapshot, namespace))).write_bytes(self.kube.call('main', ['logs', '-n', namespace, 'deployment/keymanager', '--all-containers', '--since=4m', '--tail=2000']))
                except Exception as error:
                    (out / ('%02d-%s-error.txt' % (snapshot, namespace))).write_text(repr(error))

    def recover_observation_install(self, plan):
        """Complete only the two releases proven absent after the ownership failure."""
        from reference_runtime import assert_observation_recovery
        if self.stage != 'observation': raise ValueError('Only OBS installation repair is supported')
        uid = assert_observation_recovery(plan.verify_binary('observation-recovery-check'))
        self.identity()
        for namespace in ('cattle-system', 'keycloak'):
            rows = self.kube.obj('observ', ['get', 'deployments,statefulsets,daemonsets,jobs,pods,persistentvolumeclaims', '-n', namespace])['items']
            if rows: raise ValueError('OBS repair cannot repeat existing application initialization')
            secrets = self.kube.obj('observ', ['get', 'secrets', '-n', namespace, '-l', 'owner=helm'])['items']
            if secrets: raise ValueError('OBS repair requires both Helm releases to be absent')
        volumes = self.kube.obj('observ', ['get', 'persistentvolumes'])['items']
        if any(r.get('spec', {}).get('claimRef', {}).get('namespace') == 'keycloak' for r in volumes):
            raise ValueError('Retained Keycloak volume prevents OBS installation repair')
        config = self.kube.obj('observ', ['get', 'configmap', 'rancher-config', '-n', 'cattle-system'])
        if config['metadata']['uid'] != uid: raise ValueError('Competing ConfigMap identity changed')
        self.egress('observ')
        plan.apply('observation-install-recovery')

    def verify_observation(self):
        # Reuse the pinned Infra token method, with its diagnostics protected.
        keycloak_type, _ = rancher_integration.upstream_classes(self.http)
        path = self.commands.work / 'observation-token.log'
        with open(path, 'a', opener=lambda p,f: os.open(p,f,0o600)) as stream:
            with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
                keycloak = keycloak_type({'host': rancher_integration.IAM, 'realm': 'master',
                    'admin_user': 'admin', 'admin_password': self.credentials['keycloak_admin_password'], 'base_path': '/auth'})
                keycloak.get_token()
        realm = self.http.get(rancher_integration.IAM + '/auth/admin/realms/master',
            headers={'Authorization':'Bearer '+keycloak.token})
        health = self.http.get(rancher_integration.HOST + '/ping')
        if realm.status_code != 200 or realm.json().get('realm') != 'master' or realm.json().get('enabled') is not True or health.status_code != 200 or health.content.strip() != b'pong':
            raise ValueError('OBS Keycloak/Rancher endpoints are not ready')
        return json.dumps({'status':'verified','applied_version':self.version,'observation_endpoints_verified':True}).encode()

    def egress(self, cluster):
        """A disposable Pod proves private-node image pull, DNS and HTTPS access."""
        row, = [r for r in self.lock['reference_image_manifests'] if r['repository'] == 'rancher/shell' and r['tag_or_digest'] == 'v0.1.23']
        image = row['registry'] + '/' + row['repository'] + '@' + row['linux_amd64_digest']
        name = 'kit-egress-' + digest(str(self.commands.work).encode())[:12]
        pod = {'apiVersion':'v1','kind':'Pod','metadata':{'name':name,'namespace':'kube-system',
            'labels':{'created-by-sandbox-kit':'true','sandbox-kit-environment':REF['label']}},
            'spec':{'restartPolicy':'Never','automountServiceAccountToken':False,
                'nodeSelector':{'kubernetes.io/os':'linux'},'tolerations':[{'operator':'Exists'}],
                'containers':[{'name':'egress','image':image,'command':['/bin/sh','-ec',
                    EGRESS_COMMAND],
                    'resources':{'requests':{'cpu':'25m','memory':'64Mi'},'limits':{'cpu':'250m','memory':'256Mi'}}}]}}
        path=self.commands.work/(cluster+'-egress.json')
        with open(path,'x',opener=lambda p,f:os.open(p,f,0o600)) as stream:json.dump(pod,stream)
        created=False; uid=None
        try:
            self.kube.call(cluster,['create','-f',str(path)]); created=True
            uid=self.kube.obj(cluster,['get','pod',name,'-n','kube-system'])['metadata']['uid']
            k=self.kube.kubeconfigs[cluster]; self.read(k)
            self.commands.invoke(cluster+'-egress-wait',[self.kube.kubectl,'--kubeconfig='+k['path'],
                '-n','kube-system','wait','--for=jsonpath={.status.phase}=Succeeded','pod/'+name,'--timeout=300s'],timeout=330)
        finally:
            if created:
                current=self.kube.obj(cluster,['get','pod',name,'-n','kube-system'])
                if uid is not None and current['metadata']['uid']!=uid:
                    raise ValueError('Egress probe identity changed; refusing cleanup')
                self.kube.call(cluster,['delete','pod',name,'-n','kube-system','--wait=false'])


    def generated_images(self):
        """Reject unpinned generated Rancher/Fleet images before Main initialization."""
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
        from verify_effective_manifests import inspect
        for attempt in range(31):
            result={}; invalid=False
            for cluster in ('main','observ'):
                items=self.kube.obj(cluster,['get','deployments,daemonsets,statefulsets,jobs,pods','-A'])['items']
                generated=[{k:v for k,v in row.items() if k!='status'} for row in items
                    if row.get('metadata',{}).get('namespace','').startswith(('cattle-','fleet-'))
                    and not row.get('metadata',{}).get('deletionTimestamp')
                    and not (row.get('kind')=='Pod' and row.get('status',{}).get('phase') in ('Succeeded','Failed'))]
                invalid |= not generated or bool(inspect(generated,self.lock))
                result[cluster]=digest(json.dumps(generated,sort_keys=True).encode())
            if not invalid: return result
            if attempt < 30: time.sleep(5)
        raise ValueError('Generated Rancher/Fleet workloads did not converge to reviewed digest images')



def initialization_inputs(plan):
    """Bind only initializer values so ordinary application edits can reapply."""
    from reference_bootstrap import initializer_changes
    owners=initializer_changes(plan)
    fields=('name','namespace','version','values','set','set_sensitive')
    selected={}
    for row in plan['resource_changes']:
        if row.get('address') not in owners: continue
        after=row['change'].get('after') or {}
        selected[row['address']]={k:after.get(k) for k in fields}
    return digest(json.dumps(selected,sort_keys=True,separators=(',',':')).encode())
