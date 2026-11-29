"""Source-bound realm initialization adapter; existing realms are never fresh.

The realm initializer is distinct from starting Keycloak and its database. Its
read-only freshness check requires the already authenticated, ready IAM server
to contain only the default master realm. Known workload/service identities and
the main cluster UID must match the independently reviewed runtime handoff.
"""
import hashlib
import json
from pathlib import Path

from rancher_http import LockedHTTP
from reference_collectors import KubernetesCollector
from reference_iam import IAMCollector, ORIGIN
from reference_runtime import read_bound, decode_json

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

CONSUMER = 'sha256:c7f60de9b7edaa4334876105f97f87f5631d810ff75c04be33ef535e0494619b'
SOURCE_SHA = '4ea723398575ae24debe1008052d49786afb8ac204f1d23339b44e3f8f1cd433'


class IdentityCollector:
    def __init__(self, iam, kubernetes, contract, lock, retained_credentials, server_identity, http_dependencies):
        if type(iam) is not IAMCollector or type(kubernetes) is not KubernetesCollector or type(iam.http) is not LockedHTTP:
            raise ValueError('Concrete verified-TLS IAM and Kubernetes collectors required')
        self.iam, self.kubernetes, self.commands = iam, kubernetes, iam.commands
        self.contract_record, self.lock_record, self.credentials = contract, lock, retained_credentials
        self.server = dict(server_identity)
        self.http_dependencies = dict(http_dependencies)
        self.preflight()

    def controller_binding(self):
        rows = [(str(Path(r['path']).absolute()), r['sha256']) for r in (self.contract_record, self.lock_record, self.credentials)]
        rows.append((str(Path(self.iam.path).absolute()), self.iam.sha))
        rows.extend((str(Path(r['path']).absolute()), r['sha256']) for r in self.kubernetes.kubeconfigs.values())
        rows.extend(self.http_files)
        rows.extend(self.source_files)
        return {'kind': 'iam-realm', 'bound_files': sorted(set(rows)), 'kubectl': self.kubernetes.kubectl,
                'server_identity': self.server, 'origin': ORIGIN, 'kubeconfigs': self.kubernetes.kubeconfigs}

    def preflight(self):
        def read(record, private):
            if set(record) != {'path', 'sha256'}: raise ValueError('Explicit IAM input binding required')
            raw = read_bound(record['path'], record['sha256'], private=private)
            if len(raw) > 4 * 1024 * 1024: raise ValueError('Oversized IAM contract')
            return decode_json(raw)
        contract, lock = read(self.contract_record, False), read(self.lock_record, False)
        root = Path(__file__).resolve().parents[2] / 'terraform/upstream/infra-external'
        manifest = root / 'source-manifest.json'
        manifest_sha = lock['external_bootstrap']['source_manifest_sha256']
        source = decode_json(read_bound(manifest, manifest_sha, private=False))
        dsf_name = 'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml'
        dsf_sha = source['files_sha256'][dsf_name]
        read_bound(root / dsf_name, dsf_sha, private=False)
        if contract.get('effective_values_source') != {'manifest_sha256': manifest_sha, 'dsf_sha256': dsf_sha}:
            raise ValueError('IAM contract must include the pinned effective Infra realm settings')
        self.source_files = [(str(manifest), manifest_sha), (str(root / dsf_name), dsf_sha)]
        http = self.http_dependencies
        if set(http) != {'record', 'artifacts'} or http['record']['sha256'] != lock['observation_bootstrap']['http_artifacts_sha256']:
            raise ValueError('HTTP artifact record differs from reviewed lock')
        record = read(http['record'], False)
        from rancher_http import EXPECTED
        if len(record['wheels']) != 5 or {r['name']: r['version'] for r in record['wheels']} != EXPECTED:
            raise ValueError('HTTP dependency versions differ')
        self.http_files = [(str(Path(http['record']['path']).absolute()), http['record']['sha256'])]
        for wheel in record['wheels']:
            path = Path(http['artifacts']).absolute() / (wheel['sha256'] + '.whl')
            read_bound(path, wheel['sha256'], private=False)
            self.http_files.append((str(path), wheel['sha256']))
        if self.commands.environment != reference_identity()['id'] or self.kubernetes.commands is not self.commands or self.iam.http.allowed_hosts != frozenset({'iam.' + reference_identity()['domain']}):
            raise ValueError('IAM origin/collector differs from the guarded Main environment')
        charts = [c for c in lock['charts'] if c['chart'] == 'keycloak-init']
        images = [r for r in lock['reference_image_manifests'] if r['repository'] == 'mosipid/keycloak-init']
        if len(charts) != 1 or contract.get('version') != charts[0]['sha256'] or len(images) != 1 or images[0]['linux_amd64_digest'] != CONSUMER or contract.get('consumer_digest') != CONSUMER or contract.get('consumer_source_sha256') != SOURCE_SHA:
            raise ValueError('IAM contract differs from pinned init chart/consumer')
        if contract.get('schema_version') != 1 or set(contract.get('realms', {})) != {'mosip'} or len(contract.get('retained_secret_names', [])) != 28:
            raise ValueError('Complete reviewed initial identity source contract required')
        for realm in contract['realms'].values():
            if not {'realm_settings', 'scope_settings'}.issubset(realm): raise ValueError('Old presence-only IAM packet is insufficient')
            for client in realm['clients'].values():
                if not {'default_client_scopes', 'service_account_client_roles', 'settings', 'secret_reference'}.issubset(client):
                    raise ValueError('Incomplete IAM client semantic contract')
        credentials = read(self.credentials, True)
        retained = credentials.get('keycloak_client_secrets')
        if not isinstance(retained, dict) or set(retained) != set(contract['retained_secret_names']) or any(not isinstance(v, str) or len(v) < 32 for v in retained.values()):
            raise ValueError('Complete protected retained client credentials required')
        if set(self.server) != {'cluster_uid', 'namespace', 'service', 'service_uid'} or self.server['namespace'] != 'keycloak' or any(not isinstance(v, str) or not v.strip() for v in self.server.values()):
            raise ValueError('Authenticated Main IAM server/cluster handoff required')
        for record in self.kubernetes.kubeconfigs.values(): read_bound(record['path'], record['sha256'])
        read_bound(self.iam.path, self.iam.sha)
        self.contract, self.version = contract, contract['version']

    def _identity(self):
        namespace = self.kubernetes.obj('main', ['get', 'namespace', 'kube-system'])
        if namespace.get('metadata', {}).get('name') != 'kube-system' or namespace.get('metadata', {}).get('uid') != self.server['cluster_uid']:
            raise ValueError('IAM server belongs to a different reviewed Main cluster')
        service = self.kubernetes.obj('main', ['get', 'service', self.server['service'], '-n', self.server['namespace']])
        metadata = service.get('metadata', {})
        if metadata.get('name') != self.server['service'] or metadata.get('namespace') != self.server['namespace'] or metadata.get('uid') != self.server['service_uid'] or metadata.get('deletionTimestamp'):
            raise ValueError('IAM server service differs from its authenticated handoff')

    def prove_fresh(self):
        self.preflight(); self._identity()
        realms = self.iam._list('realms?briefRepresentation=true', 'realm')
        if set(realms) != {'master'} or self.iam._get('realms/master').get('enabled') is not True:
            raise ValueError('Missing receipt cannot authorize updating an existing or shared IAM server')
        if self.iam._get('realms/mosip', allow_absent=True) is not None:
            raise ValueError('The source target realm already exists')
        return True

    def verify(self):
        self.preflight(); self._identity()
        return self.iam.verify(self.contract, self.credentials)
