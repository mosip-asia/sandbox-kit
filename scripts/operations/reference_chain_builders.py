"""Build and upload one fresh stage review for the reference chain, from the config and the approved private inputs.

Approved private inputs (a directory, mode 0700, never in the repository; see SETUP-FROM-SCRATCH.md):

    credentials/external.json  credentials/main.json  credentials/mosip.json  credentials/observation.json
    credentials/rancher-runtime.json    rancher/saml-signing.key  rancher/saml-signing.crt
    ssh/id_ed25519                       tls/main.crt  tls/main.key  tls/observ.crt  tls/observ.key
    masterdata-contract.json             the reviewed contract of the data-adapter validation workflow

Nothing is read from a retained review. The pinned kubectl is verified against the repository's record and copied into every
uploaded review beside its files.
"""
import datetime
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'implementation'))
import compile_reference_inputs as cri
import kit_environments as ke
import kit_machines
import reference_credentials
import reference_template as rt
import reference_stage_inputs as rsi
import workload_contract as wc

PUBLIC_LABELS = ('api', 'prereg', 'pmp', 'admin')  # MOSIP gateways and the reviewed admin UI host
PLACEHOLDER_CLUSTER = 'c-aaaaa'           # the Rancher cluster id the compiled inputs carry until cluster-handoff replaces it
PLACEHOLDER_PASSWORD = 'REPLACE-WITH-THE-SUPPORT-HOST-PASSWORD'  # likewise for the support host's PostgreSQL password

REQUIRED = {
    'capacity': (),
    'hosts': ('ssh/id_ed25519', 'tls/main.crt', 'tls/main.key', 'tls/observ.crt', 'tls/observ.key'),
    'observation': ('credentials/observation.json',),
    'rancher': ('credentials/main.json', 'credentials/rancher-runtime.json', 'rancher/saml-signing.key', 'rancher/saml-signing.crt'),
    'platform': ('credentials/external.json', 'credentials/observation.json'),
    'mosip': ('credentials/mosip.json', 'masterdata-contract.json'),
}


def missing_inputs(stage, inputs):
    return [name for name in REQUIRED[stage] if not (Path(inputs) / name).is_file()]


class Builders:
    def __init__(self, environment, kit, config, inputs, machines_tfvars, cache, work, operator, state, upload=None):
        self.environment, self.kit, self.config = environment, Path(kit), config
        self.inputs, self.machines_tfvars, self.cache = Path(inputs), Path(machines_tfvars), [Path(c) for c in cache]
        self.work, self.operator, self.state = Path(work), operator, state
        self.upload = upload or self.s3_upload
        self.revision = state.data['revision']
        self.now = datetime.datetime.now(datetime.timezone.utc)

    # -- shared
    def read(self, name):
        return (self.inputs / name).read_bytes()

    def lock(self):
        return json.loads((self.kit / 'upstream-lock.json').read_text())

    def http_record(self):
        return (self.kit / 'terraform/upstream/rancher-http-artifacts.json').read_bytes()

    def observation_record(self):
        return json.loads((self.kit / 'terraform/upstream/observation-artifacts.json').read_text())

    def lock_sha(self):
        return rt.digest((self.kit / 'upstream-lock.json').read_bytes())

    def configuration(self):
        return kit_machines.contract_configuration(self.environment, self.config)

    # The operator path may fall back to the pinned download; the chain's builders set this to False, so a kubectl that the artifact
    # preparation did not place in the cache is a refusal and never a download.
    allow_download = True
    _kubectl = None

    def kubectl(self):
        """The pinned kubectl, found by content (size and SHA-256) in the cache directories; read once per builders instance.

        Chain jobs fill the cache from the protected store, where the artifact preparation stored the pinned bytes, so this does not touch
        the network. Only an operator-run builder (`allow_download`) may fetch the pinned URL, and that too is digest-checked."""
        if self._kubectl is None:
            try:
                self._kubectl = rt.kubectl_tool(self.cache, download=False)
            except ValueError:
                if not self.allow_download:
                    raise ValueError('The pinned kubectl is not in the prepared artifact cache; the chain prepares it before capacity') from None
                self._kubectl = rt.kubectl_tool(self.cache, download=True)
        return self._kubectl

    def compile(self, name, **options):
        output = self.work / ('compiled-' + name)
        cri.compile_inputs(self.environment, output, self.cache[0], self.kit / 'upstream-lock.json', PLACEHOLDER_CLUSTER, True,
                           config=self.config, **options)
        return output

    # -- stage builders: each returns (directory, sha of its stage.json) after uploading
    def build(self, stage):
        absent = missing_inputs(stage, self.inputs)
        if absent:
            raise ValueError('Missing approved private inputs for %s: %s' % (stage, ', '.join(absent)))
        directory = self.work / stage
        sha = getattr(self, 'build_' + stage)(directory)
        self.upload(directory, sha)
        return directory, sha

    def build_capacity(self, directory):
        import selection_template
        sha = selection_template.write(self.environment, self.machines_tfvars, directory, self.revision, self.now)
        return sha

    def build_hosts(self, directory):
        foundation = json.loads(self.machines_tfvars.read_text())['foundation']
        declared = kit_machines.environment(self.environment, self.config)
        domain = declared['domain']
        tls = {name: self.read(name) for name in rt.HOST_TLS}
        review, files = rt.hosts_review(self.environment, self.read('ssh/id_ed25519'), tls, foundation['vpc_id'],
                                        [label + '.' + domain for label in PUBLIC_LABELS], domain, self.lock(), self.cache,
                                        self.revision, self.now)
        return rt.write_review(review, files, directory)

    def build_observation(self, directory):
        compiled = self.compile('observation', observation_credentials=self.inputs / 'credentials/observation.json')
        kubectl, sha, digest_file = self.kubectl()
        review, files = rt.observation_review(self.environment, self.configuration(), compiled, self.lock(),
                                              self.observation_record(), self.cache[0], self.read('credentials/observation.json'),
                                              sha, digest_file, self.http_record(), self.lock_sha(), self.revision, self.now)
        return rt.write_review(review, files, directory)

    def build_rancher(self, directory):
        kubectl, sha, digest_file = self.kubectl()
        review, files = rt.rancher_review(self.environment, self.cache[0], self.read('credentials/main.json'),
                                          self.read('credentials/rancher-runtime.json'), self.read('rancher/saml-signing.key'),
                                          self.read('rancher/saml-signing.crt'), sha, digest_file, self.http_record(), self.lock_sha(),
                                          self.revision, self.now)
        return rt.write_review(review, files, directory)

    def build_platform(self, directory):
        merged, _ = reference_credentials.merged(json.loads(self.read('credentials/external.json')), PLACEHOLDER_PASSWORD,
                                                 captcha_enabled=ke.environment(self.environment, self.config)['mosip_captcha'])
        credentials = self.work / 'external-merged.json'
        credentials.parent.mkdir(parents=True, exist_ok=True)
        credentials.write_text(json.dumps(merged))
        credentials.chmod(0o600)
        try:
            compiled = self.compile('platform', observation_credentials=self.inputs / 'credentials/observation.json', external_credentials=credentials,
                         git_cache=self.git_cache())
            kubectl, sha, digest_file = self.kubectl()
            review, files = rt.platform_review(self.environment, self.configuration(), compiled, self.lock(),
                                               self.observation_record(), self.cache[0], json.dumps({'cluster_id': PLACEHOLDER_CLUSTER}).encode(),
                                               credentials.read_bytes(), sha, digest_file, self.http_record(), self.revision, self.now)
            return rt.write_review(review, files, directory)
        finally:
            credentials.unlink(missing_ok=True)

    def reference_workload_contract(self, compiled_mosip, compiled_platform):
        """The workloads the reference MOSIP stage must leave running: the applications and the external layer on the main
        cluster, rendered from the locked charts and the compiled inputs (never from a live cluster or a hand-kept file)."""
        from build_external_bootstrap import SOURCE
        from build_mosip_inputs import selection
        from collect_upstream_charts import yaml
        from reference_stage_inputs import locked_charts
        lock = self.lock()
        cache = self.cache[0]
        releases = []
        applications, mosip_charts = selection(), locked_charts(lock, 'mosip')
        for path in sorted((compiled_mosip / 'mosip').glob('*.json')):
            if path.stem != 'conf-secrets':
                releases.append({'name': path.stem, 'namespace': applications[path.stem]['namespace'],
                                 'chart': cache / (mosip_charts[path.stem] + '.tgz'), 'value': json.loads(path.read_text())})
        external, external_charts = yaml((SOURCE / 'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())['apps'], locked_charts(lock, 'external')
        for path in sorted((compiled_platform / 'external').glob('*.json')):
            if path.stem in external_charts:
                releases.append({'name': path.stem, 'namespace': external[path.stem]['namespace'], 'chart': cache / (external_charts[path.stem] + '.tgz'),
                                 'value': json.loads(path.read_text()), 'plain_sets': True})
        version = '%s-workloads-%s' % (self.environment, self.lock_sha()[:16])
        return (json.dumps(wc.contract(version, releases, lock, wc.helm_binary(lock, self.cache)), indent=2) + '\n').encode()

    def observation_workload_contract(self, compiled_observation):
        """Render the three locked Observation releases into an Observation-cluster workload contract."""
        lock = self.lock()
        charts = rsi.observation_charts(self.observation_record(), lock)
        releases = []
        inputs = Path(compiled_observation) / 'observation'
        for name in ('ingress-nginx', 'rancher', 'keycloak'):
            value_path = inputs / (name + '.json')
            chart_path = self.cache[0] / (charts[name] + '.tgz')
            if not value_path.is_file() or not chart_path.is_file():
                raise ValueError('Compiled Observation input or locked chart is missing for ' + name)
            value = json.loads(value_path.read_text())
            namespace = value.get('namespace')
            if not isinstance(namespace, str) or not namespace:
                raise ValueError('Compiled Observation release namespace is missing for ' + name)
            releases.append({'name': name, 'namespace': namespace, 'chart': chart_path, 'value': value})
        version = '%s-observation-workloads-%s' % (self.environment, self.lock_sha()[:16])
        contract = wc.contract(version, releases, lock, wc.helm_binary(lock, self.cache), cluster='observ')
        return (json.dumps(contract, indent=2) + '\n').encode()

    def build_mosip(self, directory):
        compiled = self.compile('mosip', mosip_credentials=self.inputs / 'credentials/mosip.json', git_cache=self.git_cache())
        platform = self.work / 'compiled-platform'
        if not (platform / 'external').is_dir():
            raise ValueError('The platform inputs of this chain are required first (the external layer is part of the workload contract): ' + str(platform))
        observation = self.work / 'compiled-observation'
        if not (observation / 'observation').is_dir():
            raise ValueError('The Observation inputs of this chain are required first (they are part of the workload contract): ' + str(observation))
        contract = self.reference_workload_contract(compiled, platform)
        observation_contract = self.observation_workload_contract(observation)
        kubectl, sha, digest_file = self.kubectl()
        review, files = rt.mosip_review(self.environment, self.configuration(), compiled, self.lock(), self.cache[0],
                                        json.dumps({'cluster_id': PLACEHOLDER_CLUSTER}).encode(), self.read('masterdata-contract.json'),
                                        sha, digest_file, self.revision, self.now, workload_contract=contract,
                                        observation_workload_contract=observation_contract)
        return rt.write_review(review, files, directory)

    def git_cache(self):
        for directory in [self.kit / 'private/locked-source-git'] + self.cache:
            if (Path(directory) / '.git').exists() or (Path(directory)).name == 'locked-source-git':
                return Path(directory)
        raise ValueError('The locked source Git cache is required for the schema contracts (private/locked-source-git)')

    # -- the verified kubectl beside the review, where the review binds one
    def place_kubectl(self, directory):
        """Put the pinned kubectl at `<directory>/tools/kubectl` when the stage review binds one; return whether it did.

        Every reference stage binds it, and `cluster_handoff` reads it from this directory to verify its digest and to read the
        live cluster identities. The placed file must have exactly the digest the review binds, so a mismatch stops here, before the
        handoff, with a fixed message."""
        directory = Path(directory)
        stage_json = json.loads((directory / 'stage.json').read_text())
        bound = [r for stage in stage_json['stages'].values() for r in stage['bound_files'] if r['path'].endswith('/tools/kubectl')]
        if not bound:
            return False
        kubectl, expected, _ = self.kubectl()
        if any(row['sha256'] != expected for row in bound):
            raise ValueError('The pinned kubectl differs from the digest the review binds')
        target = directory / 'tools/kubectl'
        target.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(kubectl, target)
        target.chmod(0o600)
        return True

    # -- upload: the review directory, with the verified kubectl beside it where the review binds one
    def s3_upload(self, directory, sha):
        directory = Path(directory)
        self.place_kubectl(directory)
        destination = 's3://%s/environments/%s/reviews/stages/%s/' % (self.operator.bucket, self.environment, sha)
        result = subprocess.run(['aws', '--profile', self.operator.profile, 's3', 'cp', str(directory), destination, '--recursive',
                                 '--only-show-errors'], capture_output=True, text=True)
        if result.returncode:
            raise ValueError('Upload failed: ' + result.stderr.strip()[:200])


SELECTION_REQUIRED = {
    'capacity': (),
    'hosts': ('ssh/id_ed25519', 'tls/main.crt', 'tls/main.key'),
    'platform': (),
    'mosip': (),
}


class SelectionBuilders(Builders):
    """The same fresh-from-config builders for a selection profile (hackathon): capacity, hosts, platform, MOSIP.

    The platform build draws fresh credentials; the MOSIP build reuses the object-store credential from the platform
    bundle it finds in the work directory, so the two stages agree without any retained review."""

    def build(self, stage):
        absent = [n for n in SELECTION_REQUIRED[stage] if not (self.inputs / n).is_file()]
        if absent:
            raise ValueError('Missing approved private inputs for %s: %s' % (stage, ', '.join(absent)))
        directory = self.work / stage
        sha = getattr(self, 'build_' + stage)(directory)
        self.upload(directory, sha)
        return directory, sha

    def artifact_files(self):
        lock = self.lock()
        return {'artifacts/' + name: rt.resolve_artifact(name, sha, self.cache)
                for name, sha in sorted(lock['foundation_test']['artifact_hashes'].items())}

    def build_hosts(self, directory):
        import selection_template as st
        foundation = json.loads(self.machines_tfvars.read_text())['foundation']
        domain = kit_machines.environment(self.environment, self.config)['domain']
        artifacts = self.artifact_files()
        rows = [{'path': st.ARTIFACTS + name[len('artifacts/'):], 'sha256': rt.file_digest(path), 'private': False}
                for name, path in artifacts.items()]
        review, files = st.hosts_template(self.environment, self.read('ssh/id_ed25519'), self.read('tls/main.crt'), self.read('tls/main.key'),
                                          foundation['vpc_id'], [label + '.' + domain for label in PUBLIC_LABELS], rows, self.revision, self.now)
        files = dict(files, **artifacts)
        return rt.write_review(review, files, directory)

    def build_platform(self, directory):
        import selection_template as st
        size = kit_machines.environment(self.environment, self.config)['size']
        platform, external, charts, password = st.compiled_platform(self.environment, size)
        csi = self.artifact_files()['artifacts/csi.tgz']
        _, kubectl_sha, _ = self.kubectl()
        review, files = st.platform_template(self.environment, json.loads(self.machines_tfvars.read_text())['configuration'], platform, external, charts, rt.file_digest(csi), kubectl_sha,
                                             password, self.revision, self.now)
        files = dict(files, **{'charts/csi.tgz': csi})
        return rt.write_review(review, files, directory)

    def selection_workload_contract(self, mosip_inputs, mosip_charts):
        """The workloads of the profile's applications and external layer, rendered from the locked charts and the inputs
        this chain built (the external layer's from its own platform bundle, so both stages agree)."""
        from kit_environments import environment as declared
        from profile_external_inputs import external_releases
        from profile_selection import for_environment, module_components
        selection = for_environment(declared(self.environment))
        charts = self.work / 'contract-charts'
        charts.mkdir(parents=True, exist_ok=True)
        releases = []
        for component in module_components(selection):
            name = component['name']
            path = charts / (name + '.tgz')
            path.write_bytes(mosip_charts[name])
            releases.append({'name': name, 'namespace': component['namespace'], 'chart': path, 'value': mosip_inputs[name]})
        bundle = self.work / 'platform'
        external = json.loads((bundle / 'main.tfvars.json').read_text())['selection']['external']
        for component in external_releases(selection):
            name = component['name']
            releases.append({'name': name, 'namespace': component['namespace'], 'plain_sets': True,
                             'chart': bundle / 'charts' / Path(external['chart_paths'][name]).name,
                             'value': json.loads((bundle / 'inputs/external' / (name + '.json')).read_text())})
        lock = self.lock()
        version = '%s-workloads-%s' % (self.environment, self.lock_sha()[:16])
        return (json.dumps(wc.contract(version, releases, lock, wc.helm_binary(lock, self.cache)), indent=2) + '\n').encode()

    def build_mosip(self, directory):
        import selection_template as st
        size = kit_machines.environment(self.environment, self.config)['size']
        minio = self.work / 'platform/inputs/external/minio.json'
        if not minio.is_file():
            raise ValueError('The platform review of this chain is required first (its object-store credential): ' + str(minio))
        auth = json.loads(minio.read_text())['values']['auth']
        inputs, charts, extended = st.compiled_mosip(self.environment, size, auth['rootUser'], auth['rootPassword'])
        _, kubectl_sha, _ = self.kubectl()
        contract = self.selection_workload_contract(inputs, charts)
        review, files = st.mosip_template(self.environment, json.loads(self.machines_tfvars.read_text())['configuration'], inputs,
                                          charts, kubectl_sha, self.revision, self.now, integration_lock=extended,
                                          workload_contract=contract)
        return rt.write_review(review, files, directory)
