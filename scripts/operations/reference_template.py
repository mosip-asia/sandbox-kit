#!/usr/bin/env python3
"""Write an unapproved stage review for the reference environment from the config, the lock and the compiled inputs.

The platform review binds the compiled inputs and locked charts of `compile_reference_inputs.py`, the layer variables of
`reference_stage_inputs.py`, the Postgres service file, the HTTP wheels the in-cluster initialization uses, the Rancher
handoff and the kubectl tool. `stage-rebind` later adds this commit's source rows, `cluster-handoff` binds the live
clusters, and `stage-execution` adds the saved plan. The tool only builds data; files are written by `write`.
"""
import configparser
import datetime
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / 'scripts/implementation'))
import kit_environments as ke
import reference_stage_inputs as rsi

BUNDLE, SOURCE = rsi.BUNDLE, rsi.SOURCE
VALIDITY_HOURS = 12
FRESHNESS = 'kit_freshness'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(document):
    return (json.dumps(document, indent=2) + '\n').encode()


def postgres_services(databases, address=rsi.PLACEHOLDER_IP, password='REPLACE-WITH-THE-SUPPORT-HOST-PASSWORD'):
    """The service file the in-cluster initialization reads: the freshness check plus one service per database."""
    parser = configparser.ConfigParser(interpolation=None)
    for name, database in [(FRESHNESS, 'postgres')] + [('kit_' + d, d) for d in sorted(databases)]:
        parser[name] = {'host': address, 'port': '5433', 'user': 'postgres', 'dbname': database, 'password': password, 'connect_timeout': '15'}
    import io
    out = io.StringIO()
    parser.write(out, space_around_delimiters=False)
    return out.getvalue().encode()


def file_digest(source):
    return digest(source.read_bytes() if isinstance(source, Path) else source)


def check_cluster_placeholder(compiled, rancher_handoff):
    """The compiled inputs and the template's Rancher handoff must carry the same placeholder cluster id, or
    `cluster-handoff` has nothing to replace and the real id never reaches the monitoring inputs."""
    configured = json.loads((Path(compiled) / 'kit-configuration.json').read_bytes()).get('cluster_id')
    placeholder = json.loads(rancher_handoff).get('cluster_id')
    if not configured or configured != placeholder:
        raise ValueError('The compiled inputs use cluster id %r but the Rancher handoff placeholder is %r; compile with --cluster-id %s'
                         % (configured, placeholder, placeholder))


def platform_review(environment, configuration, compiled, lock, observation_record, cache, rancher_handoff, external_credentials,
                    kubectl_sha256, kubectl_digest_file, http_record, revision, now):
    """Return (review, files). `files` maps a bundle-relative path to bytes, or to a Path for the large locked artifacts.
    `external_credentials` is the complete merged document (reference_credentials.py); it only ever travels as a file."""
    compiled = Path(compiled)
    check_cluster_placeholder(compiled, rancher_handoff)
    cache = Path(cache)
    tfvars = rsi.platform_tfvars(configuration, compiled, lock, observation_record)
    reference = tfvars['reference']
    files = {}

    def add(relative, raw):
        files[relative] = raw
        return {'path': BUNDLE + relative, 'sha256': file_digest(raw)}

    for group in ('prerequisites', 'external', 'observation'):
        for record in reference[group]['inputs'].values():
            relative = record['path'][len(BUNDLE):]
            add(relative, (compiled / group / Path(relative).name).read_bytes())
        for path in reference[group]['chart_paths'].values():
            add(path[len(BUNDLE):], cache / Path(path).name)
    add(reference['storage']['chart_path'][len(BUNDLE):], cache / Path(reference['storage']['chart_path']).name)
    add('inputs/prerequisites/inputs.json', (compiled / 'prerequisites/inputs.json').read_bytes())  # the compiler's own index; bound, not named by the layer variables
    kube = ('apiVersion: v1\nkind: Config\nclusters:\n- name: %s\n  cluster:\n    server: https://%s:6443\n    certificate-authority-data: placeholder\n'
            'users:\n- name: %s\n  user:\n    token: placeholder\ncontexts:\n- name: %s\n  context: {cluster: %s, user: %s}\ncurrent-context: %s\n')
    kubeconfigs = {cluster: add(cluster + '.kubeconfig', (kube % ((cluster, rsi.placeholder(cluster)) + (cluster,) * 5)).encode())
                   for cluster in ('main', 'observ')}
    schema_bytes = (compiled / 'schema-contracts.json').read_bytes()
    databases = sorted(json.loads(schema_bytes)['contracts'])
    wheels = json.loads(http_record)['wheels']
    for wheel in wheels:
        add('http/' + wheel['sha256'] + '.whl', cache / (wheel['sha256'] + '.whl'))
    add('tools/kubectl.sha256', kubectl_digest_file)
    add_row = {'path': BUNDLE + 'tools/kubectl', 'sha256': kubectl_sha256}
    bootstrap = {
        'kubernetes': {'kubectl': dict(add_row), 'kubeconfigs': kubeconfigs, 'cluster_uids': {}},
        'lock': {'path': SOURCE + 'upstream-lock.json', 'sha256': digest((Path(__file__).resolve().parents[2] / 'upstream-lock.json').read_bytes())},
        'http': {'record': add('http/record.json', http_record), 'artifacts': BUNDLE + 'http'},
        'rancher_handoff': add('rancher-handoff.json', rancher_handoff),
        'postgres': {'service_file': add('postgres-services.conf', postgres_services(databases)),
                     'services': {d: 'kit_' + d for d in databases}, 'freshness_service': FRESHNESS, 'in_cluster': True},
        'schemas': add('schema-contracts.json', schema_bytes),
        'iam_contract': add('iam-contract.json', (compiled / 'iam-contract.json').read_bytes()),
        'external_credentials': add('external-credentials.json', external_credentials),
    }
    tfvars_record = add('main.tfvars.json', encode(tfvars))
    rows = [{'path': BUNDLE + relative, 'sha256': file_digest(source), 'private': True} for relative, source in sorted(files.items())]
    rows.append(dict(add_row, private=True))
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'platform': {'approved': False, 'capacity_apply_allowed': False,
                                      'tfvars_path': tfvars_record['path'], 'tfvars_sha256': tfvars_record['sha256'],
                                      'bootstrap': bootstrap, 'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def rebind_masterdata_contract(contract_bytes, schema_bytes):
    """Point a reviewed masterdata contract at the schema packet this review binds, and recompute its self-hash.

    The contract records the digest of the schema packet it was derived from; the packet also records the lock hash, so a
    packet generated from the current lock has a new digest although its contracts are identical. Only that one reference
    changes. The version, the consumer image, the locked sources and the workbook inventory stay exactly as reviewed, and
    the collector's preflight still checks every one of them against the lock."""
    from reference_masterdata import canonical
    contract = json.loads(contract_bytes)
    schema = json.loads(schema_bytes)
    if 'schema_packet_sha256' not in contract.get('source', {}) or 'mosip_master' not in schema.get('contracts', {}):
        raise ValueError('The masterdata contract or the schema packet lacks the fields this rebinding relies on')
    contract['source']['schema_packet_sha256'] = digest(schema_bytes)
    contract['version'] = hashlib.sha256(canonical({k: v for k, v in contract.items() if k != 'version'})).hexdigest()
    return (json.dumps(contract, sort_keys=True, indent=2) + '\n').encode()


def mosip_review(environment, configuration, compiled, lock, cache, rancher_handoff, masterdata_contract, kubectl_sha256,
                 kubectl_digest_file, revision, now, workload_contract=None, observation_workload_contract=None):
    """Return (review, files) for the reference MOSIP applications stage.

    `masterdata_contract` is the reviewed contract the data-adapter validation produces (it needs a private PostgreSQL socket and
    the reviewed image, so it is an input here); `cluster-handoff` rebinds it to the current lock and writes the masterdata window
    from the platform's first initialization run. `workload_contract` is the generated list of workloads `verify` checks
    (workload_contract.py); a review without one is refused, because `verify` would then prove nothing about the workloads."""
    if workload_contract is None:
        raise ValueError('The reference MOSIP review needs its generated workload contract')
    contract = json.loads(workload_contract)
    if contract.get('cluster') != 'main' or contract.get('cluster_uid') != 'REPLACE-WITH-LIVE-CLUSTER-UID' or not contract.get('resources'):
        raise ValueError('The workload contract must name the main cluster, carry the identity placeholder and list its workloads')
    if observation_workload_contract is None:
        raise ValueError('The reference MOSIP review needs its generated Observation workload contract')
    observation_contract = json.loads(observation_workload_contract)
    if (observation_contract.get('cluster') != 'observ' or
            observation_contract.get('cluster_uid') != 'REPLACE-WITH-LIVE-CLUSTER-UID' or
            not observation_contract.get('resources')):
        raise ValueError('The Observation workload contract must name the Observation cluster, carry the identity placeholder and list its workloads')
    compiled = Path(compiled)
    check_cluster_placeholder(compiled, rancher_handoff)
    cache = Path(cache)
    tfvars = rsi.mosip_tfvars(configuration, compiled, lock)
    applications = tfvars['applications']
    files = {}

    def add(relative, raw):
        files[relative] = raw
        return {'path': BUNDLE + relative, 'sha256': file_digest(raw)}

    for record in applications['inputs'].values():
        relative = record['path'][len(BUNDLE):]
        add(relative, (compiled / 'mosip' / Path(relative).name).read_bytes())
    for path in applications['chart_paths'].values():
        add(path[len(BUNDLE):], cache / Path(path).name)
    kube = ('apiVersion: v1\nkind: Config\nclusters:\n- name: %s\n  cluster:\n    server: https://%s:6443\n    certificate-authority-data: placeholder\n'
            'users:\n- name: %s\n  user:\n    token: placeholder\ncontexts:\n- name: %s\n  context: {cluster: %s, user: %s}\ncurrent-context: %s\n')
    kubeconfigs = {cluster: add(cluster + '.kubeconfig', (kube % ((cluster, rsi.placeholder(cluster)) + (cluster,) * 5)).encode())
                   for cluster in ('main', 'observ')}
    schema_bytes = (compiled / 'schema-contracts.json').read_bytes()
    databases = sorted(json.loads(schema_bytes)['contracts'])
    add('tools/kubectl.sha256', kubectl_digest_file)
    kubectl = {'path': BUNDLE + 'tools/kubectl', 'sha256': kubectl_sha256}
    schemas = add('schema-contracts.json', schema_bytes)
    bootstrap = {
        'kubernetes': {'kubectl': dict(kubectl), 'kubeconfigs': kubeconfigs, 'cluster_uids': {}},
        'lock': {'path': SOURCE + 'upstream-lock.json', 'sha256': digest((Path(__file__).resolve().parents[2] / 'upstream-lock.json').read_bytes())},
        'rancher_handoff': add('rancher-handoff.json', rancher_handoff),
        'postgres': {'service_file': add('postgres-services.conf', postgres_services(databases)),
                     'services': {d: 'kit_' + d for d in databases}, 'in_cluster': True},
        'masterdata': {'contract': add('masterdata-contract.json', rebind_masterdata_contract(masterdata_contract, schema_bytes)), 'schema': schemas, 'window': {}},
        'workload_contract': add('workload-contract.json', workload_contract),
        'observation_workload_contract': add('observation-workload-contract.json', observation_workload_contract),
    }
    tfvars_record = add('mosip.tfvars.json', encode(tfvars))
    rows = [{'path': BUNDLE + relative, 'sha256': file_digest(source), 'private': True} for relative, source in sorted(files.items())]
    rows.append(dict(kubectl, private=True))
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False,
                                   'tfvars_path': tfvars_record['path'], 'tfvars_sha256': tfvars_record['sha256'],
                                   'bootstrap': bootstrap, 'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def observation_review(environment, configuration, compiled, lock, observation_record, cache, observation_credentials,
                       kubectl_sha256, kubectl_digest_file, http_record, lock_sha256, revision, now):
    """Return (review, files) for the reference observation stage, in the form that deploys: tfvars, bound files and the
    bootstrap section (`kubernetes`, `lock`, `http`, `observation_credentials`) the first-run adapter needs."""
    compiled = Path(compiled)
    cache = Path(cache)
    tfvars = rsi.observation_tfvars(configuration, compiled, lock, observation_record)
    reference = tfvars['reference']
    files = {}

    def add(relative, raw):
        files[relative] = raw
        return {'path': BUNDLE + relative, 'sha256': file_digest(raw)}

    for record in reference['observation']['inputs'].values():
        relative = record['path'][len(BUNDLE):]
        add(relative, (compiled / 'observation' / Path(relative).name).read_bytes())
    for path in reference['observation']['chart_paths'].values():
        add(path[len(BUNDLE):], cache / Path(path).name)
    add(reference['storage']['chart_path'][len(BUNDLE):], cache / Path(reference['storage']['chart_path']).name)
    kube = ('apiVersion: v1\nkind: Config\nclusters:\n- name: %s\n  cluster:\n    server: https://%s:6443\n    certificate-authority-data: placeholder\n'
            'users:\n- name: %s\n  user:\n    token: placeholder\ncontexts:\n- name: %s\n  context: {cluster: %s, user: %s}\ncurrent-context: %s\n')
    files_sha = {}
    for cluster in ('main', 'observ'):
        files_sha[cluster] = add(cluster + '.kubeconfig', (kube % ((cluster, rsi.placeholder(cluster)) + (cluster,) * 5)).encode())['sha256']
    http = {'record': add('http/record.json', http_record), 'artifacts': BUNDLE + 'http'}
    for wheel in json.loads(http_record)['wheels']:
        add('http/' + wheel['sha256'] + '.whl', cache / (wheel['sha256'] + '.whl'))
    credentials = add('observation-credentials.json', observation_credentials)
    add('tools/kubectl.sha256', kubectl_digest_file)
    tfvars_record = add('observation.tfvars.json', encode(tfvars))
    kubectl = {'path': BUNDLE + 'tools/kubectl', 'sha256': kubectl_sha256}
    rows = [{'path': BUNDLE + relative, 'sha256': file_digest(source), 'private': True} for relative, source in sorted(files.items())]
    rows.append(dict(kubectl, private=True))
    # The deploy path runs the first-run adapter for a stage with a bootstrap section and refuses the normal-reapply guard
    # for a plan that creates initializer releases, so the review carries the section the deployed one does.
    bootstrap = {'kubernetes': {'kubectl': dict(kubectl), 'kubeconfigs': {c: {'path': BUNDLE + c + '.kubeconfig', 'sha256': files_sha[c]} for c in ('main', 'observ')},
                                'cluster_uids': {}},
                 'lock': {'path': SOURCE + 'upstream-lock.json', 'sha256': lock_sha256},
                 'http': http, 'observation_credentials': credentials}
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'observation': {'approved': False, 'capacity_apply_allowed': False,
                                         'tfvars_path': tfvars_record['path'], 'tfvars_sha256': tfvars_record['sha256'],
                                         'bootstrap': bootstrap, 'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def rancher_review(environment, cache, admin_identity, rancher_runtime, signing_key, signing_certificate, kubectl_sha256,
                   kubectl_digest_file, http_record, lock_sha256, revision, now):
    """Return (review, files) for the reference Rancher stage. It runs the Rancher installation and writes
    `rancher-handoff.json`, which the platform and MOSIP stages then bind, so there is no handoff to generate here.

    The four private inputs are byte copies of retained production files: `admin_identity` is credentials/main.json,
    `rancher_runtime` is credentials/rancher-runtime.json, and the signing pair is rancher/saml-signing.key and .crt."""
    cache = Path(cache)
    files = {}

    def add(relative, raw):
        files[relative] = raw
        return {'path': BUNDLE + relative, 'sha256': file_digest(raw)}

    kube = ('apiVersion: v1\nkind: Config\nclusters:\n- name: %s\n  cluster:\n    server: https://%s:6443\n    certificate-authority-data: placeholder\n'
            'users:\n- name: %s\n  user:\n    token: placeholder\ncontexts:\n- name: %s\n  context: {cluster: %s, user: %s}\ncurrent-context: %s\n')
    kubeconfigs = {cluster: add(cluster + '.kubeconfig', (kube % ((cluster, rsi.placeholder(cluster)) + (cluster,) * 5)).encode())
                   for cluster in ('main', 'observ')}
    for wheel in json.loads(http_record)['wheels']:
        add('http/' + wheel['sha256'] + '.whl', cache / (wheel['sha256'] + '.whl'))
    add('tools/kubectl.sha256', kubectl_digest_file)
    kubectl = {'path': BUNDLE + 'tools/kubectl', 'sha256': kubectl_sha256}
    bootstrap = {
        'kubernetes': {'kubectl': dict(kubectl), 'kubeconfigs': kubeconfigs, 'cluster_uids': {}},
        'lock': {'path': SOURCE + 'upstream-lock.json', 'sha256': lock_sha256},
        'http': {'record': add('http/record.json', http_record), 'artifacts': BUNDLE + 'http'},
        'admin_identity': add('admin-identity.json', admin_identity),
        'bootstrap_access': add('rancher-runtime.json', rancher_runtime),
        'signing_key': add('saml-signing.key', signing_key),
        'signing_certificate': add('saml-signing.crt', signing_certificate),
    }
    rows = [{'path': BUNDLE + relative, 'sha256': file_digest(source), 'private': True} for relative, source in sorted(files.items())]
    rows.append(dict(kubectl, private=True))
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'rancher': {'approved': False, 'capacity_apply_allowed': False, 'bootstrap': bootstrap,
                                     'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def write_review(review, files, output):
    """Write a review directory ready for upload: private files with mode 0600 in a 0700 tree, `stage.json` last. The
    directory must not exist. Returns the digest of `stage.json`, which is the review's identity."""
    import os
    import shutil
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    for relative, source in files.items():
        target = output / relative
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            if isinstance(source, Path):
                with open(source, 'rb') as origin:
                    shutil.copyfileobj(origin, stream)
            else:
                stream.write(source)
    raw = encode(review)
    fd = os.open(output / 'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def resolve_artifact(name, expected_sha256, directories):
    """The file for a locked artifact, found by content in the given directories and verified against the lock.

    A directory may hold the file under its hash with any extension (`<sha>.tgz`, `<sha>.deb`) or in a laid-out tree under
    the artifact's own name (`rke2/install.sh`). Nothing is accepted unless its SHA-256 equals the locked one."""
    for directory in map(Path, directories):
        candidates = sorted(directory.glob(expected_sha256 + '.*')) + ([directory / name] if (directory / name).is_file() else [])
        for candidate in candidates:
            if candidate.is_file() and digest(candidate.read_bytes()) == expected_sha256:
                return candidate
    raise ValueError('No verified file for locked artifact %s (%s)' % (name, expected_sha256[:12]))


HOST_TLS = ('tls/main.crt', 'tls/main.key', 'tls/observ.crt', 'tls/observ.key')


def hosts_review(environment, ssh_key, tls, vpc_id, public_hosts, domain, lock, search_directories, revision, now, embed_artifacts=True):
    """Return (review, files) for the reference hosts stage, built from the lock and the approved private inputs.

    `tls` maps the four material names (tls/main.crt, tls/main.key, tls/observ.crt, tls/observ.key) to bytes. The 267
    artifacts are exactly the lock's foundation_test.artifact_hashes (the OS packages, csi, helm and rke2 files), each
    resolved by hash and verified. `hosts-prepare` later adds the capacity run's inventory, the window, this commit's
    source hashes and the authorization, so this review needs no retained review.

    `embed_artifacts=False` binds each artifact by its locked digest and leaves its bytes out of the review. The hosts apply
    places every bound artifact from the artifact cache by digest and verifies it as it is consumed (`restore_artifacts`), so
    the bytes need not travel in the sealed bundle, which would exceed the retained-output limit (the 267 artifacts alone are
    over 1 GiB). The runner uses this; workstation flows keep the default and carry the bytes."""
    import re
    if set(tls) != set(HOST_TLS):
        raise ValueError('The reference needs exactly the main and observation certificate and key')
    if b'PRIVATE KEY' not in ssh_key or any((b'PRIVATE KEY' in tls[n]) != n.endswith('.key') for n in HOST_TLS):
        raise ValueError('Expected an SSH private key, two TLS private keys and two TLS certificates')
    if not re.fullmatch(r'vpc-[0-9a-f]{8,17}', vpc_id):
        raise ValueError('Explicit reviewed VPC required')
    if not public_hosts or any(h != domain and not re.fullmatch(r'[a-z][a-z0-9-]*\.' + re.escape(domain), h) for h in public_hosts):
        raise ValueError('Public hosts must be the environment domain or one label below it')
    files = {'ssh-key': ssh_key, 'inventory.json': b'{"hosts": {}}\n'}
    files.update({'materials/' + name: raw for name, raw in tls.items()})
    artifact_rows = []
    for name, sha in sorted(lock['foundation_test']['artifact_hashes'].items()):
        if embed_artifacts:
            files['artifacts/' + name] = resolve_artifact(name, sha, search_directories)
        elif re.fullmatch(r'[0-9a-f]{64}', sha):
            artifact_rows.append({'path': BUNDLE + 'artifacts/' + name, 'sha256': sha, 'private': False})
        else:
            raise ValueError('A locked artifact digest is malformed')
    if environment != ke.reference_identity()['id']:
        raise ValueError('The reference hosts review is for the registered reference environment')
    host_review = {'scope': environment + '-reference-host-bootstrap', 'phase': 'deploy', 'expires_at': now.isoformat(),
                   'source_hashes': {}, 'lock_sha256': '', 'inventory_sha256': digest(files['inventory.json']),
                   'ssh_key_sha256': digest(ssh_key), 'vpc_id': vpc_id, 'initialize_volume_ids': [],
                   'material_hashes': {name: digest(raw) for name, raw in tls.items()},
                   'main_public_hosts': sorted(public_hosts), 'approved': False, 'execution_authorization_id': None}
    files['host-review.json'] = encode(host_review)
    rows = [{'path': BUNDLE + relative, 'sha256': file_digest(source), 'private': not relative.startswith('artifacts/')}
            for relative, source in sorted(files.items())]
    rows = sorted(rows + artifact_rows, key=lambda row: row['path'])
    config = {field: {'path': BUNDLE + name, 'sha256': file_digest(files[name])}
              for field, name in (('review', 'host-review.json'), ('inventory', 'inventory.json'), ('ssh_key', 'ssh-key'))}
    config.update(materials=BUNDLE + 'materials', artifacts=BUNDLE + 'artifacts')
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now + datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'hosts': {'approved': False, 'capacity_apply_allowed': False, 'host_bootstrap': config, 'bound_files': rows}}}
    return review, files


KUBECTL_RECORD = HERE.parents[1] / 'terraform/upstream/kubectl-tool.json'


def kubectl_tool(search_directories=(), download=False, record_path=KUBECTL_RECORD):
    """The pinned kubectl: (path, sha256, digest-file bytes). Found by content in the directories, or downloaded from the
    pinned URL when `download` is true into a temporary file. Only a file whose SHA-256 equals the repository's pin is accepted."""
    record = json.loads(Path(record_path).read_bytes())
    for directory in map(Path, search_directories):
        for candidate in [directory / 'kubectl', directory / 'tools/kubectl'] + sorted(directory.glob(record['sha256'] + '*')):
            if candidate.is_file() and candidate.stat().st_size == record['bytes'] and digest(candidate.read_bytes()) == record['sha256']:
                return candidate, record['sha256'], record['sha256'].encode()
    if not download:
        raise ValueError('The pinned kubectl %s is not in the search directories; allow the download or supply the file' % record['version'])
    import tempfile
    import urllib.request
    target = Path(tempfile.mkdtemp(prefix='kit-kubectl-')) / 'kubectl'
    with urllib.request.urlopen(record['url'], timeout=120) as response, open(target, 'wb') as stream:  # nosec: pinned release URL
        stream.write(response.read())
    target.chmod(0o600)
    if digest(target.read_bytes()) != record['sha256']:
        target.unlink()
        raise ValueError('The downloaded kubectl does not match the pinned digest')
    return target, record['sha256'], record['sha256'].encode()
