"""Generate the workload contract `verify` checks, from the locked charts and the compiled inputs.

The contract lists every workload the applications stage should leave running (kind, namespace, name, replicas and the
digest-pinned images). It is derived the way the offline render check derives its pinned manifests: each release's locked
chart is rendered with its compiled values, the images are pinned from the lock, and the Deployments, StatefulSets and
Jobs are read from the result. Nothing is read from a live cluster or from a hand-kept file. The cluster identity is the
placeholder `cluster-handoff` replaces with the live one.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'implementation'))

UID_PLACEHOLDER = 'REPLACE-WITH-LIVE-CLUSTER-UID'
KUBE_VERSION = '1.28.9'
WORKLOAD_KINDS = ('Deployment', 'StatefulSet', 'DaemonSet', 'Job')


def render(helm, chart, release, namespace, value, work, plain_sets=False):
    """The pinned manifest objects of one release."""
    from render_reference_charts import documents
    from pin_manifest_images import pin_images, pin_operator_images
    values = Path(work) / (release + '-values.json')
    values.write_text(json.dumps(value['values']))
    values.chmod(0o600)
    command = [str(helm), 'template', release, str(chart), '--namespace', namespace, '--kube-version', KUBE_VERSION, '-f', str(values)]
    # An Observation release is installed from its values alone (terraform/modules/observation), so `sets` may be absent.
    for key, entry in (value.get('sets') or {}).items():
        # The applications module passes JSON values; the external layer passes strings that Helm types itself.
        command += ['--set', key + '=' + str(entry)] if plain_sets else ['--set-json', key + '=' + json.dumps(entry)]
    result = subprocess.run(command, capture_output=True)
    if result.returncode:
        raise ValueError('Helm could not render %s: %s' % (release, result.stderr.decode()[-200:]))
    return documents(result.stdout)


STANDBY = ('StatefulSet', 'activemq', 'activemq-activemq-artemis-slave', 1)   # the one workload reference_release lets use passive readiness


NON_INSTALL_HOOKS = frozenset({'post-delete', 'pre-delete', 'test', 'test-success', 'test-failure', 'pre-rollback', 'post-rollback'})


def persists_after_install(obj):
    """Whether a rendered workload is still in the cluster after a successful install.

    `helm template` renders hook objects too. A hook that only an uninstall, a test or a rollback runs (the Rancher chart's `rancher-post-delete` Job) is never created by
    an install, and a hook whose delete policy includes `hook-succeeded` (the ingress-nginx admission Jobs) is removed once it succeeds. Neither can be verified later, and
    listing them made the Observation verification fail on `jobs.batch "rancher-post-delete" not found` (chain-45256486141, 24 Nov). A hook that is kept (the default
    `before-hook-creation` policy, or `hook-failed`) and every ordinary workload stay in the contract."""
    annotations = (obj.get('metadata') or {}).get('annotations') or {}
    hooks = {h.strip() for h in str(annotations.get('helm.sh/hook', '')).split(',') if h.strip()}
    if not hooks:
        return True
    policy = {p.strip() for p in str(annotations.get('helm.sh/hook-delete-policy', '')).split(',') if p.strip()}
    return not (hooks <= NON_INSTALL_HOOKS or 'hook-succeeded' in policy)


def rows(objects, namespace, lock, nodes=None):
    """The workload rows of one rendered release, with images pinned from the lock."""
    from pin_manifest_images import pin_images, pin_operator_images
    pin_images(objects, lock)
    pin_operator_images(objects, lock)
    found = []
    for obj in objects:
        if obj.get('kind') not in WORKLOAD_KINDS or not persists_after_install(obj):
            continue
        meta, spec = obj['metadata'], obj.get('spec', {})
        pod = spec.get('template', {}).get('spec', {})
        images = sorted({c['image'] for c in (pod.get('containers') or []) + (pod.get('initContainers') or []) if c.get('image')})
        if obj['kind'] == 'DaemonSet':
            # A DaemonSet runs once per schedulable node; the node count is cluster identity, not chart content.
            if type(nodes) is not int or nodes < 1:
                raise ValueError('A rendered DaemonSet needs the cluster node count: ' + meta['name'])
            replicas = nodes
        else:
            replicas = 1 if obj['kind'] == 'Job' else spec.get('replicas', 1)
        row = {'kind': obj['kind'], 'namespace': meta.get('namespace') or namespace, 'name': meta['name'],
                 'replicas': replicas, 'images': images}
        if (row['kind'], row['namespace'], row['name'], row['replicas']) == STANDBY:
            # A native Artemis backup never opens its acceptor until a failover, so it is Running and never Ready. The release verifier checks its backup evidence
            # positively (see reference_release.verify_artemis_standby) and accepts this mode for exactly this workload.
            row['readiness_mode'] = 'artemis-standby'
        owners = meta.get('ownerReferences') or []
        if owners:
            # Preserve exact owner identity in the reviewed contract. The live UID
            # is resolved by the collector after reading the referenced object.
            if len(owners) != 1 or not all(isinstance(owners[0].get(key), str) and owners[0][key]
                                           for key in ('kind', 'name')):
                raise ValueError('A rendered workload has an ambiguous owner reference')
            row['owner'] = {'kind': owners[0]['kind'], 'namespace': row['namespace'], 'name': owners[0]['name']}
        found.append(row)
    return found


def helm_binary(lock, directories, platform=None):
    """The locked Helm for this machine, found by content in `directories` and checked against the lock's binary digest.
    A runner uses `linux-amd64`; the operator machine uses its own locked build."""
    import hashlib
    import platform as host
    import tarfile
    key = platform or ('darwin-arm64' if host.system() == 'Darwin' and host.machine() == 'arm64' else 'linux-amd64')
    row = next((r for r in lock['foundation_artifacts'] if r.get('name') == 'helm' and r.get('platform') == key), None)
    if row is None:
        raise ValueError('The lock has no Helm for ' + key)
    for directory in map(Path, directories):
        for candidate in (directory / row['sha256'], directory / row['cache_filename'], directory / ('helm-v3.15.4-' + key)):
            if candidate.is_file() and hashlib.sha256(candidate.read_bytes()).hexdigest() == row.get('binary_sha256'):
                return candidate
            if candidate.is_file() and hashlib.sha256(candidate.read_bytes()).hexdigest() == row['sha256'] and candidate.name.endswith('.tgz'):
                target = Path(tempfile.mkdtemp()) / 'helm'
                with tarfile.open(candidate) as archive:
                    member = next(m for m in archive.getmembers() if m.name.endswith('/helm'))
                    target.write_bytes(archive.extractfile(member).read())
                target.chmod(0o700)
                return target
    raise ValueError('No verified locked Helm binary for ' + key)


def contract(version, releases, lock, helm, cluster='main', nodes=None):
    """`releases` is a list of dicts: name, namespace, chart (a path), value ({'values': ..., 'sets': ...}) and, for the
    external layer, `plain_sets: True` (its sets are strings Helm types itself)."""
    resources = []
    with tempfile.TemporaryDirectory() as work:
        for release in releases:
            objects = render(helm, release['chart'], release['name'], release['namespace'], release['value'], work, release.get('plain_sets', False))
            resources += rows(objects, release['namespace'], lock, nodes)
    resources.sort(key=lambda r: (r['namespace'], r['kind'], r['name']))
    identities = [(r['kind'], r['namespace'], r['name']) for r in resources]
    if len(set(identities)) != len(identities):
        raise ValueError('A workload is rendered by more than one release')
    return {'schema_version': 1, 'version': version, 'cluster': cluster, 'cluster_uid': UID_PLACEHOLDER, 'resources': resources}
