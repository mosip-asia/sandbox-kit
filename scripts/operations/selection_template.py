#!/usr/bin/env python3
"""Write the first capacity stage template bundle for a registered environment.

Every prepare-review recipe starts from an existing stage review in S3. A new
environment (a selection profile or the rdi-reference profile) has none before its
first run, so this writes the one starting point the plan needs: an unapproved capacity template holding the environment's machine inputs.
The `stage-rebind` recipe then binds it to the current commit, and `stage-execution`
adds the saved plan. The later stage templates are derived by the chain recipes.

The tool only writes a local directory. Uploading it is a separate, reviewed operator
action, because the inputs are private.
"""
import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import environment as declared_environment, operation_scope, runner_source_path
from reference_runtime import digest

KIT = Path(__file__).resolve().parents[2]
BUNDLE = '/home/runner/work/_temp/reference/'
TFVARS = 'machines.tfvars.json'
VALIDITY_HOURS = 12


def template(environment, tfvars_raw, revision, now):
    """Return the unapproved capacity template for any registered environment (selection profile or rdi-reference)."""
    reference = operation_scope(environment)['profile'] == 'rdi-reference'
    if re.search(rb'PRIVATE KEY|aws_secret_access_key', tfvars_raw):
        raise ValueError('Machine inputs must hold the public key only')
    inputs = json.loads(tfvars_raw)
    if set(inputs) != {'configuration', 'foundation'}:
        raise ValueError('Machine inputs need exactly a configuration and a foundation')
    if inputs['configuration'].get('environment_id') != environment:
        raise ValueError('Machine inputs belong to a different environment')
    foundation = inputs['foundation']
    if not isinstance(foundation, dict) or set(foundation) != {
            'vpc_id', 'private_subnet_id', 'availability_zone', 'vpn_cidr', 'ssh_public_key'}:
        raise ValueError('Machine inputs carry an unexpected foundation shape')
    if not str(foundation['ssh_public_key']).startswith('ssh-'):
        raise ValueError('The foundation key must be an SSH public key')
    row = {'path': BUNDLE+TFVARS, 'sha256': digest(tfvars_raw), 'private': True}
    stage = {'approved': False, 'capacity_apply_allowed': False,
             'tfvars_path': row['path'], 'tfvars_sha256': row['sha256'], 'bound_files': [row]}
    if reference:
        # The reference capacity reviews carry these two flags explicitly; a selection review leaves them out.
        stage.update(disposal=False, reapply=False)
    return {'environment': environment, 'kit_revision': revision,
            'expires_at': (now+datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
            'stages': {'capacity': stage}}


ARTIFACTS = BUNDLE+'artifacts/'
SOURCE = runner_source_path()


def hosts_template(environment, ssh_key, certificate, private_key, vpc_id, public_hosts, artifact_rows, revision, now):
    """Return the unapproved hosts template and the small files it binds.

    The artifacts (RKE2, helm, CSI and locked OS packages) are not environment specific, so their rows are taken
    verbatim from an existing reviewed hosts stage and copied in S3 rather than rebuilt. `hosts-prepare` later
    adds the capacity run's inventory, the window, the source hashes and the authorization.
    """
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment already has reviewed stage bundles')
    domain = declared_environment(environment)['domain']
    if not public_hosts or any(h != domain and not re.fullmatch(r'[a-z][a-z0-9-]*\.'+re.escape(domain), h) for h in public_hosts):
        raise ValueError('Public hosts must be the environment domain or one label below it')
    if b'PRIVATE KEY' not in ssh_key or b'PRIVATE KEY' not in private_key or b'PRIVATE KEY' in certificate:
        raise ValueError('Expected an SSH private key, a TLS private key and a TLS certificate')
    if not re.fullmatch(r'vpc-[0-9a-f]{8,17}', vpc_id):
        raise ValueError('Explicit reviewed VPC required')
    rows = [r for r in artifact_rows if r['path'].startswith(ARTIFACTS)]
    if len(rows) != len(artifact_rows) or not any(r['path'] == ARTIFACTS+'rke2/install.sh' for r in rows):
        raise ValueError('Artifact rows must all sit under the artifacts directory and include the RKE2 installer')
    files = {'ssh-key': ssh_key, 'materials/tls/main.crt': certificate, 'materials/tls/main.key': private_key,
             'inventory.json': b'{"hosts": {}}\n'}
    host_review = {'scope': environment+'-host-bootstrap', 'phase': 'deploy', 'expires_at': now.isoformat(),
                   'source_hashes': {}, 'lock_sha256': '', 'inventory_sha256': digest(files['inventory.json']),
                   'ssh_key_sha256': digest(ssh_key), 'vpc_id': vpc_id, 'initialize_volume_ids': [],
                   'material_hashes': {'tls/main.crt': digest(certificate), 'tls/main.key': digest(private_key)},
                   'main_public_hosts': sorted(public_hosts), 'approved': False, 'execution_authorization_id': None}
    files['host-review.json'] = (json.dumps(host_review, indent=2)+'\n').encode()
    bound = [{'path': BUNDLE+name, 'sha256': digest(raw), 'private': True} for name, raw in sorted(files.items())]
    config = {field: {'path': BUNDLE+name, 'sha256': digest(files[name])}
              for field, name in (('review', 'host-review.json'), ('inventory', 'inventory.json'), ('ssh_key', 'ssh-key'))}
    config.update(materials=BUNDLE+'materials', artifacts=BUNDLE+'artifacts')
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now+datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'hosts': {'approved': False, 'capacity_apply_allowed': False, 'host_bootstrap': config,
                                   'bound_files': bound+sorted(rows, key=lambda r: r['path'])}}}
    return review, files


WORKLOAD_UID_PLACEHOLDER = 'REPLACE-WITH-LIVE-CLUSTER-UID'
PLACEHOLDER_IP = '10.255.255.254'  # Replaced everywhere by `cluster-handoff` with the support host's private address.
ISTIO_OPERATOR_SHA = '6392806a0c19acd7ffeb63e0721273461475e39fc94ddb5bea23796724d1af49'  # Pinned in modules/istio-operator.


def encode(content):
    return (json.dumps(content, indent=2, sort_keys=True)+'\n').encode()


def platform_template(environment, configuration, platform_inputs, external_inputs, charts, csi_sha256, kubectl_sha256,
                      admin_password, revision, now):
    """Return the unapproved platform stage template and the files it carries.

    A selection platform stage is a plain Terraform stage (`profile-platform` plus `profile-external`), so it needs
    no first-run bootstrap section, only the kubectl tool and the main kubeconfig that `cluster-handoff` rebinds.
    The support host address and the PostgreSQL admin password are placeholders it replaces in every bound input.
    `charts` maps 'platform' and 'external' to {release: chart bytes}. The CSI chart and kubectl are environment
    independent and are copied in S3, so only their digests are given here.
    """
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment already has reviewed stage bundles')
    if set(platform_inputs) != {'global', 'mesh', 'rancher-monitoring-crd'}:
        raise ValueError('The profile platform takes exactly the global, mesh and rancher-monitoring-crd inputs')
    if set(charts['platform']) != {'istio-operator', 'rancher-monitoring-crd'}:
        raise ValueError('The profile platform installs only the Istio operator and monitoring CRD charts')
    if digest(charts['platform']['istio-operator']) != ISTIO_OPERATOR_SHA:
        raise ValueError('The Istio operator chart differs from the pinned artifact')
    if not re.fullmatch(r'[A-Za-z0-9._~-]{16,}', admin_password):
        raise ValueError('Unsuitable PostgreSQL admin password')
    files, rows = {}, []

    def add(name, raw):
        files[name] = raw
        rows.append({'path': BUNDLE+name, 'sha256': digest(raw), 'private': True})
        return {'path': BUNDLE+name, 'sha256': digest(raw)}

    def chart_map(group):
        return {release: add('charts/'+digest(raw)+'.tgz', raw)['path'] for release, raw in sorted(charts[group].items())}

    def input_map(group, inputs):
        return {name: add('inputs/'+group+'/'+name+'.json', encode(content)) for name, content in sorted(inputs.items())}

    selection = {'kubeconfig_path': BUNDLE+'main.kubeconfig',
                 'lock_path': SOURCE+'upstream-lock.json',
                 'postrenderer_path': SOURCE+'scripts/operations/pin_manifest_images.py',
                 'storage': {'chart_path': BUNDLE+'charts/csi.tgz', 'server': PLACEHOLDER_IP},
                 'platform': {'chart_paths': chart_map('platform'), 'inputs': input_map('platform', platform_inputs)},
                 'external': {'chart_paths': chart_map('external'), 'inputs': input_map('external', external_inputs)}}
    kubeconfig = add('main.kubeconfig', ('apiVersion: v1\nkind: Config\nclusters:\n- name: main\n  cluster:\n'
                                         '    server: https://%s:6443\n    certificate-authority-data: placeholder\n'
                                         'users:\n- name: main\n  user:\n    token: placeholder\n'
                                         'contexts:\n- name: main\n  context: {cluster: main, user: main}\n'
                                         'current-context: main\n' % PLACEHOLDER_IP).encode())
    add('postgres-services.conf', ('[postgres-admin]\nuser = postgres\npassword = %s\n' % admin_password).encode())
    tfvars = add('main.tfvars.json', encode({'configuration': configuration, 'selection': selection}))
    rows.append({'path': BUNDLE+'charts/csi.tgz', 'sha256': csi_sha256, 'private': True})
    kubectl = {'path': BUNDLE+'tools/kubectl', 'sha256': kubectl_sha256}
    rows.append(dict(kubectl, private=True))
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now+datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'platform': {'approved': False, 'capacity_apply_allowed': False,
                                      'tfvars_path': tfvars['path'], 'tfvars_sha256': tfvars['sha256'],
                                      'bootstrap': {'kubernetes': {'kubectl': kubectl, 'kubeconfigs': {'main': kubeconfig},
                                                                   'cluster_uids': {}}},
                                      'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def applications_plan(environment):
    """The checked-in tier plan (path relative to the repository) this environment's MOSIP applications stage deploys: the plan generated for the environment's optional-group
    state (`tiers.<groups>.json`), with eSignet off because that capability is deployed by its own later stage. The plan MUST be the one the workload contract was built from;
    a fixed `tiers.otp.json` deployed only the OTP state, so a group such as `portals` was in the contract and never applied (run 45745269877: verify found no `admin` namespace)."""
    import kit_environments as ke
    import profile_selection as ps
    declared = ke.environment(environment, ke.load())
    selection = ps.for_environment(declared, ps.load(declared['profile']))
    if 'esignet' in selection['optional_groups']:
        selection = ps.with_groups(selection, ['esignet'], enabled=False)
    path = ps.tiers_path(declared['profile'], selection)
    if not path.is_file():
        raise ValueError('No generated tier plan for this environment\'s optional-group state')
    return str(path.relative_to(ps.KIT))


def mosip_template(environment, configuration, mosip_inputs, charts, kubectl_sha256, revision, now, integration_lock=None,
                   workload_contract=None, masterdata_contract=None):
    """Return the unapproved MOSIP applications stage template and its files.

    Like the platform stage, a selection MOSIP stage is plain Terraform (`mosip-applications-profile`), so it carries
    no first-run bootstrap section. The tier plan is the checked-in OTP plan, bound as a source file. `cluster-handoff`
    later replaces the placeholder API address in the kubeconfig and sets the cluster identity.
    """
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment already has reviewed stage bundles')
    if 'conf-secrets' not in mosip_inputs:
        raise ValueError('The retained application secrets input is required')
    # The MOSIP applications stage runs before eSignet. The layer refuses an eSignet-enabled contract without the
    # reviewed eSignet handoff, which only the later capability stage carries, so this stage's contract has it off.
    configuration = dict(configuration, capabilities={'esignet': {'enabled': False}})
    missing = set(mosip_inputs) - {'conf-secrets'} - set(charts)
    if missing:
        raise ValueError('Every compiled release needs its locked chart: ' + ', '.join(sorted(missing)))
    files, rows = {}, []

    def add(name, raw):
        files[name] = raw
        rows.append({'path': BUNDLE+name, 'sha256': digest(raw), 'private': True})
        return {'path': BUNDLE+name, 'sha256': digest(raw)}

    selection = {'kubeconfig_path': BUNDLE+'main.kubeconfig',
                 'kubectl_path': BUNDLE+'tools/kubectl',
                 'chart_paths': {name: add('charts/'+digest(raw)+'.tgz', raw)['path'] for name, raw in sorted(charts.items())},
                 'inputs': {name: add('inputs/'+name+'.json', encode(content)) for name, content in sorted(mosip_inputs.items())},
                 'lock_path': SOURCE+'upstream-lock.json',
                 'postrenderer_path': SOURCE+'scripts/operations/pin_manifest_images.py',
                 'plan_path': SOURCE+applications_plan(environment)}
    if integration_lock is not None:  # The eSignet-extended lock the applications were compiled against.
        selection['integration_lock_path'] = add('extended-lock.json', integration_lock)['path']
    kubeconfig = add('main.kubeconfig', ('apiVersion: v1\nkind: Config\nclusters:\n- name: main\n  cluster:\n'
                                         '    server: https://%s:6443\n    certificate-authority-data: placeholder\n'
                                         'users:\n- name: main\n  user:\n    token: placeholder\n'
                                         'contexts:\n- name: main\n  context: {cluster: main, user: main}\n'
                                         'current-context: main\n' % PLACEHOLDER_IP).encode())
    tfvars = add('mosip.tfvars.json', encode({'configuration': configuration, 'selection': selection}))
    # Teardown inspects the live hosts against the capacity inventory; `cluster-handoff` replaces this placeholder.
    add('inventory.json', b'{"hosts": {}}\n')
    kubectl = {'path': BUNDLE+'tools/kubectl', 'sha256': kubectl_sha256}
    rows.append(dict(kubectl, private=True))
    bootstrap = {'kubernetes': {'kubectl': kubectl, 'kubeconfigs': {'main': kubeconfig}, 'cluster_uids': {}}}
    if workload_contract is not None:
        # The workloads `verify` expects. Its cluster identity is the placeholder `cluster-handoff` replaces.
        contract = json.loads(workload_contract)
        if contract.get('cluster') != 'main' or contract.get('cluster_uid') != WORKLOAD_UID_PLACEHOLDER or not contract.get('resources'):
            raise ValueError('The workload contract must name the main cluster, carry the identity placeholder and list its resources')
        bootstrap['workload_contract'] = add('workload-contract.json', workload_contract)
    if masterdata_contract is not None:
        document = json.loads(masterdata_contract)
        if document.get('schema_version') != 1 or document.get('runtime_accepted') is not False or not document.get('version'):
            raise ValueError('A source-bound masterdata contract is required')
        bootstrap['masterdata_contract'] = add('masterdata-contract.json', masterdata_contract)
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now+datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'mosip': {'approved': False, 'capacity_apply_allowed': False,
                                   'tfvars_path': tfvars['path'], 'tfvars_sha256': tfvars['sha256'],
                                   'bootstrap': bootstrap,
                                   'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def lifecycle_template(environment, action, sources, revision, now):
    """The unapproved pause or resume starting review for a selection environment.

    `lifecycle-pause:<capacity run>` and `lifecycle-resume:<capacity run>` rebind its inventory and retained volumes
    to the machines that run created, and check them against the live instances. `sources` are the current source
    rows so the executing code is bound to the review.
    """
    if operation_scope(environment)['profile'] == 'rdi-reference':
        raise ValueError('The reference environment keeps its own lifecycle reviews')
    return _lifecycle_skeleton(environment, action, sources, revision, now)


def reference_lifecycle_template(environment, action, sources, revision, now):
    """The same unapproved pause or resume starting review, for the reference environment only.

    The reference lifecycle handler (`reference_capacity.lifecycle`) checks the identical fields, against its own tags and
    all of its machines; this is a separate entry point so the selection one keeps refusing the reference profile."""
    if operation_scope(environment)['profile'] != 'rdi-reference':
        raise ValueError('This lifecycle review is for the reference environment only')
    return _lifecycle_skeleton(environment, action, sources, revision, now)


def _lifecycle_skeleton(environment, action, sources, revision, now):
    if action not in ('pause', 'resume'):
        raise ValueError('Lifecycle action must be pause or resume')
    placeholder = b'{"hosts": {}}\n'
    files = {'inventory.json': placeholder}
    rows = [{'path': BUNDLE+'inventory.json', 'sha256': digest(placeholder), 'private': True}] + list(sources)
    review = {'environment': environment, 'kit_revision': revision,
              'expires_at': (now+datetime.timedelta(hours=VALIDITY_HOURS)).isoformat(),
              'stages': {'capacity': {'action': action, 'approved': False, 'capacity_apply_allowed': False,
                                      'inventory': {'path': BUNDLE+'inventory.json', 'sha256': digest(placeholder)},
                                      'retained_volumes': {}, 'bound_files': sorted(rows, key=lambda r: r['path'])}}}
    return review, files


def write_lifecycle(environment, action, output, revision, now):
    import review_preparation as rp
    review, files = lifecycle_template(environment, action, rp.destroy_sources(KIT, environment), revision, now)
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    for name, raw in files.items():
        fd = os.open(output/name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    raw = encode(review)
    fd = os.open(output/'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def write_hosts(environment, output, revision, now, **inputs):
    review, files = hosts_template(environment, revision=revision, now=now, **inputs)
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    for name, raw in files.items():
        target = output/name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    raw = (json.dumps(review, indent=2)+'\n').encode()
    fd = os.open(output/'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def write_platform(environment, output, revision, now, **inputs):
    review, files = platform_template(environment, revision=revision, now=now, **inputs)
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    for name, raw in files.items():
        target = output/name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    raw = encode(review)
    fd = os.open(output/'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def compiled_platform(environment, size):
    """Compile the live platform and external inputs with fresh credentials, and gather the locked charts."""
    sys.path[:0] = [str(KIT/'scripts/implementation')]
    from build_external_bootstrap import CAPTCHA_KEYS
    from kit_environments import environment as declared, kit_configuration
    from profile_external_inputs import compile_profile_external, external_releases
    from profile_platform_inputs import compile_profile_platform
    from profile_render import chart_row, offline_external_credentials
    from profile_selection import for_environment
    import selection_credentials
    cache = KIT/'private/upstream-artifacts'
    lock = json.loads((KIT/'upstream-lock.json').read_bytes())
    config = kit_configuration(environment)
    platform = compile_profile_platform(config, cache, lock, size)
    names = list(offline_external_credentials(lock, cache)['keycloak_client_secrets'])
    credentials = selection_credentials.generate(environment, names, CAPTCHA_KEYS)
    external = compile_profile_external(config, credentials, platform['global'], cache, lock, size=size)
    grab = lambda layer, release: (cache/chart_row(lock, layer, release)['cache_filename']).read_bytes()
    charts = {'platform': {'istio-operator': (cache/(ISTIO_OPERATOR_SHA+'.tgz')).read_bytes(),
                           'rancher-monitoring-crd': grab('prereq', 'rancher-monitoring-crd')},
              'external': {c['name']: grab('external', c['name']) for c in external_releases(for_environment(declared(environment)))}}
    return platform, external, charts, credentials['postgres_root_password']


def write_mosip(environment, output, revision, now, **inputs):
    review, files = mosip_template(environment, revision=revision, now=now, **inputs)
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    for name, raw in files.items():
        target = output/name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    raw = encode(review)
    fd = os.open(output/'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def compiled_mosip(environment, size, minio_user, minio_password):
    """Compile the live MOSIP inputs with fresh retained secrets and the platform's S3 credential."""
    sys.path[:0] = [str(KIT/'scripts/implementation')]
    from build_mosip_inputs import conf_secret_contracts, package
    from kit_environments import environment as declared, kit_configuration
    from profile_mosip_inputs import compile_profile_mosip
    from profile_render import module_components
    from profile_selection import for_environment, kept_names
    import selection_credentials
    cache = KIT/'private/upstream-artifacts'
    from profile_render import esignet_inputs
    selection = for_environment(declared(environment))
    # With eSignet kept, the applications compile against the eSignet-extended lock, as the offline render does.
    lock = esignet_inputs(environment, cache)['lock'] if kept_names(selection, 'esignet') else json.loads((KIT/'upstream-lock.json').read_bytes())
    credentials = selection_credentials.generate_mosip(environment, conf_secret_contracts(lock, cache), minio_user, minio_password)
    inputs = compile_profile_mosip(kit_configuration(environment), credentials, cache, lock, selection, size)
    charts = {c['name']: Path(package(lock, cache, c['name'])[1]).read_bytes() for c in module_components(selection)}
    return inputs, charts, json.dumps(lock).encode()


def write(environment, tfvars, output, revision, now):
    tfvars_raw = Path(tfvars).read_bytes()
    review = template(environment, tfvars_raw, revision, now)
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    (output/TFVARS).write_bytes(tfvars_raw)
    (output/TFVARS).chmod(0o600)
    raw = (json.dumps(review, indent=2)+'\n').encode()
    fd = os.open(output/'stage.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    return digest(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--stage', choices=('capacity', 'hosts', 'platform', 'mosip', 'pause', 'resume'), default='capacity')
    parser.add_argument('--environment', required=True)
    parser.add_argument('--tfvars', type=Path, required=True, help='private machines.tfvars.json for the environment')
    parser.add_argument('--output', type=Path, required=True, help='new directory; refused if it exists')
    parser.add_argument('--ssh-key', type=Path, help='hosts: SSH private key')
    parser.add_argument('--tls-dir', type=Path, help='hosts: directory holding main.crt and main.key')
    parser.add_argument('--artifacts-from', type=Path, help='hosts: an existing reviewed hosts stage.json whose artifact rows are reused')
    parser.add_argument('--public-host', action='append', help='hosts: public host; repeat')
    parser.add_argument('--reference-platform', type=Path, help='platform: an existing reviewed platform stage.json (kubectl digest)')
    parser.add_argument('--size', help='platform and mosip: size tier (default: the environment size)')
    parser.add_argument('--minio-inputs', type=Path, help='mosip: the platform bundle inputs/external/minio.json (shared S3 credential)')
    parser.add_argument('--workload-contract', type=Path, help='mosip: the reviewed workload contract `verify` checks (cluster identity left as the placeholder)')
    args = parser.parse_args()
    revision = subprocess.check_output(['git', '-C', str(KIT), 'rev-parse', 'HEAD'], text=True).strip()
    now = datetime.datetime.now(datetime.timezone.utc)
    if args.stage == 'capacity':
        sha = write(args.environment, args.tfvars, args.output, revision, now)
        files = ['stage.json', TFVARS]
    elif args.stage in ('pause', 'resume'):
        sha = write_lifecycle(args.environment, args.stage, args.output, revision, now)
        files = ['stage.json', 'inventory.json']
    elif args.stage == 'mosip':
        from kit_environments import environment as declared
        reference = json.loads(args.reference_platform.read_bytes())['stages']['platform']['bound_files']
        kubectl, = [r['sha256'] for r in reference if r['path'] == BUNDLE+'tools/kubectl']
        auth = json.loads(args.minio_inputs.read_bytes())['values']['auth']
        inputs, charts, extended = compiled_mosip(args.environment, args.size or declared(args.environment)['size'], auth['rootUser'], auth['rootPassword'])
        configuration = json.loads(args.tfvars.read_bytes())['configuration']
        sha = write_mosip(args.environment, args.output, revision, now, configuration=configuration, mosip_inputs=inputs,
                          charts=charts, kubectl_sha256=kubectl, integration_lock=extended,
                          workload_contract=args.workload_contract.read_bytes() if args.workload_contract else None)
        files = sorted(p.relative_to(args.output).as_posix() for p in args.output.rglob('*') if p.is_file())
    elif args.stage == 'platform':
        from kit_environments import environment as declared
        hosts_rows = json.loads(args.artifacts_from.read_bytes())['stages']['hosts']['bound_files']
        csi, = [r['sha256'] for r in hosts_rows if r['path'] == ARTIFACTS+'csi.tgz']
        reference = json.loads(args.reference_platform.read_bytes())['stages']['platform']['bound_files']
        kubectl, = [r['sha256'] for r in reference if r['path'] == BUNDLE+'tools/kubectl']
        platform, external, charts, password = compiled_platform(args.environment, args.size or declared(args.environment)['size'])
        configuration = json.loads(args.tfvars.read_bytes())['configuration']
        sha = write_platform(args.environment, args.output, revision, now, configuration=configuration, platform_inputs=platform,
                             external_inputs=external, charts=charts, csi_sha256=csi, kubectl_sha256=kubectl, admin_password=password)
        files = sorted(p.relative_to(args.output).as_posix() for p in args.output.rglob('*') if p.is_file())
    else:
        reference = json.loads(args.artifacts_from.read_bytes())['stages']['hosts']['bound_files']
        sha = write_hosts(args.environment, args.output, revision, now, ssh_key=args.ssh_key.read_bytes(),
                          certificate=(args.tls_dir/'main.crt').read_bytes(), private_key=(args.tls_dir/'main.key').read_bytes(),
                          vpc_id=json.loads(args.tfvars.read_bytes())['foundation']['vpc_id'], public_hosts=args.public_host,
                          artifact_rows=[r for r in reference if r['path'].startswith(ARTIFACTS)])
        files = sorted(p.relative_to(args.output).as_posix() for p in args.output.rglob('*') if p.is_file())
    print(json.dumps({'environment': args.environment, 'stage': args.stage, 'stage_json_sha256': sha,
                      'files': files, 'output': str(args.output)}))


if __name__ == '__main__':
    main()
