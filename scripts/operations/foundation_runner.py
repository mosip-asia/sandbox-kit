#!/usr/bin/env python3
"""Execute only a hash-reviewed small foundation test, under with_guard.py.

The protected review, Terraform plan and retained artifact directory are supplied
by the operator. Nothing is authorized by a readiness boolean. General MOSIP,
OBS, Rancher and hackathon deployment remain unavailable.
"""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

from aws_session import add_auth_arguments, session

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import aws_profile, environment as declared_environment, identifiers, load as load_config
from kit_environments import operation_scope, reference, shared_identifiers


def registered():
    """The registered reference environment this harness is allowed to touch: its scope, names and domain."""
    config = load_config()
    env_id = reference(config)['id']
    return {'id': env_id, 'scope': operation_scope(env_id, config), 'names': identifiers(env_id, config),
            'shared': shared_identifiers(config), 'domain': declared_environment(env_id, config)['domain'],
            'ami_id': config['compute']['ami_id'], 'profile': aws_profile(config)}


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def sources():
    paths = [p for folder in ['foundation-hosts', 'foundation-storage', 'host-contract', 'environment-contract']
             for p in (KIT / 'terraform/modules' / folder).glob('*.tf')]
    paths += [KIT / 'terraform/layers' / layer / name for layer in ['machines', 'platform']
              for name in ['main.tf', '.terraform.lock.hcl']]
    paths += [Path(__file__).with_name(name) for name in ['foundation_runner.py', 'foundation_support.py',
              'foundation_rke2.py', 'foundation_probe.py', 'install_locked_os.py', 'pin_manifest_images.py',
              'aws_session.py', 'with_guard.py', 'wireguard.sh', 'action_run_record.py']]
    paths += [KIT / name for name in ['sandbox-kit.config.json', 'scripts/implementation/kit_environments.py',
                                     'terraform/os-package-lock.json', 'terraform/os-package-payloads.json',
                                     'terraform/bootstrap/foundation-policy.tf',
                                     'tests/test_foundation_harness.py', 'tests/test_foundation_cleanup_execution.py',
                                     '.github/workflows/sandbox-kit-foundation.yml',
                                     'scripts/implementation/foundation_bundle.py']]
    return {str(p.relative_to(KIT)): sha(p) for p in sorted(paths)}


def artifact_spec(lock):
    packages = json.loads((KIT / 'terraform/os-package-payloads.json').read_bytes())
    if packages['os_package_lock_sha256'] != sha(KIT / 'terraform/os-package-lock.json'):
        raise ValueError('OS manifest differs from reviewed metadata')
    expected = {'os/' + p['cache_filename']: p['sha256'] for p in packages['packages']}
    chart = next(a for a in lock['foundation_artifacts'] if a.get('name') == 'csi-driver-nfs')
    expected['csi.tgz'] = chart['sha256']
    helm = next(a for a in lock['foundation_artifacts'] if a.get('name') == 'helm' and a['platform'] == 'linux-amd64')
    expected['helm.tgz'] = helm['sha256']
    installer = next(a for a in lock['foundation_artifacts'] if a.get('name') == 'rke2' and a['type'] == 'installer_source')
    release = next(a for a in lock['foundation_artifacts'] if a.get('name') == 'rke2' and a['type'] == 'release_manifest')
    expected.update({'rke2/install.sh': installer['sha256'], 'rke2/sha256sum-amd64.txt': release['sha256']})
    expected.update({'rke2/' + p['filename']: p['sha256'] for p in release['payloads']
                     if p['filename'] in ['rke2.linux-amd64.tar.gz', 'rke2-images.linux-amd64.tar.zst']})
    return expected


def runner_artifacts(lock):
    packages = json.loads((KIT / 'terraform/os-package-payloads.json').read_bytes())
    names = {'os/' + p['cache_filename'] for p in packages['packages'] if p['package'] in ['wireguard-tools', 'python3-yaml']}
    return {name: digest for name, digest in artifact_spec(lock).items() if name in names}


def dependency_sources():
    """Only dependency manifests are pinned across repository revisions."""
    return {name: digest for name, digest in sources().items()
            if name.endswith('/.terraform.lock.hcl') or name in
            ('terraform/os-package-lock.json', 'terraform/os-package-payloads.json')}


def verify_contract(lock):
    # The execution review still binds the actual source bytes for this run;
    # only dependency manifests require manually maintained lock pins.
    expected = {'scope': 'sandboxkit-small-foundation-test', 'source_hashes': dependency_sources(),
                'artifact_hashes': artifact_spec(lock), 'excluded': ['MOSIP', 'OBS', 'Rancher', 'hackathon'],
                'runtime_accepted': False}
    if lock.get('foundation_test') != expected:
        raise ValueError('Foundation test consumers/artifacts are not bound by the current upstream lock')


def verify_review(path, digest):
    if sha(path) != digest:
        raise ValueError('Review bytes differ from the explicit reviewed digest')
    review = json.loads(path.read_bytes())
    verify_contract(json.loads((KIT / 'upstream-lock.json').read_bytes()))
    if review.get('schema_version') != 1 or review.get('scope') != 'sandboxkit-small-foundation-test':
        raise ValueError('Only the reviewed two-host foundation test is supported')
    if review['lock_sha256'] != sha(KIT / 'upstream-lock.json') or review['source_hashes'] != sources():
        raise ValueError('Lock or executing sources differ from review')
    return review


def machine_changes(plan, reapply=False, expected=None):
    changes = [r for r in plan.get('resource_changes', []) if r['mode'] == 'managed']
    expected = expected or {'aws_instance': 2, 'aws_ebs_volume': 3, 'aws_volume_attachment': 3,
                'aws_key_pair': 1, 'aws_security_group': 1}
    actual = {kind: sum(r['type'] == kind for r in changes) for kind in {r['type'] for r in changes}}
    allowed = [['no-op']] if reapply else [['create']]
    if actual != expected or any(r['change']['actions'] not in allowed for r in changes):
        raise ValueError('Machine plan contains an unexpected owner/action or fails normal reapply convergence')
    here = registered()
    for resource in changes:
        value = resource['change']['after']
        required_tags = here['names']['identity_tags']
        if resource['type'] not in ('aws_volume_attachment', 'aws_route53_record'):
            tags = value.get('tags_all', value.get('tags', {})) or {}
            if any(tags.get(key) != expected for key, expected in required_tags.items()):
                raise ValueError('Foundation resource lacks required ownership tags')
        if resource['type'] == 'aws_instance':
            # Root tags must be present in the launch request, before IAM authorization.
            if any((value.get('volume_tags') or {}).get(key) != expected for key, expected in required_tags.items()):
                raise ValueError('Root volume lacks required launch-time ownership tags')
            if (value['ami'] != here['ami_id'] or value['associate_public_ip_address'] is not False
                    or not value['root_block_device'][0]['encrypted'] or value['metadata_options'][0]['http_tokens'] != 'required'):
                raise ValueError('Unexpected AMI, public address, disk or metadata configuration')
    return changes


def verify_environment_instances(instances):
    required = registered()['names']['identity_tags']
    if len(instances) != 2 or any(any({t['Key']: t['Value'] for t in row.get('Tags', [])}.get(key) != value
                                     for key, value in required.items()) for row in instances):
        raise ValueError('Instance ownership check failed; shared resources are excluded')


def verify_private_source(config, instances):
    """Check the shared WireGuard SNAT source before creating private machines."""
    if len(instances) != 1:
        raise ValueError('Exactly one running shared WireGuard access host is required')
    access = instances[0]
    tags = {tag['Key']: tag['Value'] for tag in access.get('Tags', [])}
    if (access.get('State', {}).get('Name') != 'running'
            or access.get('VpcId') != config['foundation']['vpc_id']
            or tags.get('KitSharedBase') != shared_identifiers(load_config())['id'] or tags.get('KitRole') != 'wireguard'):
        raise ValueError('Shared access host identity, VPC or state differs from the reviewed foundation')
    source = ipaddress.ip_address(access['PrivateIpAddress'])
    allowed = ipaddress.ip_network(config['foundation']['vpn_cidr'], strict=True)
    if source.version != 4 or not source.is_private or allowed.prefixlen != 32 or source not in allowed:
        raise ValueError('Foundation ingress must allow only the translated access host private /32 source')


def disposable_platform_changes(plan):
    allowed = {
        'module.foundation_storage[0].helm_release.nfs',
        'module.foundation_storage[0].kubernetes_storage_class_v1.nfs["nfs-csi"]',
        'module.foundation_storage[0].kubernetes_storage_class_v1.nfs["nfs-csi-activemq"]',
    }
    changes = [row for row in plan.get('resource_changes', []) if row['mode'] == 'managed']
    if (len({row['address'] for row in changes}) != len(changes)
            or any(row['address'] not in allowed or row['change']['actions'] != ['delete'] for row in changes)):
        raise ValueError('Disposable cleanup may delete only the three test CSI/storage-class owners')
    return changes


def reviewed_host_fingerprints(review, instance_ids):
    pins = review.get('authenticated_host_fingerprints', {})
    if not isinstance(pins, dict) or (pins and set(pins) != set(instance_ids)):
        raise ValueError('Reviewed SSH fingerprints differ from the current instance identities')
    if any(not isinstance(value, str) or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', value)
           for value in pins.values()):
        raise ValueError('Invalid reviewed SSH fingerprint')
    return pins


def authenticate_host_key(address, keys, console=None, expected=None):
    """Authenticate a scan using first-boot console proof or a reviewed prior pin."""
    if expected is None:
        if not isinstance(console, str):
            raise ValueError('EC2 console does not provide an authenticated SSH fingerprint')
        if 'SHA256:' not in console:
            try:
                console = base64.b64decode(console, validate=True).decode()
            except (ValueError, UnicodeError):
                raise ValueError('No authenticated SSH fingerprint in EC2 console')
    elif not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}', expected):
        raise ValueError('Invalid reviewed SSH fingerprint')
    for key in keys:
        parts = key.split()
        if len(parts) != 3 or parts[0] != address or parts[1] != 'ssh-ed25519':
            continue
        try:
            raw = base64.b64decode(parts[2], validate=True)
        except ValueError:
            continue
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        matches = fingerprint == expected if expected is not None else fingerprint in console
        if matches:
            return ' '.join(parts[1:]), fingerprint
    raise ValueError('SSH scan does not match the authenticated host fingerprint')


def wait_for_service(check, timeout=600):
    """Poll read-only readiness after boot, with a bounded deadline."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return check()
        except (RuntimeError, subprocess.TimeoutExpired):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('Service did not become ready after host restart')
            time.sleep(min(5, remaining))


def retained_cleanup(remove_fixtures, stop_instances):
    result = {'fixtures_removed': False, 'disks_retained': True, 'cloud_resources_deleted': False}
    try:
        remove_fixtures()
        result['fixtures_removed'] = True
    except Exception as failure:
        result['fixture_cleanup_error_type'] = type(failure).__name__
        result['fixture_cleanup_omitted'] = 'Private node/fixture unavailable; data retained for reviewed follow-up'
    finally:
        try:
            stop_instances()
            result['environment_instances_stopped'] = True
        except Exception as failure:
            result['environment_instances_stopped'] = False
            result['stop_error_type'] = type(failure).__name__
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_auth_arguments(parser)
    registered_scope = registered()['scope']
    parser.add_argument('--account', default=registered_scope['account'], choices=[registered_scope['account']])
    parser.add_argument('--region', default=registered_scope['region'], choices=[registered_scope['region']])
    parser.add_argument('--phase', choices=['plan', 'plan-reapply', 'deploy', 'reapply', 'recover', 'cleanup'], required=True)
    parser.add_argument('--review', type=Path)
    parser.add_argument('--review-sha256')
    parser.add_argument('--inputs', type=Path)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path)
    parser.add_argument('--ssh-key', type=Path)
    parser.add_argument('--bucket', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    here = registered()
    if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + here['id']:
        raise ValueError('Run the foundation test under the registered environment guard')
    if args.profile not in [None, here['profile']] or args.bucket != here['scope']['bucket']:
        raise ValueError('Only the registered AWS profile and state backend are allowed')
    verify_contract(json.loads((KIT / 'upstream-lock.json').read_bytes()))
    env, aws = session(args)
    for name in ['TF_LOG', 'TF_LOG_CORE', 'TF_LOG_PROVIDER', 'TF_LOG_PATH']:
        env.pop(name, None)
    args.work.mkdir(parents=True, exist_ok=True, mode=0o700)
    log = args.work / 'operations.log'

    def run(command, data=None, expected=(0,), timeout=1200, sensitive=False):
        result = subprocess.run(command, cwd=KIT, env=env, input=data, capture_output=True, timeout=timeout)
        with log.open('ab') as stream:
            stream.write(('$ ' + shlex.join(command) + '\n').encode())
            stream.write(b'[protected credential output omitted]\n' if sensitive else result.stdout + result.stderr)
        if result.returncode not in expected:
            raise RuntimeError('Foundation operation failed; raw output remains in protected operations.log')
        return result.stdout

    # Terraform roots explicitly select the registered local profile (aws.profile). OIDC credentials remain in
    # a temporary private named profile, never Terraform values or public output.
    if args.oidc_role_arn:
        credentials = args.work / 'aws-credentials'
        credentials.write_text('[' + here['profile'] + ']\n' + ''.join(name + ' = ' + env[key] + '\n' for name, key in [
            ('aws_access_key_id', 'AWS_ACCESS_KEY_ID'), ('aws_secret_access_key', 'AWS_SECRET_ACCESS_KEY'),
            ('aws_session_token', 'AWS_SESSION_TOKEN')]))
        env['AWS_SHARED_CREDENTIALS_FILE'] = str(credentials.resolve())
    if args.phase in ['plan', 'plan-reapply']:
        import tarfile
        version = json.loads(run(['terraform', 'version', '-json']))
        if version['platform'] != 'linux_amd64' or version['terraform_version'] != '1.16.0':
            raise ValueError('Execution plans must be prepared with Terraform 1.16.0 on the Linux runner')
        if not args.inputs:
            raise ValueError('Protected machine inputs are required')
        data = json.loads(args.inputs.read_bytes())
        if data['configuration']['environment_id'] != here['id'] or data['configuration']['profile'] != 'rdi-reference':
            raise ValueError('Wrong foundation identity/profile')
        plan = args.work / 'machines.tfplan'
        run(['terraform', '-chdir=terraform/layers/machines', 'plan', '-lock=false', '-input=false', '-no-color',
             '-var-file=' + str(args.inputs.resolve()), '-out=' + str(plan.resolve())])
        raw = run(['terraform', '-chdir=terraform/layers/machines', 'show', '-json', str(plan.resolve())])
        machine_changes(json.loads(raw), args.phase == 'plan-reapply')
        plan_json = args.work / 'machines.plan.json'
        plan_json.write_bytes(raw)
        review = {'schema_version': 1, 'scope': 'sandboxkit-small-foundation-test',
                  'lock_sha256': sha(KIT / 'upstream-lock.json'), 'source_hashes': sources(),
                  'machine_plan_sha256': sha(plan), 'machine_inputs_sha256': sha(args.inputs),
                  'plan_json_sha256': sha(plan_json), 'plan_platform': version['platform'], 'plan_workspace': str(KIT),
                  'artifact_pack_sha256': None, 'runner_pack_sha256': None,
                  'reapply': args.phase == 'plan-reapply', 'runtime_accepted': False}
        file = args.work / 'review.json'
        file.write_text(json.dumps(review, indent=2) + '\n')
        bundle = args.work / 'planned.tar'
        with tarfile.open(bundle, 'w') as archive:
            for name, path in [('review.json', file), ('machines.tfplan', plan), ('machines.plan.json', plan_json), ('machines.tfvars.json', args.inputs)]:
                item = tarfile.TarInfo(name)
                item.size, item.mode = path.stat().st_size, 0o600
                with path.open('rb') as stream:
                    archive.addfile(item, stream)
        key = here['names']['state_prefix'] + '/reviews/foundation/planned/' + os.environ['GITHUB_RUN_ID'] + '.tar'
        if bundle.stat().st_size > 5 * 1024 * 1024:
            raise ValueError('Protected plan bundle exceeds the 5 MiB review limit')
        run(aws + ['s3api', 'put-object', '--bucket', args.bucket, '--key', key, '--body', str(bundle),
                   '--expected-bucket-owner', here['scope']['account'], '--server-side-encryption', 'AES256'])
        result = {'phase': args.phase, 'protected_plan_bundle': {'bucket': args.bucket, 'key': key, 'sha256': sha(bundle)},
                  'planned_environment_vms': 2, 'shared_vms': 1, 'external_active_runner_vms': 1,
                  'workload_resources_changed': False, 'hosts_started': 0, 'execution_review_complete': False}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, sort_keys=True))
        return
    if not all([args.review, args.review_sha256, args.artifacts, args.ssh_key]):
        raise ValueError('Execution requires the protected reviewed plan, artifacts and SSH key')
    review = verify_review(args.review, args.review_sha256)
    if review.get('plan_platform') != 'linux_amd64' or review.get('plan_workspace') != str(KIT):
        raise ValueError('Saved plans must match the Linux runner platform and absolute workspace')
    if args.ssh_key.stat().st_mode & 0o077:
        raise ValueError('SSH key must be protected')
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    discard_platform = args.phase == 'cleanup' and review.get('remove_test_platform') is True
    selected = artifact_spec(lock) if args.phase in ['deploy', 'reapply'] or discard_platform else runner_artifacts(lock)
    for relative, digest in selected.items():
        if sha(args.artifacts / relative) != digest:
            raise ValueError('Retained foundation artifact bytes changed')
    inputs = args.review.parent / 'machines.tfvars.json'
    planfile = args.review.parent / 'machines.tfplan'
    if sha(inputs) != review['machine_inputs_sha256']:
        raise ValueError('Machine configuration changed')
    config = json.loads(inputs.read_bytes())
    if args.phase != 'cleanup':
        access = json.loads(run(aws + ['ec2', 'describe-instances', '--filters',
                                      'Name=tag:Name,Values=' + here['shared']['access_host_name_tag'],
                                      'Name=instance-state-name,Values=running', '--output', 'json']))
        verify_private_source(config, [host for row in access['Reservations'] for host in row['Instances']])
    public = run(['ssh-keygen', '-y', '-f', str(args.ssh_key)]).decode().split()[:2]
    if public != config['foundation']['ssh_public_key'].split()[:2]:
        raise ValueError('CI SSH key differs from reviewed public key')
    if args.phase in ['deploy', 'reapply']:
        if sha(planfile) != review['machine_plan_sha256']:
            raise ValueError('Saved machine plan changed')
        plan = json.loads(run(['terraform', '-chdir=terraform/layers/machines', 'show', '-json', str(planfile.resolve())]))
        machine_changes(plan, args.phase == 'reapply')
        run(['terraform', '-chdir=terraform/layers/machines', 'apply', '-input=false', '-no-color', str(planfile.resolve())])
    inventory = json.loads(run(['terraform', '-chdir=terraform/layers/machines', 'output', '-json', 'foundation_inventory']))
    hosts = inventory['hosts']
    main_name, support_name = here['names']['foundation_hosts']['main'], here['names']['foundation_hosts']['support']
    if set(hosts) != {main_name, support_name}:
        raise ValueError('Unexpected foundation inventory; never touch shared/OBS hosts')
    node, support = hosts[main_name], hosts[support_name]
    ids = [host['id'] for host in hosts.values()]
    actual = json.loads(run(aws + ['ec2', 'describe-instances', '--instance-ids'] + ids + ['--output', 'json']))
    found = [instance for reservation in actual['Reservations'] for instance in reservation['Instances']]
    verify_environment_instances(found)
    for host in hosts.values():
        if not any(host['private_ip'] == i['PrivateIpAddress'] and host['id'] == i['InstanceId'] for i in found):
            raise ValueError('Terraform host identity/address differs from EC2')
        ip = ipaddress.ip_address(host['private_ip'])
        if not any(ip in ipaddress.ip_network(net) for net in ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']):
            raise ValueError('Private foundation IPv4 address required')
    known = args.work / 'known_hosts'
    pins = reviewed_host_fingerprints(review, ids)
    authenticated = {}

    def pin_host(host):
        # Reboots need not repeat first-boot fingerprints in the console. Prior
        # pins are accepted only through the hash-reviewed execution bundle.
        expected = pins.get(host['id'])
        console = None if expected else json.loads(run(aws + ['ec2', 'get-console-output', '--instance-id', host['id'], '--latest', '--output', 'json']))['Output']
        keys = run(['ssh-keyscan', '-T', '10', '-t', 'ed25519', host['private_ip']]).decode().splitlines()
        key, fingerprint = authenticate_host_key(host['private_ip'], keys, console, expected)
        with known.open('a') as stream:
            stream.write(host['id'] + ' ' + key + '\n')
        authenticated[host['id']] = fingerprint

    def options(host):
        return ['-i', str(args.ssh_key.resolve()), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', 'UserKnownHostsFile=' + str(known.resolve()), '-o', 'HostKeyAlias=' + host['id'], '-o', 'ConnectTimeout=10']

    def remote(host, command, sensitive=False, timeout=1200):
        return run(['ssh'] + options(host) + ['ubuntu@' + host['private_ip'], command], sensitive=sensitive, timeout=timeout)

    def copy(host, source, target):
        if source.is_dir():
            remote(host, 'mkdir -p ' + shlex.quote(target))
            # Streaming avoids both nested directories on reapply and buffering
            # the multi-GB airgap archive in runner memory.
            with subprocess.Popen(['tar', '--exclude=__pycache__', '-C', str(source), '-cf', '-', '.'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as tar:
                result = subprocess.run(['ssh'] + options(host) + ['ubuntu@' + host['private_ip'], 'tar -xf - -C ' + shlex.quote(target)],
                                        stdin=tar.stdout, capture_output=True, timeout=1200)
                tar.stdout.close()
                if result.returncode or tar.wait():
                    raise RuntimeError('Private artifact transfer failed')
        else:
            run(['scp'] + options(host) + [str(source), 'ubuntu@' + host['private_ip'] + ':' + target])

    if args.phase == 'cleanup':
        raise ValueError('Legacy small-foundation cleanup is disabled; a topology-specific live destroy guard is required')
    run(aws + ['ec2', 'wait', 'instance-status-ok', '--instance-ids'] + ids)
    for host in hosts.values():
        pin_host(host)
    if args.phase == 'recover':
        run(aws + ['ec2', 'stop-instances', '--instance-ids'] + ids)
        run(aws + ['ec2', 'wait', 'instance-stopped', '--instance-ids'] + ids)
        run(aws + ['ec2', 'start-instances', '--instance-ids', support['id']])
        run(aws + ['ec2', 'wait', 'instance-status-ok', '--instance-ids', support['id']])
        wait_for_service(lambda: remote(support, 'sudo systemctl is-active --quiet nfs-server postgresql@15-main nginx', timeout=30))
        run(aws + ['ec2', 'start-instances', '--instance-ids', node['id']])
        run(aws + ['ec2', 'wait', 'instance-status-ok', '--instance-ids', node['id']])
        wait_for_service(lambda: remote(node, 'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml --request-timeout=10s get --raw=/readyz', timeout=30))
        remote(node, 'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml wait --for=condition=Ready node/' + main_name + ' --timeout=600s')
    root = '/home/ubuntu/kit-foundation'
    if args.phase == 'recover':
        copy(node, KIT / 'scripts/operations/foundation_probe.py', root + '/operations/foundation_probe.py')
        copy(node, KIT / 'upstream-lock.json', root + '/upstream-lock.json')
    if args.phase in ['deploy', 'reapply']:
        cfg = {'account': here['scope']['account'], 'region': here['scope']['region'], 'instance_id': support['id'],
               'domain': here['domain'],
               'volumes': {role: disk['volume_id'] for role, disk in support['data_disks'].items()},
               'initialize_volume_ids': [d['volume_id'] for d in support['data_disks'].values()] if args.phase == 'deploy' else [],
               'client_cidrs': [node['private_ip'] + '/32'], 'nfs_uid': 1001, 'nfs_gid': 1001,
               'nfs_mode': '0777', 'node_private_ip': node['private_ip']}
        if set(cfg['volumes']) != {'nfs', 'postgres', 'activemq'}:
            raise ValueError('Support disks differ from the reviewed reference layout')
        support_file = args.work / 'support.json'
        support_file.write_text(json.dumps(cfg))
        for host in hosts.values():
            remote(host, 'umask 077; mkdir -p ' + root)
            copy(host, KIT / 'scripts/operations', root + '/operations')
            copy(host, KIT / 'upstream-lock.json', root + '/upstream-lock.json')
            copy(host, KIT / 'terraform/os-package-payloads.json', root + '/os-package-payloads.json')
            copy(host, args.artifacts / 'os', root + '/os')
            remote(host, f'sudo /usr/bin/python3 {root}/operations/install_locked_os.py --manifest {root}/os-package-payloads.json --manifest-sha256 {sha(KIT / "terraform/os-package-payloads.json")} --payload-directory {root}/os --instance-id {host["id"]} --account {here["scope"]["account"]} --region {here["scope"]["region"]} --execute-reviewed-install')
        copy(support, support_file, root + '/support.json')
        remote(support, f'sudo /usr/bin/python3 {root}/operations/foundation_support.py --configuration {root}/support.json --execute-reviewed-bootstrap')
        copy(node, args.artifacts / 'rke2', root + '/rke2')
        remote(node, f'sudo /usr/bin/python3 {root}/operations/foundation_rke2.py --lock {root}/upstream-lock.json --lock-sha256 {sha(KIT / "upstream-lock.json")} --artifact-directory {root}/rke2 --instance-id {node["id"]} --account {here["scope"]["account"]} --region {here["scope"]["region"]} --node-name {main_name} --private-ip {node["private_ip"]} --execute-reviewed-bootstrap')
        kubeconfig = args.work / 'kubeconfig'
        raw = remote(node, 'sudo cat /etc/rancher/rke2/rke2.yaml', sensitive=True)
        kubeconfig.write_bytes(raw.replace(b'https://127.0.0.1:6443', ('https://' + node['private_ip'] + ':6443').encode()))
        platform = {'configuration': config['configuration'], 'foundation': {
            'kubeconfig_path': str(kubeconfig.resolve()), 'chart_path': str((args.artifacts / 'csi.tgz').resolve()),
            'lock_path': str(KIT / 'upstream-lock.json'), 'postrenderer_path': str(KIT / 'scripts/operations/pin_manifest_images.py'),
            'nfs_server': support['private_ip']}}
        platform_file = args.work / 'platform.tfvars.json'
        platform_file.write_text(json.dumps(platform))
        platform_plan = args.work / 'platform.tfplan'
        run(['terraform', '-chdir=terraform/layers/platform', 'plan', '-input=false', '-no-color',
             '-var-file=' + str(platform_file.resolve()), '-out=' + str(platform_plan.resolve())])
        rendered = json.loads(run(['terraform', '-chdir=terraform/layers/platform', 'show', '-json', str(platform_plan.resolve())]))
        resources = [r for r in rendered['resource_changes'] if r['mode'] == 'managed']
        if (len(resources) != 3 or sorted(r['type'] for r in resources) != ['helm_release', 'kubernetes_storage_class_v1', 'kubernetes_storage_class_v1']
                or any(r['change']['actions'] not in ([['no-op']] if args.phase == 'reapply' else [['create']]) for r in resources)):
            raise ValueError('Platform plan differs from reviewed CSI-only scope or fails reapply convergence')
        try:
            run(['terraform', '-chdir=terraform/layers/platform', 'apply', '-input=false', '-no-color', str(platform_plan.resolve())])
        except Exception:
            # Helm atomic rollback removes failed Pods. Scheduling events and
            # node labels remain useful and must stay in protected diagnostics.
            kubectl = 'sudo /var/lib/rancher/rke2/bin/kubectl --kubeconfig=/etc/rancher/rke2/rke2.yaml --request-timeout=15s '
            for query in ['get nodes -o json', '-n kube-system get events -o json', '-n kube-system get pods -o json']:
                try:
                    remote(node, kubectl + query)
                except Exception:
                    pass  # Preserve the original failure and continue owned cleanup.
            raise
    password = args.work / 'postgres.password'
    password.write_bytes(remote(support, 'sudo cat /var/lib/sandbox-kit/postgres.password', sensitive=True))
    copy(node, password, root + '/postgres.password')
    mode = 'write' if args.phase == 'deploy' else 'assert'
    try:
        output = remote(node, f'sudo /usr/bin/python3 {root}/operations/foundation_probe.py --lock {root}/upstream-lock.json --server {support["private_ip"]} --password-file {root}/postgres.password --mode {mode} --execute-reviewed-test')
        result = json.loads(output.decode().strip().splitlines()[-1])
    finally:
        password.unlink(missing_ok=True)
        remote(node, 'rm -f ' + root + '/postgres.password')
    result.update(phase=args.phase, environment_vms=len(hosts), shared_vms=1, external_active_runner_vms=1,
                  authenticated_host_fingerprints=authenticated,
                  host_identity_lock_sha256=sha(KIT / 'upstream-lock.json'),
                  private_access_source_verified=True,
                  full_foundation_group_accepted=False, full_mosip_acceptance=False,
                  cloud_resources_deleted=False, disks_retained=True, shared_host_touched=False)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
