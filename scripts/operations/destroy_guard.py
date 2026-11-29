"""Live reference teardown prerequisites, shared by every saved disposal apply.

Readiness comes from live observations under the existing environment S3 guard.
Recorded lifecycle status is deliberately ignored. No auto-resume or force path.
"""
import os
from pathlib import Path
import re
import sys

from reference_cluster import verify_inventory, assert_ready_nodes
from reference_runtime import read_bound, decode_json, next_read_phase

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import aws_profile, identifiers, operation_scope


class DestroyBlocked(ValueError):
    pass


def check_live(commands, review, *, purpose='destroy', allow_paused=False, config_key='destroy_guard'):
    if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + commands.environment:
        raise DestroyBlocked('Destroy requires the environment lifecycle lock')
    config = review.get(config_key)
    if not isinstance(config, dict) or set(config) != {'account', 'region', 'inventory', 'kubectl', 'clusters'}:
        raise DestroyBlocked('Destroy requires an independently bound live inspection contract')
    scope = operation_scope(commands.environment)
    if (config['account'], config['region']) != (scope['account'], scope['region']):
        raise DestroyBlocked('Destroy account, region or environment is not registered')
    bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in review['bound_files']}
    def read(record, private=True):
        if (str(Path(record['path']).absolute()), record['sha256']) not in bound:
            raise DestroyBlocked('Destroy inspection input is absent from the source/input review')
        return read_bound(record['path'], record['sha256'], private=private)
    # New guard implementation must be included in every disposal source review.
    source = Path(__file__).absolute()
    if not any(path == str(source) for path, _ in bound):
        raise DestroyBlocked('Destroy guard source must be bound by the execution review')
    for path, digest in bound:
        if path == str(source): read_bound(path, digest, private=False)
    selected = scope['profile'] != 'rdi-reference'
    if selected:
        from profile_cluster import verify_inventory as profile_inventory
        hosts = profile_inventory(decode_json(read(config['inventory'])), commands.environment)
    else:
        hosts = verify_inventory(decode_json(read(config['inventory'])))
    read(config['kubectl'], private=False)
    expected_clusters = {'main'} if selected else {'main', 'observ'}
    if set(config['clusters']) != expected_clusters:
        raise DestroyBlocked('Required Kubernetes APIs differ from the selected layout')
    def invoke(label, argv):
        try:
            return commands.invoke(next_read_phase(commands, purpose + '-' + label), argv, timeout=60)
        except Exception as error:
            raise DestroyBlocked('Destroy inspection failed: ' + label + '; inspect protected diagnostics') from error
    lock = decode_json(os.environ.get('KIT_OPERATION_LOCK', '{}'))
    names = identifiers(commands.environment)
    if (lock.get('key') != names['guard_key']
            or lock.get('account') != config['account'] or lock.get('region') != config['region']
            or lock.get('bucket') != scope['bucket'] or not lock.get('etag')):
        raise DestroyBlocked('Destroy requires the S3 lifecycle lock receipt from with_guard.py')
    base = ['aws', '--profile', aws_profile(), '--region', config['region'], '--no-cli-pager']
    def aws(label, *args):
        return decode_json(invoke(label, base + list(args)))
    held = aws('lock', 's3api', 'head-object', '--bucket', lock['bucket'], '--key', lock['key'],
               '--expected-bucket-owner', config['account'], '--if-match', lock['etag'])
    if held.get('ETag') != lock['etag']:
        raise DestroyBlocked('Environment lifecycle lock was lost or replaced')
    if aws('identity', 'sts', 'get-caller-identity')['Account'] != config['account']:
        raise DestroyBlocked('AWS account mismatch')
    zones = aws('region', 'ec2', 'describe-availability-zones')['AvailabilityZones']
    if not zones or any(z['RegionName'] != config['region'] for z in zones):
        raise DestroyBlocked('AWS region mismatch')
    # Union of both ownership selectors catches partial/malformed tags, too.
    found = {}
    for tag, value in [(t, names['identity_tags'][t]) for t in ('KitEnvironment', 'sandbox-kit-environment')]:
        response = aws('instances', 'ec2', 'describe-instances', '--filters', f'Name=tag:{tag},Values={value}')
        for reservation in response['Reservations']:
            if reservation.get('OwnerId') != config['account']:
                raise DestroyBlocked('AWS instance account ownership mismatch')
            for instance in reservation['Instances']:
                if instance['State']['Name'] == 'terminated':
                    continue
                identity = instance['InstanceId']
                if identity in found and found[identity] != instance:
                    raise DestroyBlocked('AWS instance observations changed during inspection')
                found[identity] = instance
    expected = {h['id']: h for h in hosts.values()}
    if set(found) != set(expected):
        raise DestroyBlocked('Missing or unexpected owned workload instances')
    states = []
    for identity, instance in found.items():
        tags_list = instance.get('Tags', [])
        tags = {t['Key']: t['Value'] for t in tags_list}
        required = names['identity_tags']
        if len(tags) != len(tags_list) or any(tags.get(k) != v for k,v in required.items()) or tags.get('KitRole') == 'wireguard':
            raise DestroyBlocked('Ambiguous workload ownership or shared resource in workload inventory')
        if instance.get('PrivateIpAddress') != expected[identity]['private_ip'] or instance.get('PublicIpAddress'):
            raise DestroyBlocked('Workload address differs from reviewed private inventory')
        states.append(instance['State']['Name'])
    if all(state == 'stopped' for state in states):
        if allow_paused:
            return dict(config, inspection={'power_state': 'paused', 'kubernetes_observed': False})
        if purpose != 'destroy':
            raise DestroyBlocked('Environment is paused. Run resume and verify before adding a capability.')
        raise DestroyBlocked('Environment is paused. Run resume and verify before destroy.')
    if any(state != 'running' for state in states):
        raise DestroyBlocked('Workload VMs are partially running or unavailable: ' + ', '.join(sorted(set(states))))
    for cluster, spec in config['clusters'].items():
        read(spec['kubeconfig'])
        if not spec.get('kube_system_uid'):
            raise DestroyBlocked('Reviewed Kubernetes cluster identity required')
        argv = [config['kubectl']['path'], '--kubeconfig', spec['kubeconfig']['path'], '--request-timeout=30s']
        namespace = decode_json(invoke(cluster + '-identity', argv + ['get', 'namespace', 'kube-system', '-o', 'json']))
        if namespace['metadata']['uid'] != spec['kube_system_uid']:
            raise DestroyBlocked('Kubernetes cluster identity mismatch: ' + cluster)
        who = decode_json(invoke(cluster + '-principal', argv + ['auth', 'whoami', '-o', 'json']))
        user = who['status']['userInfo']['username']
        if not user or user == 'system:anonymous':
            raise DestroyBlocked('Kubernetes API is not authenticated: ' + cluster)
        if invoke(cluster + '-auth', argv + ['auth', 'can-i', '*', '*', '--all-namespaces']).strip() != b'yes':
            raise DestroyBlocked('Kubernetes teardown authentication/authorization failed: ' + cluster)
        nodes = decode_json(invoke(cluster + '-nodes', argv + ['get', 'nodes', '-o', 'json']))
        if selected:
            from profile_cluster import assert_ready_node
            assert_ready_node({'hosts': hosts, 'vm_count': 2}, commands.environment, nodes)
        else:
            assert_ready_nodes({'hosts': hosts, 'vm_count': 11}, cluster, nodes)
    return config


def before_disposal(plan):
    """Recheck immediately before each layer; order never comes from stale metadata."""
    check_live(plan.commands, plan.review)
    previous = getattr(plan.commands, '_destroy_contract', config_key(plan.review))
    if previous != config_key(plan.review):
        raise DestroyBlocked('Live inspection contract changed between teardown layers')
    plan.commands._destroy_contract = previous
    layer = plan.root.name
    completed = getattr(plan.commands, '_destroy_completed', [])
    order = ['mosip', 'platform', 'machines']
    if layer not in order or completed != order[:order.index(layer)]:
        raise DestroyBlocked('Destroy requires applications, platform and machines in one locked ordered execution')
    validate_disposal_policy(plan)
    return layer


def validate_disposal_policy(plan):
    """Read-only policy preflight, reusable before any layer is deleted."""
    # Scope and retention remain independently reviewed plan properties. Refuse
    # deletion of explicit retained addresses. The reviewed policy must include
    # enclosing instances and dependencies that would destroy retained data.
    raw = decode_json(read_bound(plan.review['plan_json_path'], plan.review['plan_json_sha256']))
    retained = plan.review.get('retained_addresses')
    if not isinstance(retained, list):
        raise DestroyBlocked('Explicit retained-address policy required (empty list if none)')
    if set(retained) & set(plan.review['allowed_addresses']):
        raise DestroyBlocked('Disposal plan includes explicitly retained resources')
    for row in raw.get('resource_changes') or []:
        before = row['change'].get('before') or {}
        tags = before.get('tags_all') or before.get('tags') or {}
        if (tags.get('KitRole') == 'wireguard' or tags.get('sandbox-kit-environment') == 'shared-sandbox-kit'
                or (tags.get('KitSharedBase') and tags.get('KitEnvironment') != plan.commands.environment)):
            raise DestroyBlocked('Disposal plan includes shared foundations')


CATTLE_FINALIZER = re.compile(r'^[a-z0-9.-]*cattle\.io/')


def release_orphaned_rancher_finalizers(commands, review, plan_json):
    """After Rancher is uninstalled, its controllers can never clear their finalizers.

    Rancher's own cleanup removes them; this does the same, only on the OBS
    cluster, only once the Rancher Deployment is gone, and only inside
    namespaces this reviewed plan deletes that are already Terminating.
    """
    import json
    if operation_scope(commands.environment)['profile'] != 'rdi-reference':
        return {'released': []}
    config = review['destroy_guard']
    spec = config['clusters']['observ']
    argv = [config['kubectl']['path'], '--kubeconfig', spec['kubeconfig']['path'], '--request-timeout=30s']
    targets = set()
    for row in plan_json.get('resource_changes') or []:
        if row.get('mode') == 'managed' and row['type'] == 'kubernetes_namespace_v1' and row['change']['actions'] == ['delete']:
            meta = (row['change'].get('before') or {}).get('metadata') or [{}]
            if meta[0].get('name'):
                targets.add(meta[0]['name'])
    if not targets:
        return {'released': []}
    def read(label, *args):
        return commands.invoke(next_read_phase(commands, 'rancher-finalizers-' + label), argv + list(args), timeout=60)
    if read('rancher', 'get', 'deployment', 'rancher', '-n', 'cattle-system', '--ignore-not-found', '-o', 'name').strip():
        return {'released': [], 'skipped': 'Rancher is still installed'}
    kinds = [k for k in read('kinds', 'api-resources', '--verbs=list,patch', '--namespaced', '-o', 'name').decode().split() if k and k != 'events' and not k.startswith('events.')]
    released = []
    for namespace in sorted(targets):
        state = decode_json(read('namespace', 'get', 'namespace', namespace, '--ignore-not-found', '-o', 'json') or b'{}')
        if not state or state.get('status', {}).get('phase') != 'Terminating':
            continue
        # --ignore-not-found prints nothing at all for an already empty namespace.
        items = decode_json(read('objects', 'get', ','.join(kinds), '-n', namespace, '-o', 'json', '--ignore-not-found') or b'{}').get('items', [])
        # Rancher also places its own finalizers on the Namespace object itself.
        items.append(dict(state, kind='Namespace', apiVersion='v1', namespaced=False))
        for item in items:
            finalizers = item['metadata'].get('finalizers') or []
            keep = [f for f in finalizers if not CATTLE_FINALIZER.match(f)]
            if keep == finalizers:
                continue
            kind = item['kind'] + '.' + item['apiVersion'].split('/')[0] if '/' in item['apiVersion'] else item['kind']
            name = kind + '/' + item['metadata']['name']
            patch = json.dumps([{'op': 'test', 'path': '/metadata/finalizers', 'value': finalizers},
                                {'op': 'replace', 'path': '/metadata/finalizers', 'value': keep}])
            scope = [] if item.get('namespaced') is False else ['-n', namespace]
            commands.invoke(next_read_phase(commands, 'rancher-finalizers-release'), argv + ['patch', name] + scope + ['--type=json', '-p', patch], timeout=60)
            released.append(namespace + '/' + name + ' ' + ','.join(f for f in finalizers if f not in keep))
    commands._rancher_finalizers_released = released
    return {'released': released}


def teardown_diagnostics(commands, review):
    """Read-only cluster evidence after a failed layer: what is holding deletion."""
    import json
    config = review['destroy_guard']
    summary = {}
    for cluster, spec in config['clusters'].items():
        argv = [config['kubectl']['path'], '--kubeconfig', spec['kubeconfig']['path'], '--request-timeout=30s']
        def get(label, *args):
            try:
                return decode_json(commands.invoke(next_read_phase(commands, 'teardown-diagnostics-' + cluster + '-' + label), argv + list(args), timeout=60))
            except Exception as error:
                return {'error': str(error)[:300]}
        namespaces = get('namespaces', 'get', 'namespaces', '-o', 'json')
        summary[cluster] = {'namespaces': {n['metadata']['name']: {
            'phase': n.get('status', {}).get('phase'), 'finalizers': n.get('spec', {}).get('finalizers'),
            'metadata_finalizers': n['metadata'].get('finalizers'),
            'conditions': [c.get('type') + ': ' + str(c.get('message', ''))[:400] for c in n.get('status', {}).get('conditions', []) if c.get('status') == 'True']}
            for n in namespaces.get('items', []) if n.get('status', {}).get('phase') != 'Active' or n['metadata']['name'] in ('cattle-system', 'ingress-nginx', 'keycloak', 'kube-system')}}
        webhooks = {}
        for kind in ('validatingwebhookconfigurations', 'mutatingwebhookconfigurations'):
            webhooks[kind] = [w['metadata']['name'] + ' -> ' + ','.join(sorted({(h.get('clientConfig', {}).get('service') or {}).get('namespace', 'url') + '/' + str((h.get('clientConfig', {}).get('service') or {}).get('name')) + ':' + str(h.get('failurePolicy')) for h in w.get('webhooks', [])}))
                              for w in get(kind, 'get', kind, '-o', 'json').get('items', [])]
        summary[cluster]['webhooks'] = webhooks
        summary[cluster]['unavailable_apiservices'] = [a['metadata']['name'] for a in get('apiservices', 'get', 'apiservices', '-o', 'json').get('items', [])
                                                       if any(c.get('type') == 'Available' and c.get('status') != 'True' for c in a.get('status', {}).get('conditions', []))]
        summary[cluster]['stuck_pods'] = [p['metadata']['namespace'] + '/' + p['metadata']['name'] + ':' + str(p.get('status', {}).get('phase')) + (':terminating' if p['metadata'].get('deletionTimestamp') else '')
                                          for p in get('pods', 'get', 'pods', '-A', '-o', 'json').get('items', [])
                                          if p['metadata'].get('deletionTimestamp') or p.get('status', {}).get('phase') not in ('Running', 'Succeeded')][:40]
    path = commands.work / 'teardown-diagnostics.json'
    path.write_text(json.dumps(summary, indent=2, sort_keys=True)); path.chmod(0o600)
    return summary


def verify_disposed_plan(plan, phase):
    """An approved saved plan for a layer an earlier ordered teardown already emptied."""
    review = plan.review
    if review.get('approved') is not True or not review.get('authorization_id') or review.get('allowed_addresses') != []:
        raise DestroyBlocked('An already disposed layer requires an approved empty saved plan')
    for row in review['bound_files']:
        read_bound(row['path'], row['sha256'], private=row['private'])
    read_bound(review['plan_path'], review['plan_sha256'])
    raw = read_bound(review['plan_json_path'], review['plan_json_sha256'])
    shown = plan.commands.invoke(phase + '-show', ['terraform', '-chdir=' + str(plan.root), 'show', '-json', review['plan_path']])
    if decode_json(shown) != decode_json(raw):
        raise DestroyBlocked('Saved plan JSON differs from actual Terraform binary plan')
    if any(r.get('mode') == 'managed' for r in decode_json(raw).get('resource_changes') or []):
        raise DestroyBlocked('An already disposed layer cannot plan resource changes')


def managed_state(plan, phase):
    raw = plan.commands.invoke(next_read_phase(plan.commands, phase), ['terraform', '-chdir=' + str(plan.root), 'state', 'list'], timeout=120)
    return {line.strip() for line in raw.decode().splitlines()
            if line.strip() and not line.strip().startswith('data.') and '.data.' not in line}


def prior_managed(plan_json):
    """Managed addresses that still exist after the reviewed plan's refresh."""
    found, stack = set(), [((plan_json.get('prior_state') or {}).get('values') or {}).get('root_module') or {}]
    while stack:
        module = stack.pop()
        found.update(r['address'] for r in module.get('resources', []) if r.get('mode') == 'managed')
        stack.extend(module.get('child_modules', []))
    return found


def confirm_disposed(plan, phase):
    """Same live and order guard as a disposal apply; the state must end empty.

    Owners an earlier teardown removed, but whose state entry remained after a
    failed apply, are dropped by the reviewed plan's refresh. Applying that
    empty saved plan only persists the refreshed state.
    """
    layer = before_disposal(plan)
    listed = managed_state(plan, phase + '-state')
    if listed:
        raw = decode_json(read_bound(plan.review['plan_json_path'], plan.review['plan_json_sha256']))
        if listed & prior_managed(raw):
            raise DestroyBlocked('A layer reviewed as disposed has managed owners again: ' + layer)
        plan.commands.invoke(phase + '-refresh-apply', ['terraform', '-chdir=' + str(plan.root), 'apply', '-input=false', '-no-color',
                                                        plan.review['plan_path']], timeout=600)
        if managed_state(plan, phase + '-state'):
            raise DestroyBlocked('A layer reviewed as disposed still has managed owners: ' + layer)
    after_disposal(plan, layer)


def managed_state_entries(lines):
    """Split `terraform state list` output into managed resources and plan-time data lookups.

    A data source (`data.kubernetes_config_map_v1.x`, or the same inside modules, `module.m.data.kubernetes_...`) is a read
    cached in state with no remote object behind it, so it is never a surviving owner."""
    managed, data = [], []
    for line in (line.strip() for line in lines):
        if not line:
            continue
        (data if line.startswith('data.') or '.data.' in line else managed).append(line)
    return managed, data


def layer_addresses(commands, root, phase, timeout):
    """`terraform state list` of one layer, as lines. A layer that never wrote state holds nothing, but Terraform exits 1 for it: that case, and only it, is
    recognised by a successful listing of the state bucket that shows no state object for the layer. Anything else raises the original failure."""
    try:
        return commands.invoke(phase, ['terraform', '-chdir=' + str(root), 'state', 'list'], timeout=timeout).decode().splitlines()
    except Exception as failure:
        if not state_object_absent(commands, Path(root).name):
            raise failure
        return []


def state_object_absent(commands, layer):
    scope = operation_scope(commands.environment)
    key = identifiers(commands.environment)['state_prefix'] + '/' + layer + '/terraform.tfstate'
    raw = commands.invoke(next_read_phase(commands, 'state-object'), [
        'aws', '--profile', aws_profile(), '--region', scope['region'], '--no-cli-pager', 's3api', 'list-objects-v2', '--bucket', scope['bucket'],
        '--prefix', key, '--expected-bucket-owner', scope['account'], '--output', 'json'], timeout=60)
    page = decode_json(raw) if raw.strip() else {}
    return not page.get('NextToken') and not page.get('IsTruncated') and not any(row.get('Key') == key for row in page.get('Contents') or [])


def survivor_audit(commands, roots, run_json=None):
    """Read-only inventory after the ordered teardown: owned survivors must be zero; shared access is recorded."""
    base = ['aws', '--profile', aws_profile(), '--region', operation_scope(commands.environment)['region'], '--no-cli-pager']
    def aws(label, *args):
        return decode_json(commands.invoke(next_read_phase(commands, 'survivors-' + label), base + list(args), timeout=60))
    result, errors = {}, []
    owned_instances, owned_volumes = set(), set()
    names = identifiers(commands.environment)
    for tag, value in [(t, names['identity_tags'][t]) for t in ('KitEnvironment', 'sandbox-kit-environment')]:
        try:
            for reservation in aws('instances', 'ec2', 'describe-instances', '--filters', f'Name=tag:{tag},Values={value}')['Reservations']:
                for instance in reservation['Instances']:
                    tags = {t['Key']: t['Value'] for t in instance.get('Tags', [])}
                    if instance['State']['Name'] != 'terminated' and tags.get('KitRole') != 'wireguard':
                        owned_instances.add(instance['InstanceId'] + ':' + instance['State']['Name'])
            for volume in aws('volumes', 'ec2', 'describe-volumes', '--filters', f'Name=tag:{tag},Values={value}')['Volumes']:
                owned_volumes.add(volume['VolumeId'] + ':' + volume['State'] + ':' + str(volume['Size']) + 'GiB')
        except Exception as error:
            errors.append('owned ' + tag + ': ' + str(error)[:300])
    result['owned_instances'], result['owned_volumes'] = sorted(owned_instances), sorted(owned_volumes)
    try:
        shared = []
        for reservation in aws('shared', 'ec2', 'describe-instances', '--filters', 'Name=tag:KitRole,Values=wireguard')['Reservations']:
            for instance in reservation['Instances']:
                if instance['State']['Name'] != 'terminated':
                    shared.append(instance['InstanceId'] + ':' + instance['State']['Name'] + ':' + instance.get('InstanceType', ''))
        result['retained_shared_access'] = sorted(shared)
        nats = aws('nat', 'ec2', 'describe-nat-gateways', '--filter', 'Name=state,Values=available,pending')['NatGateways']
        result['retained_nat_gateways'] = sorted(n['NatGatewayId'] for n in nats)
    except Exception as error:
        errors.append('shared: ' + str(error)[:300])
    states, lookups = {}, {}
    for name, root in roots.items():
        try:
            managed, data = managed_state_entries(layer_addresses(commands, root, next_read_phase(commands, 'survivors-state'), 120))
            states[name] = len(managed)
            lookups[name] = len(data)
        except Exception as error:
            errors.append('state ' + name + ': ' + str(error)[:300])
    result['terraform_managed_owners'] = states
    result['plan_time_data_lookups_ignored'] = lookups
    result['errors'] = errors
    result['owned_survivors'] = len(owned_instances) + len(owned_volumes) + sum(states.values())
    result['complete'] = not errors and result['owned_survivors'] == 0
    return result


IN_CLUSTER = re.compile(r'helm_release|kubernetes_[a-z0-9_]+|kubectl_manifest|terraform_data')


def disposes_all_machines(plan):
    """True when the reviewed machines plan deletes every workload VM the live inspection contract names."""
    record = (plan.review.get('destroy_guard') or {}).get('inventory')
    if plan.review.get('already_disposed') is True or not record:
        return False  # without a live contract the ordered guard fails closed before any layer
    raw = decode_json(read_bound(plan.review['plan_json_path'], plan.review['plan_json_sha256']))
    if operation_scope(plan.commands.environment)['profile'] == 'rdi-reference':
        hosts = verify_inventory(decode_json(read_bound(record['path'], record['sha256'])))
    else:
        from profile_cluster import verify_inventory as profile_inventory
        hosts = profile_inventory(decode_json(read_bound(record['path'], record['sha256'])), plan.commands.environment)
    deleted = {(r['change'].get('before') or {}).get('id') for r in raw.get('resource_changes') or []
               if r.get('mode') == 'managed' and r.get('type') == 'aws_instance' and r['change'].get('actions') == ['delete']}
    return {h['id'] for h in hosts.values()} <= deleted


def resource_type(address):
    """`module.a[0].helm_release.x["k.y"]` -> `helm_release`."""
    return re.sub(r'\[[^\]]*\]', '', address).split('.')[-2]


def in_cluster_scope(plan):
    """The reviewed addresses, when every planned change is an in-cluster delete; checked for all layers before any leaves."""
    raw = decode_json(read_bound(plan.review['plan_json_path'], plan.review['plan_json_sha256']))
    changes = [r for r in raw.get('resource_changes') or [] if r.get('mode') == 'managed']
    if any(r['change'].get('actions') != ['delete'] or not IN_CLUSTER.fullmatch(r.get('type', '')) for r in changes):
        raise DestroyBlocked('Only in-cluster deletes can leave with their machines: ' + plan.root.name)
    addresses = {r['address'] for r in changes}
    if addresses != set(plan.review['allowed_addresses']):
        raise DestroyBlocked('Reviewed disposal scope differs from its plan: ' + plan.root.name)
    return addresses


def dispose_with_machines(plan, phase):
    """Full-environment teardown: the same reviewed execution terminates the VMs these clusters run on.

    Uninstalling first only waits on finalizers whose controllers are being removed (Rancher's Helm
    uninstall timed out twice). Nothing in these layers lives outside the VMs: no AWS owners, no
    destroy-time provisioners. So the reviewed in-cluster owners leave Terraform state with their
    clusters, after the same live, identity and order guard as an uninstall.
    """
    addresses = in_cluster_scope(plan)
    layer = before_disposal(plan)
    listed = managed_state(plan, phase + '-state')
    # An entry a failed uninstall left behind is not in the plan because its refresh found the object gone.
    # Only such proven-gone, in-cluster entries may leave with the reviewed ones; anything the refresh still sees blocks.
    raw = decode_json(read_bound(plan.review['plan_json_path'], plan.review['plan_json_sha256']))
    stale = listed - addresses
    if (not addresses <= listed or (stale and not raw.get('prior_state')) or stale & prior_managed(raw)
            or any(not IN_CLUSTER.fullmatch(resource_type(a)) for a in stale)):
        raise DestroyBlocked('Live state differs from the reviewed disposal plan: ' + layer)
    ordered = sorted(listed)
    for start in range(0, len(ordered), 50):
        plan.commands.invoke(next_read_phase(plan.commands, phase + '-state-rm'), ['terraform', '-chdir=' + str(plan.root), 'state', 'rm',
                             '-lock-timeout=120s'] + ordered[start:start + 50], timeout=600)
    if managed_state(plan, phase + '-state'):
        raise DestroyBlocked('In-cluster owners remain in state: ' + layer)
    after_disposal(plan, layer)
    return len(ordered)


def after_disposal(plan, layer):
    completed = getattr(plan.commands, '_destroy_completed', [])
    plan.commands._destroy_completed = completed + [layer]


def config_key(review):
    import json
    return json.dumps(review.get('destroy_guard'), sort_keys=True)
