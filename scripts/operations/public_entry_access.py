"""Bind the retained RDI Main support host and its SSH trust into a reviewed production public-entry candidate.

These helpers touch no AWS and no network on their own. The caller supplies the retained host inventory, the host handoff's
authenticated fingerprints and the scanned host key, so the checks can be tested offline. SSH trust follows the pattern the
diagnostic and repair jobs already use: the host key is accepted only if its fingerprint is the one the hosts stage
authenticated for that instance, never accepted on first sight.
"""
import hashlib
import os
from pathlib import Path
import subprocess
import shutil
import re

KEY_NAME = 'public-entry-ssh-key'
KNOWN_HOSTS_NAME = 'public-entry-known-hosts'


def support_host(inventory, environment=None):
    """The Main support instance id and private address from a verified host inventory of the environment that publishes."""
    from kit_environments import environment as declared, host_name, public_identity

    environment = environment or public_identity()['id']
    if declared(environment)['profile'] == 'rdi-reference':
        from reference_cluster import verify_inventory
        hosts = verify_inventory(inventory)
    else:
        from profile_cluster import verify_inventory
        hosts = verify_inventory(inventory, environment)
    host = hosts[host_name(environment, 'main', 'support')]
    groups = host.get('security_group_ids')
    if (not isinstance(groups, list) or not groups or len(groups) != len(set(groups)) or
            any(not isinstance(group, str) or not re.fullmatch(r'sg-(?:[0-9a-f]{8}|[0-9a-f]{17})', group) for group in groups)):
        raise ValueError('The retained Main support security groups are unavailable or invalid')
    return {'support_id': host['id'], 'support_ip': host['private_ip'], 'support_security_group_ids': sorted(groups)}


def scan_host(address, run=subprocess.run):
    """The ed25519 host key lines a host offers, for authentication by the caller."""
    result = run(['ssh-keyscan', '-T', '10', '-t', 'ed25519', address], capture_output=True, timeout=60)
    return result.stdout.decode().splitlines()


def pinned_known_hosts(instance_id, address, scan_lines, fingerprints):
    """`known_hosts` text for one host. Its scanned key is accepted only if its fingerprint equals the authenticated pin."""
    pin = fingerprints.get(instance_id) if isinstance(fingerprints, dict) else None
    if not isinstance(pin, str):
        raise ValueError('The hosts handoff has no authenticated fingerprint for the Main support instance')
    from foundation_runner import authenticate_host_key

    key, _ = authenticate_host_key(address, scan_lines, expected=pin)
    return instance_id + ' ' + key + '\n'


def bind_ssh(stage, bundle, bundle_prefix, key_bytes, known_hosts):
    """Write the SSH key and pinned known_hosts into the review bundle as private bound files; return the binding."""
    if not key_bytes or not known_hosts:
        raise ValueError('Publication needs the retained SSH key and a pinned host key')
    rows = {row['path']: row for row in stage['bound_files']}
    binding = {}
    for field, name, data in (('key', KEY_NAME, key_bytes), ('known_hosts', KNOWN_HOSTS_NAME, known_hosts.encode())):
        path = Path(bundle) / name
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
        os.chmod(path, 0o600)
        bound = bundle_prefix + name
        rows[bound] = {'path': bound, 'sha256': hashlib.sha256(data).hexdigest(), 'private': True}
        binding[field] = bound
    stage['bound_files'] = sorted(rows.values(), key=lambda row: row['path'])
    stage['public_entry_ssh'] = binding
    return binding


def bind_register(stage, bundle, bundle_prefix, fetch, *, tool=None):
    """Bind the retained Main kubeconfig and the pinned kubectl for the publication preflight."""
    from reference_template import kubectl_tool
    tool = tool or (lambda: kubectl_tool(download=True))
    source, expected, _ = tool()
    executable = Path(bundle) / 'public-entry-kubectl'
    shutil.copyfile(source, executable)
    data = executable.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('Publication kubectl differs from its pinned digest')
    executable.chmod(0o700)
    config = Path(bundle) / 'public-entry-main.kubeconfig'
    fetch('main.kubeconfig', config)
    config.chmod(0o600)
    raw = config.read_bytes()
    if not raw:
        raise ValueError('Publication Main kubeconfig is empty')
    rows = {row['path']: row for row in stage['bound_files']}
    for name, content, private in ((executable.name, data, False), (config.name, raw, True)):
        path = bundle_prefix + name
        rows[path] = {'path': path, 'sha256': hashlib.sha256(content).hexdigest(), 'private': private}
    stage['bound_files'] = sorted(rows.values(), key=lambda row: row['path'])
    stage['public_entry_register'] = {'kubectl': bundle_prefix + executable.name, 'kubeconfig': bundle_prefix + config.name}
