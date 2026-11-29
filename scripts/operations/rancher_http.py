#!/usr/bin/env python3
"""Use five hash-locked pure Python wheels for the pinned Rancher API adapter.

No pip, OS package mutation, dotenv loading or dependency downloads. The caller
must bind the artifact record and source to its approved execution review.
"""
import hashlib
import importlib
import json
from pathlib import Path
import sys
from urllib.parse import urlparse
import zipfile

EXPECTED = {'requests': '2.32.5', 'charset-normalizer': '3.4.3', 'idna': '3.10', 'urllib3': '2.5.0', 'certifi': '2025.8.3'}
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

REF = reference_identity()
HOSTS = {REF['hosts']['rancher'], REF['hosts']['iam-observ']}


def prepare(record, artifacts, destination):
    if {r['name']: r['version'] for r in record['wheels']} != EXPECTED or len(record['wheels']) != 5:
        raise ValueError('Unexpected Rancher HTTP dependency set')
    if destination.exists():
        raise ValueError('Use a fresh private HTTP dependency directory')
    # Verify every retained wheel before materializing importable source.
    files = []
    for row in record['wheels']:
        path = artifacts / (row['sha256'] + '.whl')
        if hashlib.sha256(path.read_bytes()).hexdigest() != row['sha256']:
            raise ValueError('Rancher HTTP wheel differs from locked bytes')
        files.append(path)
    destination.mkdir(mode=0o700, parents=True)
    seen = set()
    for path in files:
        with zipfile.ZipFile(path) as archive:
            members = archive.infolist()
            if len(members) > 10000 or sum(m.file_size for m in members) > 25 * 1024 * 1024:
                raise ValueError('Oversized HTTP dependency archive')
            for member in members:
                name = Path(member.filename)
                if name.is_absolute() or '..' in name.parts or member.filename in seen or (member.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('Unsafe or conflicting HTTP dependency archive member')
                seen.add(member.filename)
                if member.is_dir():
                    continue
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with target.open('xb') as stream:
                    stream.write(archive.read(member))
                target.chmod(0o600)
    return destination


def selection_iam_hosts():
    """The IAM host of every declared selection environment, from the registered configuration."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
    from kit_environments import environment, load
    config = load()
    rows = [environment(env_id, config) for env_id in config['environments']]
    return {'iam.' + row['domain'] for row in rows if row['profile'] != 'rdi-reference'}


class LockedHTTP:
    def __init__(self, requests_module, allowed_hosts=None):
        selected = HOSTS if allowed_hosts is None else set(allowed_hosts)
        if not selected or not selected.issubset(HOSTS | {'iam.' + REF['domain']} | selection_iam_hosts()):
            raise ValueError('HTTP origins must remain within reviewed reference hosts')
        self.allowed_hosts = frozenset(selected)
        self.session = requests_module.Session()
        self.session.trust_env = False

    def request(self, method, url, **kwargs):
        parsed = urlparse(url)
        if parsed.scheme != 'https' or parsed.hostname not in self.allowed_hosts or parsed.port not in [None, 443] or parsed.username or parsed.password or parsed.fragment:
            raise ValueError('Rancher integration request left its reviewed TLS origins')
        if kwargs.get('verify', True) is not True or kwargs.get('allow_redirects', False) is not False:
            raise ValueError('TLS verification is required and redirects are disabled')
        # Every request is bounded. A caller may ask for a shorter timeout (a read-only diagnostic does) and never a longer one.
        timeout = kwargs.get('timeout', 30)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
            raise ValueError('A request timeout must be between zero and thirty seconds')
        kwargs.update(verify=True, allow_redirects=False, timeout=timeout)
        response = self.session.request(method, url, **kwargs)
        if 300 <= response.status_code < 400 or len(response.content) > 2 * 1024 * 1024:
            raise RuntimeError('Unexpected redirect or oversized Rancher API response')
        return response

    def get(self, url, **kwargs): return self.request('GET', url, **kwargs)
    def post(self, url, **kwargs): return self.request('POST', url, **kwargs)
    def put(self, url, **kwargs): return self.request('PUT', url, **kwargs)
    def delete(self, url, **kwargs): return self.request('DELETE', url, **kwargs)


def consumer(directory, allowed_hosts=None):
    root = directory.resolve()
    # Refuse a process that already imported a different requests dependency tree.
    for name in ['requests', 'urllib3', 'idna', 'charset_normalizer', 'certifi']:
        if name in sys.modules and not Path(sys.modules[name].__file__).resolve().is_relative_to(root):
            raise ValueError('HTTP dependency was imported outside the verified private tree')
    sys.path.insert(0, str(root))
    requests = importlib.import_module('requests')
    if requests.__version__ != EXPECTED['requests'] or not Path(requests.__file__).resolve().is_relative_to(root):
        raise ValueError('Unexpected requests consumer')
    return LockedHTTP(requests, allowed_hosts=allowed_hosts)
