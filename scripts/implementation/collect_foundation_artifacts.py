#!/usr/bin/env python3
"""Collect audited foundation inputs and a checksum-verified local Helm tool.

No remote installation or source script execution occurs. Large RKE2 payloads are
listed from the vendor checksum manifest, not treated as downloaded/verified.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
from urllib.parse import urljoin

from collect_upstream_charts import INFRA, archive_inventory, yaml


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--infra', type=Path, required=True)
    p.add_argument('--k8s-infra', type=Path, required=True)
    p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    a.cache.mkdir(parents=True, exist_ok=True, mode=0o700)
    records = []
    sha = lambda data: hashlib.sha256(data).hexdigest()

    def fetch(url):
        f = a.cache / ('fetch-' + sha(url.encode()))
        if not f.exists():
            partial = f.with_suffix('.partial')
            subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                            '--proto-redir', '=https', '--connect-timeout', '10', '--max-time', '60',
                            '-o', str(partial), url], check=True, capture_output=True)
            partial.rename(f)
        return f.read_bytes()

    def source(repo, commit, path):
        data = subprocess.check_output(['git', '-C', str(repo), 'show', f'{commit}:{path}'])
        records.append({'type': 'source', 'revision': commit, 'path': path, 'sha256': sha(data)})
        return data.decode()

    nfs_root = source(a.infra, INFRA, 'terraform/modules/aws/nfs-setup/nfs-setup-main.tf')
    helm_version = re.search(r'HELM_VERSION\s*=\s*"helm-(v[0-9.]+)-linux-amd64.tar.gz"', nfs_root).group(1)
    for platform in ['darwin-arm64', 'linux-amd64']:
        url = f'https://get.helm.sh/helm-{helm_version}-{platform}.tar.gz'
        digest_data = fetch(url + '.sha256sum')
        digest = digest_data.decode().split()[0]
        data = fetch(url)
        assert re.fullmatch('[0-9a-f]{64}', digest) and sha(data) == digest
        target = a.cache / (digest + '.tgz')
        target.write_bytes(data)
        record = {'type': 'tool', 'name': 'helm', 'version': helm_version, 'platform': platform,
                  'url': url, 'sha256': digest, 'checksum_url': url + '.sha256sum',
                  'checksum_file_sha256': sha(digest_data), 'cache_filename': target.name,
                  'package_verified': True}
        if platform == 'darwin-arm64':
            # Read only the expected executable, not arbitrary archive paths.
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                binary = archive.extractfile('darwin-arm64/helm').read()
            executable = a.cache / ('helm-' + helm_version + '-darwin-arm64')
            executable.write_bytes(binary)
            executable.chmod(0o700)
            record.update(binary_sha256=sha(binary), local_tool_path=str(executable.resolve()),
                          actual_version=subprocess.check_output([str(executable.resolve()), 'version', '--short'], text=True).strip())
        records.append(record)

    k8s_commit = '3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1'
    nfs_script = source(a.k8s_infra, k8s_commit, 'storage-class/nfs/install-nfs-csi.sh')
    nfs_version = re.search(r'^CHART_VERSION=(\S+)', nfs_script, re.M).group(1)
    repo = 'https://raw.githubusercontent.com/kubernetes-csi/csi-driver-nfs/master/charts'
    index_data = fetch(repo + '/index.yaml')
    entries = [e for e in yaml(index_data)['entries']['csi-driver-nfs'] if e['version'] == nfs_version]
    assert len(entries) == 1
    entry = entries[0]
    url = urljoin(repo + '/', entry['urls'][0])
    data = fetch(url)
    assert sha(data) == entry['digest'].removeprefix('sha256:')
    target = a.cache / (sha(data) + '.tgz')
    target.write_bytes(data)
    records.append({'type': 'chart', 'name': 'csi-driver-nfs', 'version': nfs_version,
                    'repository': repo, 'index_sha256': sha(index_data), 'url': url,
                    'sha256': sha(data), 'cache_filename': target.name,
                    'package_verified': True, 'inventory': archive_inventory(data),
                    'runtime_images': 'not resolved; foundation remains gated'})

    profile = source(a.infra, INFRA, 'terraform/implementations/aws/infra/profiles/mosip/aws.tfvars')
    rke2 = re.search(r'^rke2_version\s*=\s*"([^"]+)"', profile, re.M).group(1)
    manifest_url = f'https://github.com/rancher/rke2/releases/download/{rke2}/sha256sum-amd64.txt'
    manifest = fetch(manifest_url)
    listed = []
    for line in manifest.decode().splitlines():
        parts = line.split()
        if len(parts) == 2 and re.fullmatch('[0-9a-f]{64}', parts[0]):
            listed.append({'filename': parts[1].lstrip('*'), 'sha256': parts[0], 'payload_downloaded': False})
    assert listed
    for filename in ['rke2.linux-amd64.tar.gz', 'rke2-images-all.linux-amd64.txt']:
        payload = next(p for p in listed if p['filename'] == filename)
        url = f'https://github.com/rancher/rke2/releases/download/{rke2}/{filename}'
        data = fetch(url)
        assert sha(data) == payload['sha256']
        cached = a.cache / (payload['sha256'] + ('.tgz' if filename.endswith('.tar.gz') else '.txt'))
        cached.write_bytes(data)
        payload.update(payload_downloaded=True, cache_filename=cached.name, bytes=len(data), url=url)
        if filename.endswith('.txt'):
            payload['image_references'] = sorted(set(line.strip() for line in data.decode().splitlines() if line.strip()))
    refs = subprocess.check_output(['git', '-c', 'credential.helper=', 'ls-remote',
                                    'https://github.com/rancher/rke2.git', 'refs/tags/' + rke2,
                                    'refs/tags/' + rke2 + '^{}'], text=True, timeout=45)
    parsed = {line.split()[1]: line.split()[0] for line in refs.splitlines()}
    commit = parsed.get('refs/tags/' + rke2 + '^{}', parsed.get('refs/tags/' + rke2))
    assert commit and re.fullmatch('[0-9a-f]{40}', commit)
    installer_url = f'https://raw.githubusercontent.com/rancher/rke2/{commit}/install.sh'
    installer = fetch(installer_url)
    cached = a.cache / (sha(installer) + '.sh')
    cached.write_bytes(installer)
    records.append({'type': 'installer_source', 'name': 'rke2', 'version': rke2,
                    'git_commit': commit, 'url': installer_url, 'sha256': sha(installer),
                    'cache_filename': cached.name, 'executed': False})
    records.append({'type': 'release_manifest', 'name': 'rke2', 'version': rke2,
                    'url': manifest_url, 'sha256': sha(manifest), 'payloads': listed,
                    'payload_bytes_verified': 'binary tarball and all-images text verified; image archives not downloaded',
                    'installer_source': 'pinned Git commit and SHA256; not executed'})
    result = {'artifacts': records, 'all_collected_package_bytes_verified': True,
              'complete_foundation_lock': False,
              'remaining': ['RKE2 full image digest closure; optional image archives not downloaded',
                            'PostgreSQL OS repository/package dependency lock on selected foundation OS',
                            'NFS effective values and images', 'complete rendered foundation configuration'],
              'source_scripts_executed': False, 'cloud_changes': False,
              'collector_sha256': sha(Path(__file__).read_bytes())}
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'collected_records': len(records), 'helm_version': helm_version,
                      'nfs_chart_version': nfs_version, 'rke2_version': rke2,
                      'complete_foundation_lock': False}))


if __name__ == '__main__':
    main()
