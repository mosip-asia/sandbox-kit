#!/usr/bin/env python3
"""Collect the pinned Infra Istio release as data, without running an installer.

The vendor checksum files and both release archives are retained and hashed.
This is artifact verification, not deployment or runtime acceptance.
"""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

from collect_upstream_charts import INFRA


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--infra', type=Path, required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    workflow_path = '.github/workflows/helmsman_external.yml'
    workflow = subprocess.check_output(['git', '-C', str(args.infra), 'show', INFRA + ':' + workflow_path])
    versions = set(re.findall(rb'ISTIO_VERSION=([0-9.]+)', workflow))
    if versions != {b'1.22.0'}:
        raise ValueError('Pinned Infra Istio selection changed')
    version = versions.pop().decode()
    args.cache.mkdir(parents=True, exist_ok=True, mode=0o700)

    def fetch(url):
        path = args.cache / ('fetch-' + sha(url.encode()))
        if not path.exists():
            partial = path.with_suffix('.partial')
            subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location',
                            '--proto', '=https', '--proto-redir', '=https',
                            '--connect-timeout', '10', '--max-time', '120',
                            '--output', str(partial), url], check=True, capture_output=True)
            partial.rename(path)
        return path.read_bytes()

    records = []
    for platform in ['linux-amd64', 'osx-arm64']:
        filename = f'istio-{version}-{platform}.tar.gz'
        url = f'https://github.com/istio/istio/releases/download/{version}/{filename}'
        checksum = fetch(url + '.sha256')
        fields = checksum.decode().strip().split()
        if len(fields) != 2 or not re.fullmatch('[0-9a-f]{64}', fields[0]) or fields[1].lstrip('*') != filename:
            raise ValueError('Unexpected vendor checksum format')
        expected = fields[0]
        cached = args.cache / (expected + '.tgz')
        data = cached.read_bytes() if cached.exists() else fetch(url)
        if sha(data) != expected:
            raise ValueError('Istio archive differs from vendor checksum')
        cached.write_bytes(data)
        with tarfile.open(cached) as archive:
            members = archive.getmembers()
            names = [m.name for m in members]
            if (len(names) != len(set(names)) or len(names) > 20000
                    or sum(m.size for m in members) > 256 * 1024 * 1024
                    or any(Path(n).is_absolute() or '..' in Path(n).parts for n in names)):
                raise ValueError('Unsafe or excessive Istio archive')
            binary = archive.extractfile(f'istio-{version}/bin/istioctl').read()
            charts = [{'path': m.name, 'sha256': sha(archive.extractfile(m).read())}
                      for m in members if m.isfile() and '/manifests/charts/' in m.name]
            operator_prefix = f'istio-{version}/manifests/charts/istio-operator/'
            operator_files = {m.name.removeprefix(operator_prefix): archive.extractfile(m).read()
                              for m in members if m.isfile() and m.name.startswith(operator_prefix)}
        if not {'Chart.yaml', 'values.yaml', 'templates/deployment.yaml', 'crds/crd-operator.yaml'}.issubset(operator_files):
            raise ValueError('Vendor operator chart is incomplete')
        # Repackage unchanged vendor chart bytes deterministically. No chart edits
        # or source installer execution are involved.
        package = io.BytesIO()
        with tarfile.open(fileobj=package, mode='w', format=tarfile.USTAR_FORMAT) as chart:
            for name, content in sorted(operator_files.items()):
                member = tarfile.TarInfo('istio-operator/' + name)
                member.size = len(content)
                member.mode = 0o644
                chart.addfile(member, io.BytesIO(content))
        compressed = io.BytesIO()
        with gzip.GzipFile(filename='', fileobj=compressed, mode='wb', mtime=0) as stream:
            stream.write(package.getvalue())
        chart_data = compressed.getvalue()
        chart_digest = sha(chart_data)
        chart_cached = args.cache / (chart_digest + '.tgz')
        chart_cached.write_bytes(chart_data)
        records.append({'name': 'istio', 'version': version, 'platform': platform, 'url': url,
                        'sha256': expected, 'bytes': len(data), 'cache_filename': cached.name,
                        'checksum_url': url + '.sha256', 'checksum_file_sha256': sha(checksum),
                        'istioctl_binary_sha256': sha(binary), 'chart_file_count': len(charts),
                        'chart_file_manifest_sha256': sha(json.dumps(charts, sort_keys=True).encode()),
                        'package_verified': True, 'installer_executed': False})
        operator_chart = {'name': 'istio-operator', 'version': version, 'sha256': chart_digest,
                          'cache_filename': chart_cached.name, 'source_archive_sha256': expected,
                          'source_prefix': operator_prefix,
                          'files_sha256': {name: sha(data) for name, data in sorted(operator_files.items())},
                          'vendor_file_bytes_unchanged': True}
        if len(records) == 1:
            selected_chart = operator_chart
        elif selected_chart['sha256'] != operator_chart['sha256']:
            raise ValueError('Vendor operator charts differ across platform archives')
    result = {'infra_commit': INFRA, 'workflow_path': workflow_path, 'workflow_sha256': sha(workflow),
              'artifacts': records, 'collector_sha256': sha(Path(__file__).read_bytes()),
              'operator_chart': selected_chart, 'cloud_changes': False, 'runtime_accepted': False}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'version': version, 'verified_archives': len(records), 'runtime_accepted': False}))


if __name__ == '__main__':
    main()
