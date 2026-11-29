#!/usr/bin/env python3
"""Collect exact reference chart bytes without installing or editing charts.

Produces a deliberately incomplete lock until values, transitive sources and images
are verified. Downloaded archives are read as data, never extracted or executed.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
from urllib.parse import urljoin, urlparse

INFRA = '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9'
ALLEN = '44d1186362f1b1a2c2c2ca0774307d3ff6db438a'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def yaml(data):
    try:
        import yaml as pyyaml
        return pyyaml.safe_load(data)
    except ModuleNotFoundError:
        pass  # Offline macOS audit fallback; Linux uses locked python3-yaml.
    ruby = "require 'yaml'; require 'json'; require 'date'; puts JSON.generate(YAML.safe_load(STDIN.read, permitted_classes: [Date, Time], aliases: true))"
    return json.loads(subprocess.check_output(['ruby', '-e', ruby], input=data))


def archive_inventory(data):
    result = {'metadata': None, 'lock': None, 'bundled_dependencies': []}
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        members = archive.getmembers()
        if len(members) > 20000 or sum(m.size for m in members) > 128 * 1024 * 1024:
            raise ValueError('Archive exceeds inspection limits')
        file_names = [m.name for m in members if m.isfile()]
        if len(file_names) != len(set(file_names)):
            raise ValueError('Duplicate archive file names')
        if any(Path(m.name).is_absolute() or '..' in Path(m.name).parts for m in members):
            raise ValueError('Unsafe archive member path')
        for member in members:
            parts = Path(member.name).parts
            if member.isfile() and len(parts) == 2 and parts[-1] in ['Chart.yaml', 'Chart.lock']:
                value = yaml(archive.extractfile(member).read())
                result['metadata' if parts[-1] == 'Chart.yaml' else 'lock'] = value
            if member.isfile() and len(parts) == 3 and parts[1] == 'charts' and parts[-1].endswith('.tgz'):
                child = archive.extractfile(member).read()
                with tarfile.open(fileobj=io.BytesIO(child), mode='r:gz') as bundled:
                    metadata = [m for m in bundled.getmembers() if m.isfile() and len(Path(m.name).parts) == 2 and Path(m.name).name == 'Chart.yaml']
                    if len(metadata) != 1:
                        raise ValueError('Bundled dependency metadata is ambiguous')
                    m = metadata[0]
                    if m.size > 1024 * 1024:
                        raise ValueError('Dependency metadata exceeds inspection limit')
                    info = yaml(bundled.extractfile(m).read())
                result['bundled_dependencies'].append({'path': member.name, 'sha256': sha(child),
                                                        'name': info['name'], 'version': str(info['version'])})
            # Helm commonly expands dependencies into directories when packaging.
            if member.isfile() and len(parts) >= 4 and parts[-1] == 'Chart.yaml' and parts[-3] == 'charts':
                info = yaml(archive.extractfile(member).read())
                prefix = member.name.rsplit('/', 1)[0] + '/'
                files = [{'path': m.name[len(prefix):], 'sha256': sha(archive.extractfile(m).read())}
                         for m in members if m.isfile() and m.name.startswith(prefix)]
                files.sort(key=lambda f: f['path'])
                tree = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
                result['bundled_dependencies'].append({'path': prefix, 'name': info['name'],
                    'version': str(info['version']), 'format': 'expanded directory',
                    'file_count': len(files), 'file_manifest_sha256': sha(tree), 'files': files})
    if not result['metadata']:
        raise ValueError('Missing top-level chart metadata')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scope', type=Path, required=True)
    p.add_argument('--infra', type=Path, required=True)
    p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--evidence', type=Path, required=True)
    p.add_argument('--corrections', type=Path)
    a = p.parse_args()
    scope = json.loads(a.scope.read_text())
    assert scope['sources'] == {'allen': ALLEN, 'infra_demo': INFRA}
    assert scope['variant'] == 'mosip-platform-java21'
    a.cache.mkdir(parents=True, exist_ok=True, mode=0o700)

    def download(url):
        parsed = urlparse(url)
        if parsed.scheme != 'https' or parsed.username or parsed.password:
            raise ValueError('Only unauthenticated HTTPS artifact locators are allowed')
        target = a.cache / ('fetch-' + sha(url.encode()))
        if not target.exists():
            temporary = target.with_suffix('.partial')
            r = subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                                '--proto-redir', '=https', '--connect-timeout', '10', '--max-time', '60',
                                '--output', str(temporary), url], capture_output=True, text=True)
            if r.returncode:
                temporary.unlink(missing_ok=True)
                raise ValueError(f'HTTPS fetch exit {r.returncode}: {r.stderr.strip()}')
            temporary.rename(target)
        return target.read_bytes()

    components = scope['profiles']['rdi-reference']['components']
    included = [r for r in components if r['disposition'] == 'included']
    corrections = json.loads(a.corrections.read_text()) if a.corrections else {}
    for release in included:
        if release['release'] == 'kafka-ui' and 'kafka-ui' in corrections:
            correction = corrections['kafka-ui']
            assert release['version'] == correction['reference_version']
            assert release['repository'] == correction['repository']
            assert correction['source_revision'] == INFRA
            release['version'] = correction['version']
    repos = sorted({r['repository'] for r in included if r['repository']})
    indexes = {}
    index_records = []
    for repo in repos:
        url = repo.rstrip('/') + '/index.yaml'
        try:
            data = download(url)
            indexes[repo] = yaml(data)['entries']
            index_records.append({'repository': repo, 'index_url': url, 'sha256': sha(data), 'status': 'fetched'})
        except Exception as e:
            index_records.append({'repository': repo, 'index_url': url, 'status': 'blocked', 'reason': str(e)})
    unique = {}
    for r in included:
        key = (r['repository'], r['chart'], r['version'])
        unique.setdefault(key, []).append({'layer': r['layer'], 'release': r['release'], 'source_path': r['source_path']})

    def collect(item):
        (repo, chart, version), uses = item
        record = {'repository': repo, 'chart': chart, 'version': version, 'uses': uses}
        try:
            if repo:
                entries = [e for e in indexes.get(repo, {}).get(chart, []) if str(e['version']) == version]
                if len(entries) != 1:
                    # Do not silently treat leading-v or another version as equivalent.
                    available = [str(e['version']) for e in indexes.get(repo, {}).get(chart, [])]
                    raise ValueError(f'Expected one exact index version; found {len(entries)}. Available versions: {available[:12]}')
                entry = entries[0]
                url = urljoin(repo.rstrip('/') + '/', entry['urls'][0])
                data = download(url)
                expected = entry.get('digest', '').removeprefix('sha256:')
                if len(expected) != 64 or expected != sha(data):
                    raise ValueError('Repository digest absent or does not match chart bytes')
                record.update(url=url, index_digest_sha256=expected)
                if chart == 'kafka-ui' and 'kafka-ui' in corrections:
                    if expected != corrections['kafka-ui']['package_sha256']:
                        raise ValueError('Accepted Kafka UI correction package bytes changed')
            else:
                path = chart.replace('$WORKDIR/', 'Helmsman/')
                data = subprocess.check_output(['git', '-C', str(a.infra), 'show', f'{INFRA}:{path}'])
                record.update(git_path=path, git_revision=INFRA)
            digest = sha(data)
            target = a.cache / (digest + '.tgz')
            if target.exists() and sha(target.read_bytes()) != digest:
                raise ValueError('Content-addressed cache corruption')
            target.write_bytes(data)
            inventory = archive_inventory(data)
            metadata = inventory['metadata']
            if str(metadata['version']) != version:
                raise ValueError(f'Chart metadata version {metadata["version"]} differs from exact source pin')
            if repo and metadata['name'] != chart:
                raise ValueError('Chart metadata name differs from requested chart')
            record.update(status='package_verified', sha256=digest, cache_filename=target.name,
                          bytes=len(data), inventory=inventory,
                          unresolved=['effective wrapper values/render', 'resolved runtime image digests',
                                      'transitive setup/configuration sources and dependency closure'])
        except Exception as e:
            record.update(status='blocked', reason=str(e))
        return record

    with ThreadPoolExecutor(max_workers=4) as pool:
        artifacts = list(pool.map(collect, unique.items()))
    lock = {'schema_version': 1, 'status': 'incomplete', 'profile': 'rdi-reference',
            'route': scope['route'], 'variant': scope['variant'], 'sources': scope['sources'],
            'scope_sha256': sha(a.scope.read_bytes()), 'repository_indexes': index_records,
            'charts': artifacts, 'deployment_groups': {name: {'ready': False,
                'unresolved': ['complete source/package/dependency/image lock and effective render not yet verified']}
                for name in ['foundation', 'prereq', 'external', 'mosip', 'acceptance']},
            'esignet': {'deployment': False, 'integration': False},
            'hackathon': {'deployment_available': False, 'blocker': 'agreed services and journeys missing'},
            'corrections': {'provenance': 'reviewed separately in source/correction ledger; upstream chart bytes unchanged'},
            'configuration_sources': scope['configuration_sources']}
    if corrections:
        lock['approved_corrections'] = corrections
        lock['corrections_sha256'] = sha(a.corrections.read_bytes())
    a.output.write_text(json.dumps(lock, indent=2, sort_keys=True) + '\n')
    result = {'command': ['python3', 'scripts/implementation/collect_upstream_charts.py',
                          '--scope', str(a.scope), '--infra', str(a.infra), '--cache', str(a.cache),
                          '--output', str(a.output), '--evidence', str(a.evidence)],
              'included_releases': len(included), 'unique_chart_packages': len(artifacts),
              'verified_packages': sum(c['status'] == 'package_verified' for c in artifacts),
              'blocked_packages': [{k: c.get(k) for k in ['repository', 'chart', 'version', 'reason']}
                                   for c in artifacts if c['status'] == 'blocked'],
              'lock_sha256': sha(a.output.read_bytes()), 'exit_check_passed': False,
              'cloud_mutations': False, 'charts_modified': False,
              'tools': {'python': subprocess.check_output(['python3', '--version'], text=True).strip(),
                        'ruby': subprocess.check_output(['ruby', '--version'], text=True).strip(),
                        'curl': subprocess.check_output(['curl', '--version'], text=True).splitlines()[0]},
              'collector_sha256': sha(Path(__file__).read_bytes())}
    if a.corrections:
        result['command'] += ['--corrections', str(a.corrections)]
    a.evidence.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: result[k] for k in ['included_releases', 'unique_chart_packages', 'verified_packages', 'blocked_packages', 'exit_check_passed']}))


if __name__ == '__main__':
    main()
