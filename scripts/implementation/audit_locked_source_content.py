#!/usr/bin/env python3
"""Audit locked Git objects for bootstrap fetches and eSignet configuration.

Values and source bodies are not published. Only pinned paths/hashes, operation
locations, property names and non-sensitive boolean states enter the report.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


PATTERNS = {
    'git_clone': r'\bgit\s+clone\b', 'git_fetch': r'\bgit\s+fetch\b',
    'git_checkout': r'\bgit\s+checkout\b', 'http_download': r'\b(?:curl|wget)\b',
    'raw_github_reference': r'https://raw\.githubusercontent\.com/',
    'python_http': r'(?:requests\.(?:get|post)|urllib\.)',
    'package_install': r'\b(?:apt-get|pip3?|npm)\s+.*\binstall\b',
    'shell_source': r'^\s*(?:source|\.)\s+[^.]', 'psql_include': r'^\s*\\i[r]?\s+',
}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'acquisition', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    raw = a.lock.read_bytes()
    lock = json.loads(raw)
    acquisition = json.loads(a.acquisition.read_bytes())
    selected = {s['purpose']: s for s in lock['resolved_config_data_sources']}
    records = []
    for source in acquisition['sources']:
        assert source['status'] == 'exact_commit_cached'
        for purpose in source['purposes']:
            assert selected[purpose]['commit'] == source['commit'] and selected[purpose]['repository'] == source['repository']
        repo = source['private_repository_path']
        commit = source['commit']

        def git(*args):
            return subprocess.check_output(['git', '-C', repo, *args], stderr=subprocess.PIPE)
        names = git('ls-tree', '-r', '--name-only', commit).decode().splitlines()
        is_config = 'config-server' in source['purposes']
        is_data = 'masterdata-loader' in source['purposes']
        is_k8s = 'k8s-infra' in source['purposes']
        schemas = {purpose.removeprefix('schema:') for purpose in source['purposes'] if purpose.startswith('schema:')}
        files = []
        for name in names:
            if schemas:
                if not name.startswith('db_scripts/'):
                    continue
                part = name.split('/')[1]
                if part.startswith('mosip_') and part not in schemas:
                    continue
            if is_data and not name.startswith('mosip_master/') and name not in ['.gitattributes', '.gitmodules']:
                continue
            if not (is_config or is_k8s or schemas or is_data):
                continue
            if not name.endswith(('.sh', '.py', '.properties', '.yml', '.yaml', '.sql', '.json', '.xml')) and name not in ['.gitattributes', '.gitmodules']:
                continue
            data = git('show', commit + ':' + name)
            text = data.decode(errors='replace')
            operations, esignet = [], []
            for number, line in enumerate(text.splitlines(), 1):
                if line.strip().startswith(('#', '--')):
                    continue
                found = [key for key, pattern in PATTERNS.items() if re.search(pattern, line)]
                if found:
                    operations.append({'line': number, 'operations': found,
                                       'line_sha256': hashlib.sha256(line.encode()).hexdigest()})
                if 'esignet' in line.lower():
                    property_match = re.match(r'^\s*([A-Za-z0-9_.\[\]"-]+)\s*[:=](.*)$', line)
                    key, value = property_match.groups() if property_match else (None, '')
                    sensitive = key is None or bool(re.search(r'password|secret|token|private', key, re.I))
                    boolean = value.strip().lower() if value.strip().lower() in ['true', 'false'] and not sensitive else None
                    esignet.append({'line': number, 'property_or_key': key[:200] if key else None, 'boolean_state': boolean,
                                    'value_omitted': True, 'line_sha256': hashlib.sha256(line.encode()).hexdigest()})
            files.append({'path': name, 'sha256': hashlib.sha256(data).hexdigest(),
                          'operations': operations, 'esignet_references': esignet,
                          'lfs_pointer': text.startswith('version https://git-lfs.github.com/spec/v1')})
        records.append({'repository': source['repository'], 'commit': commit, 'purposes': source['purposes'],
                        'files': files, 'tree': source['tree']})
    report = {'lock_sha256': hashlib.sha256(raw).hexdigest(), 'sources': records,
              'source_bodies_or_values_published': False, 'source_worktrees_read': False, 'upstream_code_executed': False,
              'all_transitive_fetches_classified': False, 'eSignet_integration_exclusion_verified': False,
              'deployment_accepted': False, 'auditor_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'repositories': len(records), 'files': sum(len(s['files']) for s in records),
                      'files_with_operations': sum(bool(f['operations']) for s in records for f in s['files']),
                      'files_with_esignet_references': sum(bool(f['esignet_references']) for s in records for f in s['files'])}))


if __name__ == '__main__':
    main()
