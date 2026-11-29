#!/usr/bin/env python3
"""Inventory immutable-source consumption boundaries without executing sources.

Read selected Infra Git objects and content-addressed chart packages. This is a
static inventory, not proof that a container accepts a commit in a branch input.
Only hashes, source paths, line numbers and matched operation names are emitted.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

INFRA = '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9'
ALLEN = '44d1186362f1b1a2c2c2ca0774307d3ff6db438a'
PATTERNS = {
    'git_clone': r'\bgit\s+clone\b',
    'git_checkout': r'\bgit\s+checkout\b',
    'git_fetch': r'\bgit\s+fetch\b',
    'ansible_git': r'(?:ansible\.builtin\.)?git:',
    'remote_download': r'\b(?:curl|wget)\b|https://raw\.githubusercontent\.com',
    'package_install': r'\b(?:apt|apt-get|pip|pip3)\s+(?:[^\n]*\s)?install\b',
    'moving_infra_ref': r'MOSIP_INFRA_BRANCH|mosip_infra_branch',
    'helm_operation': r'\bhelm\s+(?:repo|install|upgrade|dependency)\b',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'cache', 'infra', 'output']:
        p.add_argument('--' + name, required=True, type=Path)
    a = p.parse_args()
    raw = a.lock.read_bytes()
    lock = json.loads(raw)
    if lock['sources'] != {'infra_demo': INFRA, 'allen': ALLEN}:
        p.error('Unexpected source pins')
    sources = lock['resolved_config_data_sources']
    if len({s['purpose'] for s in sources}) != len(sources):
        p.error('Duplicate source purpose')
    for source in sources:
        if source['status'] != 'resolved' or not re.fullmatch('[0-9a-f]{40}', source['commit']):
            p.error('Unresolved config/data source')
    charts = []
    boundaries = {
        'postgres-init': ('templates/env-configmap.yaml', ['GIT_REPO_URL', 'GIT_BRANCH']),
        'masterdata-loader': ('templates/env-configmap.yaml', ['BRANCH', 'REPOSITORY']),
        'config-server': ('templates/deployment.yaml', ['DEFAULT_LABEL', 'CLONE_ON_START']),
    }
    for name, (template, keys) in boundaries.items():
        matches = [c for c in lock['charts'] if c['chart'] == name]
        if len(matches) != 1:
            p.error('Expected one locked source-consuming chart: ' + name)
        chart = matches[0]
        digest = chart['sha256']
        if not re.fullmatch('[0-9a-f]{64}', digest) or chart['cache_filename'] != digest + '.tgz':
            p.error('Invalid content-addressed chart path')
        package = (a.cache / chart['cache_filename']).read_bytes()
        if sha(package) != digest:
            p.error('Chart package changed: ' + name)
        path = name + '/' + template
        with tarfile.open(fileobj=io.BytesIO(package)) as archive:
            data = archive.extractfile(path).read()
        lines = data.decode().splitlines()
        locations = {key: [n for n, line in enumerate(lines, 1) if key in line] for key in keys}
        if not all(locations.values()):
            p.error('Source-input template changed: ' + name)
        charts.append({'chart': name, 'package_sha256': digest, 'path': path,
                       'template_sha256': sha(data), 'input_lines': locations,
                       'consumer_implementation_verified': False,
                       'blocker': 'Chart passes refs to image runtime; inspect pinned image entrypoint/source before assuming full commit checkout works'})
    def git(*args):
        return subprocess.check_output(['git', '-C', str(a.infra), *args], stderr=subprocess.PIPE)
    paths = git('ls-tree', '-r', '--name-only', INFRA, 'terraform/modules/aws').decode().splitlines()
    audited = []
    for path in paths:
        if not path.endswith(('.tf', '.sh', '.yml', '.yaml')):
            continue
        data = git('show', INFRA + ':' + path)
        hits = [{'line': n, 'operations': ops} for n, line in enumerate(data.decode().splitlines(), 1)
                if (ops := [name for name, regex in PATTERNS.items() if re.search(regex, line)])]
        audited.append({'path': path, 'sha256': sha(data), 'operations': hits})
    result = {
        'schema_version': 1, 'purpose': 'static_source_consumption_inventory',
        'lock_sha256': sha(raw), 'source_pins': lock['sources'],
        'resolved_source_count': len(sources), 'chart_boundaries': charts,
        'infra_aws_files': audited, 'infra_revision': INFRA,
        'coverage': 'Selected three chart templates and tracked AWS module text only; image entrypoints, Ansible remote includes and runtime network behavior remain unaudited',
        'sources_executed': False, 'cloud_access': False,
        'exit_check_passed': False, 'deployment_groups_enabled': [],
        'auditor_sha256': sha(Path(__file__).read_bytes()),
    }
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'chart_boundaries': len(charts), 'aws_source_files': len(audited),
                      'files_with_operations': sum(bool(f['operations']) for f in audited),
                      'exit_check_passed': False}))


if __name__ == '__main__':
    main()
