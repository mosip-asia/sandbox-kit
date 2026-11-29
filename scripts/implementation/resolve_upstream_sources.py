#!/usr/bin/env python3
"""Resolve audited config/schema/data refs without checking out or executing sources."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile

from collect_upstream_charts import INFRA, yaml


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--lock', type=Path, required=True)
    p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--infra', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    lock = json.loads(a.lock.read_text())
    assert lock['sources']['infra_demo'] == INFRA
    config = lock['configuration_sources']
    chart = next(c for c in lock['charts'] if c['chart'] == 'postgres-init')
    data = (a.cache / chart['cache_filename']).read_bytes()
    assert hashlib.sha256(data).hexdigest() == chart['sha256']
    with tarfile.open(a.cache / chart['cache_filename']) as archive:
        defaults = yaml(archive.extractfile('postgres-init/values.yaml').read())
    dsf_path = 'Helmsman/dsf/mosip-platform-java21/mosip-dsf.yaml'
    dsf_bytes = subprocess.check_output(['git', '-C', str(a.infra), 'show', f'{INFRA}:{dsf_path}'])
    master = yaml(dsf_bytes)['apps']['masterdata-loader']['set']
    requests = [{'purpose': 'config-server', 'repository': config['config_repo'], 'ref': config['config_ref']},
                {'purpose': 'masterdata-loader', 'repository': master['mosipDataGithubRepo'], 'ref': master['mosipDataGithubBranch']},
                {'purpose': 'k8s-infra', 'repository': 'https://github.com/mosip/k8s-infra.git',
                 'ref': 'v1.2.1.3-rc.1', 'audited_commit': '3c6e5c4e379e0f26bfa9cf31ad762d9037764bc1'}]
    for schema, ref in sorted(config['database_branches'].items()):
        repo = defaults['databases'][schema]['repoUrl']
        requests.append({'purpose': 'schema:' + schema, 'repository': repo, 'ref': ref})

    def resolve(request):
        result = dict(request)
        try:
            if not re.fullmatch(r'https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', request['repository']):
                raise ValueError('Only exact public GitHub source repositories are accepted')
            ref = request['ref']
            output = subprocess.check_output(['git', '-c', 'credential.helper=', 'ls-remote', request['repository'],
                                             'refs/heads/' + ref, 'refs/tags/' + ref, 'refs/tags/' + ref + '^{}'],
                                            text=True, stderr=subprocess.PIPE, timeout=45)
            refs = {line.split()[1]: line.split()[0] for line in output.splitlines()}
            branch = refs.get('refs/heads/' + ref)
            tag = refs.get('refs/tags/' + ref + '^{}', refs.get('refs/tags/' + ref))
            if branch and tag and branch != tag:
                raise ValueError('Ambiguous branch/tag; require an explicit source decision')
            commit = tag or branch
            if not commit or not re.fullmatch('[0-9a-f]{40}', commit):
                raise ValueError('Exact source ref not found')
            if request.get('audited_commit') and commit != request['audited_commit']:
                raise ValueError('Remote ref differs from the audited revision; retain gate')
            result.update(commit=commit, status='resolved', observed_refs=refs,
                          usage='immutable checkout required; runtime injection not implemented yet')
        except Exception as e:
            # Exception text excludes credentials; subprocess captured stderr is not printed.
            result.update(status='blocked', reason=str(e))
        return result

    with ThreadPoolExecutor(max_workers=4) as pool:
        records = list(pool.map(resolve, requests))
    report = {'sources': records, 'outer_infra_transitive_override': {'source_ref': 'demo',
              'required_revision': INFRA, 'reason': 'Use selected outer snapshot for nested Infra fetches'},
              'db_repo_mapping_from_chart_sha256': chart['sha256'],
              'masterdata_reference_source': {'revision': INFRA, 'path': dsf_path,
                                             'sha256': hashlib.sha256(dsf_bytes).hexdigest()},
              'esignet_sources_resolved': False, 'sources_executed': False,
              'resolver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'runtime_enforcement': 'not implemented; full deployment lock remains incomplete'}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'resolved': sum(s['status'] == 'resolved' for s in records),
                      'blocked': [s for s in records if s['status'] == 'blocked']}))


if __name__ == '__main__':
    main()
