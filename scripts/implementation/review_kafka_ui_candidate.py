#!/usr/bin/env python3
"""Prepare an unaccepted Kafka UI chart candidate; render without a cluster."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from collect_upstream_charts import INFRA, archive_inventory, yaml


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--candidate-version', required=True)
    p.add_argument('--infra', type=Path, required=True)
    p.add_argument('--cache', type=Path, required=True)
    p.add_argument('--helm', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    sha = lambda data: hashlib.sha256(data).hexdigest()
    repo = 'https://provectus.github.io/kafka-ui-charts'
    index = a.cache / ('fetch-' + sha((repo + '/index.yaml').encode()))
    entries = yaml(index.read_bytes())['entries']['kafka-ui']
    assert not [e for e in entries if e['version'] == '0.4.2']
    matches = [e for e in entries if e['version'] == a.candidate_version]
    assert len(matches) == 1
    entry = matches[0]
    # Candidate stays at the same official publisher; no implicit mirror trust.
    assert entry['urls'] == [f'kafka-ui-{a.candidate_version}.tgz']
    url = repo + '/' + entry['urls'][0]
    fetched = a.cache / ('fetch-' + sha(url.encode()))
    if not fetched.exists():
        subprocess.run(['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https',
                        '--proto-redir', '=https', '--max-time', '60', '-o', str(fetched), url],
                       check=True, capture_output=True)
    data = fetched.read_bytes()
    assert sha(data) == entry['digest'].removeprefix('sha256:')
    target = a.cache / (sha(data) + '.tgz')
    target.write_bytes(data)
    inventory = archive_inventory(data)
    assert inventory['metadata']['version'] == a.candidate_version
    path = 'Helmsman/dsf/mosip-platform-java21/external-dsf.yaml'
    source = subprocess.check_output(['git', '-C', str(a.infra), 'show', f'{INFRA}:{path}'])
    reference = yaml(source)['apps']['kafka-ui']
    assert reference['version'] == '0.4.2'
    overrides = reference['set']
    results = []
    render_files = []
    for name, values in [('reference-inputs', overrides),
                         ('without-absent-connectors', {k: v for k, v in overrides.items() if 'KAFKACONNECT' not in k})]:
        args = [str(a.helm.resolve()), 'template', 'kafka-ui', str(target.resolve()),
                '--namespace', 'kafka', '--kube-version', '1.28.9']
        for key, value in sorted(values.items()):
            args.extend(['--set-string', f'{key}={value}'])
        r = subprocess.run(args, capture_output=True)
        if r.returncode:
            raise ValueError('Candidate template failed; no substitution is accepted')
        rendered = r.stdout.decode()
        out = a.output.parent / ('kafka-ui-' + a.candidate_version + '-' + name + '.yaml')
        out.write_text(rendered)
        images = sorted(set(line.split('image:', 1)[1].strip().strip('"')
                            for line in rendered.splitlines() if line.strip().startswith('image:')))
        tests = {'bootstrap_server_preserved': 'kafka.kafka:9092' in rendered,
                 'zookeeper_preserved': 'kafka-zookeeper.kafka:2181' in rendered,
                 'deployment_rendered': 'kind: Deployment' in rendered,
                 'service_rendered': 'kind: Service' in rendered,
                 'esignet_absent': 'esignet' not in rendered.lower()}
        if name == 'without-absent-connectors':
            tests['absent_connector_references_removed'] = all(x not in rendered for x in ['debezium', 'es-connect', 'KAFKACONNECT'])
        assert all(tests.values())
        results.append({'name': name, 'render_file': out.name, 'sha256': sha(r.stdout),
                        'checks': tests, 'images': images})
        render_files.append(out.name)
    record = {'status': 'candidate_for_review_only', 'accepted': False, 'deployment_available': False,
              'reference': {'version': '0.4.2', 'repository': repo, 'revision': INFRA, 'path': path,
                            'source_sha256': sha(source), 'package_available': False},
              'candidate': {'version': a.candidate_version, 'repository': repo, 'url': url,
                            'sha256': sha(data), 'index_sha256': sha(index.read_bytes()),
                            'cache_filename': target.name, 'inventory': inventory},
              'reason': 'Nearest published patch version above the missing reference pin; same publisher',
              'helm_version': subprocess.check_output([str(a.helm.resolve()), 'version', '--short'], text=True).strip(),
              'renders': results,
              'carried_correction': 'Remove Kafka UI links to absent optional connectors; historical correction was local-only, not old-cluster runtime evidence',
              'not_proven': ['Old 0.4.2 package bytes unavailable; no byte-level old/new diff',
                             'Image digest availability', 'Kafka/ZooKeeper live connection and UI behavior'],
              'files': render_files, 'reviewer_sha256': sha(Path(__file__).read_bytes())}
    a.output.write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps({'candidate_version': a.candidate_version, 'accepted': False,
                      'renders_checked': len(results), 'images': results[-1]['images']}))


if __name__ == '__main__':
    main()
