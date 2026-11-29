#!/usr/bin/env python3
"""Derive an expanded collection candidate from selected pinned source files.

This is an explicit, bounded source audit. It does not execute playbooks, select
runtime owners or claim that every bootstrap consumer has been audited.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from collect_upstream_charts import yaml

REVISIONS = {'infra': '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9',
             'allen': '44d1186362f1b1a2c2c2ca0774307d3ff6db438a'}
TASKS = [('postgresql', 'Helmsman/utils/ansible/postgresql-setup.yml'),
         ('broker-storage', 'terraform/modules/aws/activemq-setup/activemq-setup.yml'),
         ('infra-rke2-audit', 'terraform/modules/aws/rke2-cluster/ansible/rke2-playbook.yml')]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['infra', 'allen', 'base-inputs', 'selected-packages', 'output', 'candidate-output']:
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    inputs = json.loads(a.base_inputs.read_bytes())
    selected = {row['package'] for row in json.loads(a.selected_packages.read_bytes())['packages']}
    roles, evidence = {}, []

    def source(which, path):
        data = subprocess.check_output(['git', '-C', str(getattr(a, which)), 'show', REVISIONS[which] + ':' + path])
        return data, {'source': which, 'revision': REVISIONS[which], 'path': path,
                      'sha256': hashlib.sha256(data).hexdigest()}

    for role, path in TASKS:
        data, record = source('infra', path)
        packages = []

        def walk(obj):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    if key in ['apt', 'ansible.builtin.apt'] and isinstance(value, dict) and value.get('state') != 'absent':
                        names = value.get('name', [])
                        names = [names] if isinstance(names, str) else names
                        packages.extend(str(name).replace('{{ postgres_version }}', '15') for name in names)
                    walk(value)
            elif isinstance(obj, list):
                for value in obj:
                    walk(value)
        walk(yaml(data))
        roles[role] = sorted(set(packages))
        record['debian_package_roots'] = roles[role]
        evidence.append(record)
    data, record = source('allen', 'ansible/infra_deployment/playbooks/roles/rke2_prepare/defaults/main.yml')
    roles['allen-rke2-prepare'] = yaml(data)['required_packages']
    record['debian_package_roots'] = roles['allen-rke2-prepare']
    evidence.append(record)
    roles['kit-orchestrator-candidate'] = ['ansible', 'python3', 'openssh-client', 'rsync', 'git',
                                           'tar', 'gzip', 'coreutils', 'findutils', 'gnupg']
    expanded = sorted(set(inputs['packages']) | {name for values in roles.values() for name in values})
    if any('{' in name or '}' in name for name in expanded):
        p.error('Unresolved source package expression')
    result = {'source_pins': REVISIONS, 'sources': evidence, 'role_candidates': roles,
              'original_roots': inputs['packages'], 'expanded_roots': expanded,
              'added_roots': sorted(set(expanded) - set(inputs['packages'])),
              'not_selected_in_run_1': sorted(set(expanded) - selected),
              'expanded_scope_verified_on_linux': False, 'all_package_consumers_audited': False,
              'remaining_source_audit': ['NFS CSI/k8s-infra nested helpers',
                  'image-contained checkout/bootstrap consumers', 'TLS certificate workflow and installation ownership',
                  'Ansible collection/tool version closure', 'base AMI installed-state and fixed-version replay'],
              'decision': 'Prepared expanded collection input, not an installation manifest; role selection/runtime ownership still gated'}
    inputs['packages'] = expanded
    inputs['scope'] = 'Expanded source-derived candidate; collection only, no installation or deployment acceptance'
    inputs['role_candidates'] = roles
    a.candidate_output.write_text(json.dumps(inputs, indent=2) + '\n')
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'expanded_roots': len(expanded), 'uncollected_roots': len(result['not_selected_in_run_1'])}))


if __name__ == '__main__':
    main()
