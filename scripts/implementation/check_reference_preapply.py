#!/usr/bin/env python3
"""Run repeatable local reference checks and record the remaining apply blockers.

No AWS CLI, Terraform apply, package download or workflow dispatch is performed.
Outputs include protected diagnostic logs, hashes and an explicit no-apply report.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from build_reference_preapply_manifest import build_manifest

KIT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protected-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='Fresh private output directory')
    parser.add_argument('--full-audit', action='store_true', help='Repeat package, lock and semantic-contract diagnostics')
    args = parser.parse_args()
    output = args.output.absolute()
    if output.exists() or any(p.is_symlink() for p in (output, *output.parents)):
        raise ValueError('Fresh canonical output directory required')
    output.mkdir(parents=True, mode=0o700)
    checks = []
    def run(name, argv):
        result = subprocess.run(argv, cwd=KIT, capture_output=True, timeout=300, check=False)
        for suffix, raw in [('stdout', result.stdout), ('stderr', result.stderr)]:
            path = output / (name + '.' + suffix)
            with open(path, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
                stream.write(raw)
        checks.append({'check': name, 'passed': result.returncode == 0, 'returncode': result.returncode})
    run('python-tests', [sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_reference_*.py'])
    run('diff-check', ['git', 'diff', '--check'])
    if args.full_audit:
        cache = KIT / 'private/upstream-artifacts'
        run('packages', [sys.executable, 'scripts/operations/verify_upstream_lock.py', '--lock', 'upstream-lock.json',
                         '--cache', str(cache), '--packages-only', '--output', str(output / 'packages.json')])
        run('lock-gates', [sys.executable, 'scripts/implementation/check_upstream_lock_gate.py', '--lock', 'upstream-lock.json',
                           '--cache', str(cache), '--output', str(output / 'lock-gates.json')])
        run('schema-contracts', [sys.executable, 'scripts/implementation/build_reference_schema_contracts.py',
                                '--lock', 'upstream-lock.json', '--git-cache', str(KIT / 'private/locked-source-git'),
                                '--output', str(output / 'schema-contracts.json')])
        run('iam-contract', [sys.executable, 'scripts/implementation/build_reference_iam_contract.py',
                            '--lock', 'upstream-lock.json', '--cache', str(cache),
                            '--output', str(output / 'iam-contract.json')])
    manifest = build_manifest(args.protected_root.absolute())
    blockers = []
    if manifest['protected_input_ready_count'] != manifest['protected_input_count']:
        blockers.append('required_protected_production_inputs_missing_or_unprotected')
    if not manifest['production_semantic_audit']['passed']:
        blockers.append('production_credential_and_certificate_checks_not_passed')
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    prep = lock['reference_execution_preparation']
    if not prep.get('masterdata_source_compatible', False):
        blockers.append('pinned_masterdata_workbook_schema_alignment_and_real_import_rehearsal_required')
    # Optional audit machinery is not a student-platform deployment prerequisite.
    if not (prep.get('first_run_wired') and prep.get('rancher_runtime_handoff_wired')):
        blockers.append('initial_bootstrap_and_rancher_runtime_handoffs_not_connected')
    blockers.extend([
                     'fresh_live_capacity_plan_quota_budget_and_explicit_hold_release_required',
                     'capacity_apply_remains_prohibited'])
    runtime_checks = ['private_node_image_and_git_egress', 'generated_rancher_images_and_controller_values', 'schema_and_identity_live_outcomes', 'endpoint_login_and_sso',
                      'integrated_reapply_recovery_cleanup']
    report = {'schema_version': 1, 'local_checks': checks,
              'local_checks_passed': all(row['passed'] for row in checks),
              'preapply_manifest': manifest, 'apply_blockers': blockers,
              'runtime_acceptance_checks': runtime_checks,
              'optional_audit_features': ['immutable_operation_journal', 'kms_compliance_object_lock_store'],
              'check_scope': 'full-audit' if args.full_audit else 'focused',
              'local_preparation_complete': False, 'apply_authorized': False,
              'runtime_accepted': False, 'cloud_calls_performed': False}
    with open(output / 'report.json', 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        json.dump(report, stream, indent=2); stream.write('\n')
    hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir()) if p.is_file()}
    with open(output / 'SHA256SUMS', 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        for name, sha in hashes.items(): stream.write(sha + '  ' + name + '\n')
    print(json.dumps({'report': str(output / 'report.json'), 'local_checks_passed': report['local_checks_passed'],
                      'production_inputs_present': manifest['protected_input_ready_count'],
                      'apply_blockers': blockers, 'apply_authorized': False}))
    return 0 if report['local_checks_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
