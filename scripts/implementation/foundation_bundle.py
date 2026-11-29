#!/usr/bin/env python3
"""Build or unpack the private, hash-bound foundation plan/artifact bundles.

No AWS access, upload, package installation or deployment. Never includes an SSH
private key or raw database credential. Upload/publication require separate review.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'operations'))
from foundation_runner import KIT, sha, sources, artifact_spec, runner_artifacts, machine_changes, verify_contract, reviewed_host_fingerprints, registered


def bind_authenticated_hosts(review, plan, previous, previous_sha256):
    """Bind a verified prior result to this plan's unchanged EC2 identities."""
    if not review['reapply']:
        if previous is not None:
            raise ValueError('Fresh deployment authenticates new hosts through the EC2 console')
        return dict(review)
    if previous is None or previous.get('phase') not in ['deploy', 'reapply', 'recover']:
        raise ValueError('Reapply requires a verified prior deployment/reapply/recovery result')
    lock = previous.get('host_identity_lock_sha256', '')
    if (not isinstance(lock, str) or not re.fullmatch(r'[0-9a-f]{64}', lock)
            or not isinstance(previous_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', previous_sha256)):
        raise ValueError('Prior host identity provenance is incomplete')
    ids = [row['change']['before']['id'] for row in plan['resource_changes']
           if row['mode'] == 'managed' and row['type'] == 'aws_instance']
    if not ids or len(ids) != len(set(ids)):
        raise ValueError('Reapply plan lacks distinct existing EC2 identities')
    pins = reviewed_host_fingerprints(previous, ids)
    if not pins:
        raise ValueError('Prior result lacks authenticated SSH fingerprints')
    return dict(review, authenticated_host_fingerprints=pins,
                host_identity_source={'result_sha256': previous_sha256, 'lock_sha256': lock,
                                      'phase': previous['phase']})


def archive(path, files):
    with tarfile.open(path, 'w') as output:
        for name, file in sorted(files.items()):
            item = tarfile.TarInfo(name)
            item.size, item.mode, item.mtime = file.stat().st_size, 0o600, 0
            with file.open('rb') as stream:
                output.addfile(item, stream)
    path.chmod(0o600)


def unpack(path, digest, directory, expected):
    if sha(path) != digest:
        raise ValueError('Bundle differs from reviewed SHA-256')
    if directory.exists() and any(directory.iterdir()):
        raise ValueError('Extract only into an empty private directory')
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tarfile.open(path, 'r:') as source:
        members = source.getmembers()
        if len(members) != len(expected) or {m.name for m in members} != set(expected) or any(not m.isfile() for m in members):
            raise ValueError('Unexpected, duplicate, linked or missing bundle member')
        for item in members:
            target = directory / item.name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with source.extractfile(item) as stream, target.open('xb') as output:
                shutil.copyfileobj(stream, output, 1024 * 1024)
            target.chmod(0o600)
            if expected[item.name] and sha(target) != expected[item.name]:
                raise ValueError('Extracted artifact differs from immutable lock')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='mode', required=True)
    build = sub.add_parser('build')
    for name in ['planned-review', 'artifacts', 'output']:
        build.add_argument('--' + name, required=True, type=Path)
    build.add_argument('--authenticated-hosts', type=Path,
                       help='Verified prior phase result JSON; required for reapply/recovery/cleanup review')
    initial = sub.add_parser('inputs')
    initial.add_argument('--inputs', required=True, type=Path)
    initial.add_argument('--output', required=True, type=Path)
    extract = sub.add_parser('unpack')
    extract.add_argument('--kind', choices=['inputs', 'review', 'artifacts', 'runner'], required=True)
    extract.add_argument('--archive', type=Path, required=True)
    extract.add_argument('--sha256', required=True)
    extract.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    verify_contract(lock)
    expected = artifact_spec(lock)
    if args.mode == 'inputs':
        if args.inputs.stat().st_size > 65536:
            raise ValueError('Foundation plan inputs exceed the 64 KiB review limit')
        data = json.loads(args.inputs.read_bytes())
        if set(data) != {'configuration', 'foundation'} or data['configuration']['environment_id'] != registered()['id']:
            raise ValueError('Only explicit foundation inputs for the registered environment are allowed')
        archive(args.output, {'machines.tfvars.json': args.inputs})
        print(json.dumps({'inputs_bundle_sha256': sha(args.output), 'bytes': args.output.stat().st_size, 'uploaded': False}))
        return
    if args.mode == 'unpack':
        names = {'machines.tfvars.json': None} if args.kind == 'inputs' else {'review.json': None, 'machines.tfplan': None, 'machines.plan.json': None, 'machines.tfvars.json': None} if args.kind == 'review' else runner_artifacts(lock) if args.kind == 'runner' else expected
        unpack(args.archive, args.sha256, args.output, names)
        print(json.dumps({'bundle_verified': True, 'members': len(names), 'executed': False}))
        return
    parent = args.planned_review
    previous = json.loads((parent / 'review.json').read_bytes())
    if (previous['lock_sha256'] != sha(KIT / 'upstream-lock.json') or previous['source_hashes'] != sources()
            or previous.get('plan_platform') != 'linux_amd64'):
        raise ValueError('Prepare a matching saved plan on the Linux runner first; workstation plans are review evidence only')
    for name, digest in [('machines.tfplan', 'machine_plan_sha256'), ('machines.plan.json', 'plan_json_sha256'), ('machines.tfvars.json', 'machine_inputs_sha256')]:
        if sha(parent / name) != previous[digest]:
            raise ValueError('Linux plan bundle bytes changed')
    plan = json.loads((parent / 'machines.plan.json').read_bytes())
    machine_changes(plan, previous['reapply'])
    result = json.loads(args.authenticated_hosts.read_bytes()) if args.authenticated_hosts else None
    previous = bind_authenticated_hosts(previous, plan, result,
                                         sha(args.authenticated_hosts) if args.authenticated_hosts else None)
    inputs = json.loads((parent / 'machines.tfvars.json').read_bytes())
    if inputs['configuration']['environment_id'] != registered()['id'] or inputs['configuration']['profile'] != 'rdi-reference':
        raise ValueError('Unexpected foundation identity/profile')
    for name, value in inputs.items():
        if plan['variables'][name]['value'] != value:
            raise ValueError('Saved plan and reviewed inputs differ')
    for name, digest in expected.items():
        if sha(args.artifacts / name) != digest:
            raise ValueError('Missing or changed retained artifact')
    args.output.mkdir(mode=0o700, parents=True, exist_ok=True)
    archive(args.output / 'artifacts.tar', {name: args.artifacts / name for name in expected})
    archive(args.output / 'runner.tar', {name: args.artifacts / name for name in runner_artifacts(lock)})
    review = dict(previous, artifact_pack_sha256=sha(args.output / 'artifacts.tar'), runner_pack_sha256=sha(args.output / 'runner.tar'))
    file = args.output / 'review.json'
    file.write_text(json.dumps(review, indent=2) + '\n')
    file.chmod(0o600)
    archive(args.output / 'review.tar', dict({'review.json': file}, **{name: parent / name for name in ['machines.tfplan', 'machines.plan.json', 'machines.tfvars.json']}))
    print(json.dumps({'review_bundle_sha256': sha(args.output / 'review.tar'),
                      'artifact_bundle_sha256': review['artifact_pack_sha256'],
                      'runner_bundle_sha256': review['runner_pack_sha256'],
                      'artifact_bytes': (args.output / 'artifacts.tar').stat().st_size,
                      'uploaded': False, 'execution_approved': False}))


if __name__ == '__main__':
    main()
