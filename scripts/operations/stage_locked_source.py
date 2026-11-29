#!/usr/bin/env python3
"""Stage or verify selected source files directly from a locked Git commit.

Never executes upstream scripts, reads source worktree files, checks out a branch
or fetches a network ref. Callers must separately audit transitive dependencies
and reverify the staged bytes immediately before consuming them.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess


def blob_id(data):
    return hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()


def stage(lock_path, purpose, repository, paths, output, verify_existing=False):
    lock_bytes = lock_path.read_bytes()
    lock = json.loads(lock_bytes)
    if lock['sources'] != {'infra_demo': '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9',
                           'allen': '44d1186362f1b1a2c2c2ca0774307d3ff6db438a'}:
        raise ValueError('Unexpected baseline source revisions')
    if purpose in ['infra_demo', 'allen']:
        revision = lock['sources'][purpose]
    else:
        choices = [s for s in lock['resolved_config_data_sources'] if s['purpose'] == purpose and s['status'] == 'resolved']
        if len(choices) != 1:
            raise ValueError('Expected exactly one resolved source purpose')
        revision = choices[0]['commit']
    if not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('Only full immutable Git object IDs are accepted')
    for path in paths:
        value = PurePosixPath(path)
        if value.is_absolute() or '..' in value.parts or path.startswith('-') or path in ['', '.']:
            raise ValueError('Select explicit repository-relative paths')

    def git(*args):
        return subprocess.check_output(['git', '-c', 'core.hooksPath=/dev/null', '-C', str(repository), *args], stderr=subprocess.PIPE)
    commit = git('cat-file', 'commit', revision)
    if hashlib.sha1(b'commit ' + str(len(commit)).encode() + b'\0' + commit).hexdigest() != revision:
        raise ValueError('Git commit bytes differ from selected object ID')
    entries = {}
    for record in git('ls-tree', '-rz', '--full-tree', revision, '--', *paths).split(b'\0'):
        if not record:
            continue
        info, raw_name = record.split(b'\t', 1)
        mode, kind, oid = info.decode().split()
        name = raw_name.decode()
        if PurePosixPath(name).is_absolute() or any(part in ['..', '.git'] for part in PurePosixPath(name).parts):
            raise ValueError('Unsafe source tree path')
        if kind != 'blob' or mode not in ['100644', '100755', '120000']:
            raise ValueError('Gitlinks or unsupported source objects require a separate locked consumer')
        entries[name] = (mode, oid)
    if not entries or any(not any(name == path or name.startswith(path.rstrip('/') + '/') for name in entries) for path in paths):
        raise ValueError('A selected source path is absent from the locked tree')
    if not verify_existing:
        output.mkdir(parents=True, mode=0o700, exist_ok=False)
        # Read blobs directly, bypassing archive export-ignore/export-subst,
        # checkout filters and source worktree attributes. Create symlinks last.
        for name, (mode, oid) in sorted(entries.items(), key=lambda entry: entry[1][0] == '120000'):
            data = git('cat-file', 'blob', oid)
            if blob_id(data) != oid:
                raise ValueError('Source blob object failed its Git digest')
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if mode == '120000':
                link = data.decode()
                if not (target.parent / link).resolve().is_relative_to(output.resolve()):
                    raise ValueError('Source symlink escapes staged root')
                target.symlink_to(link)
            else:
                with target.open('xb') as destination:
                    destination.write(data)
                target.chmod(0o700 if mode == '100755' else 0o600)
    if output.is_symlink() or not output.is_dir():
        raise ValueError('Staged source root must be a real directory')
    actual = {str(p.relative_to(output)) for p in output.rglob('*') if p.is_file() or p.is_symlink()}
    if actual != set(entries):
        raise ValueError('Staged file set differs from Git tree; missing or extra files are rejected')
    inventory = []
    root = output.resolve()
    for name, (mode, oid) in sorted(entries.items()):
        target = output / name
        if not target.resolve().is_relative_to(root):
            raise ValueError('Staged path escapes source root')
        if mode == '120000':
            if not target.is_symlink():
                raise ValueError('Expected source symlink')
            data = os.readlink(target).encode()
        else:
            if target.is_symlink() or not target.is_file():
                raise ValueError('Expected source regular file')
            data = target.read_bytes()
            if not verify_existing:
                target.chmod(0o700 if mode == '100755' else 0o600)
            if bool(target.stat().st_mode & 0o111) != (mode == '100755'):
                raise ValueError('Staged executable mode differs from Git tree')
        if blob_id(data) != oid:
            raise ValueError('Staged source differs from locked Git blob: ' + name)
        inventory.append({'path': name, 'git_mode': mode, 'git_blob': oid,
                          'sha256': hashlib.sha256(data).hexdigest()})
    return {'purpose': purpose, 'revision': revision, 'lock_sha256': hashlib.sha256(lock_bytes).hexdigest(),
            'selected_paths': paths, 'staged_source_path': str(output.resolve()), 'files': inventory,
            'verified_against_pinned_git_objects': True, 'source_worktree_read': False,
            'network_fetch': False, 'upstream_source_executed': False,
            'transitive_dependency_closure_verified': False, 'deployment_accepted': False,
            'stager_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'repository', 'output', 'report']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--purpose', required=True)
    p.add_argument('--path', action='append', required=True)
    p.add_argument('--verify-existing', action='store_true')
    a = p.parse_args()
    result = stage(a.lock, a.purpose, a.repository, a.path, a.output, a.verify_existing)
    a.report.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({'files_verified': len(result['files']), 'revision': result['revision'],
                      'upstream_source_executed': False, 'deployment_accepted': False}))


if __name__ == '__main__':
    main()
