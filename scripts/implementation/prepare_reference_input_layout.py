#!/usr/bin/env python3
"""Prepare protected directories and a values-free missing-input handoff.

Creates no credentials, certificates, authorization records or placeholder input
files. Existing input bytes and permissions are never changed. No cloud calls.
"""
import argparse
import json
import os
from pathlib import Path
from build_reference_preapply_manifest import REQUIRED, RUNTIME_HANDOFFS, inspect_inputs


def prepare(root):
    root = Path(root).absolute()
    if any(p.is_symlink() for p in (root, *root.parents)):
        raise ValueError('Canonical input root required')
    if not root.parent.is_dir() or root.parent.stat().st_mode & 0o077:
        raise ValueError('Existing protected parent directory required')
    root.mkdir(mode=0o700, exist_ok=True)
    if not root.is_dir() or root.stat().st_mode & 0o077:
        raise ValueError('Input root must be an owner-only directory')
    for name in sorted(set(str(Path(p).parent) for p in [*REQUIRED.values(), *RUNTIME_HANDOFFS.values()])):
        directory = root / name
        if directory.is_symlink(): raise ValueError('Input subdirectory cannot be a symlink')
        directory.mkdir(mode=0o700, exist_ok=True)
        if not directory.is_dir() or directory.stat().st_mode & 0o077:
            raise ValueError('Existing input directory is not protected')
    rows=inspect_inputs(root)
    return {'schema_version':1, 'protected_root':str(root), 'required_inputs':rows,
            'runtime_handoffs_expected_after_hosts':list(RUNTIME_HANDOFFS),
            'ready_count':sum(r['status']=='present_protected' for r in rows),
            'required_count':len(rows), 'credentials_generated':False,
            'input_files_written':False,'cloud_calls_performed':False,'apply_authorized':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protected-root',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(prepare(args.protected_root),indent=2))


if __name__=='__main__':main()
