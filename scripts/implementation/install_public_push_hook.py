#!/usr/bin/env python3
"""Install the local public CI pre-push guard and optionally pinned Gitleaks."""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

from public_ci_checks import install_gitleaks

MARKER = '# sandbox-kit public CI pre-push guard'


def install_hook(root, python, repository_hook_delegator=False):
    git_dir = Path(subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], cwd=root, text=True).strip())
    home = git_dir / 'public-ci'
    hook = git_dir / 'hooks/pre-push'
    if hook.exists() and MARKER not in hook.read_text():
        raise RuntimeError('An existing pre-push hook would be replaced; integrate it explicitly first: ' + str(hook))
    configured = subprocess.run(['git', 'config', '--get', 'core.hooksPath'], cwd=root, capture_output=True, text=True).stdout.strip()
    if configured:
        active = Path(os.path.expanduser(configured))
        if not active.is_absolute():
            active = root / active
        active_hook = active / 'pre-push'
        if active.resolve() != hook.parent.resolve():
            if not repository_hook_delegator or not os.access(active_hook, os.X_OK):
                raise RuntimeError('Custom core.hooksPath: ' + configured +
                                   '. If its executable pre-push forwards to repository hooks, '
                                   're-run with --repository-hook-delegator. Otherwise integrate the guard there explicitly.')
    home.mkdir(parents=True, exist_ok=True)
    for name in ('public_pre_push.py', 'public_ci_checks.py'):
        shutil.copyfile(root / 'scripts/implementation' / name, home / name)
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text('#!/bin/sh\n' + MARKER + '\nexec ' + shlex.quote(str(python)) + ' ' +
                    shlex.quote(str(home / 'public_pre_push.py')) + ' "$@"\n')
    hook.chmod(0o755)
    print('Installed ' + str(hook))
    return home


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--install-gitleaks', action='store_true')
    parser.add_argument('--repository-hook-delegator', action='store_true',
                        help='Confirm that the configured hooksPath forwards pre-push to .git/hooks/pre-push.')
    args = parser.parse_args()
    if sys.version_info < (3, 10):
        raise RuntimeError('Use Python 3.10 or newer to install this hook.')
    root = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())
    home = install_hook(root, Path(sys.executable).resolve(), args.repository_hook_delegator)
    if args.install_gitleaks:
        install_gitleaks(home / 'bin')
    print('Pushes now require the full checks. Re-run this installer after updating the hook scripts.')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, StopIteration, subprocess.CalledProcessError) as error:
        print('Hook installation failed: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
