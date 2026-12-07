#!/usr/bin/env python3
"""Validate each pushed revision in an isolated clone; never inspect runtime inputs."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def pushed_shas(lines):
    result = []
    for line in lines:
        fields = line.split()
        if len(fields) != 4:
            raise ValueError('Malformed pre-push input')
        sha = fields[1]
        if set(sha) == {'0'}:
            continue
        if len(sha) not in (40, 64) or any(c not in '0123456789abcdef' for c in sha):
            raise ValueError('Invalid pushed object ID')
        if sha not in result:
            result.append(sha)
    return result


def clone_revision(root, checkout, sha, env):
    subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', 'clone', '--no-hardlinks',
                    '--no-checkout', str(root), str(checkout)], check=True, env=env)
    # Fetch the exact object as well, including a pushed SHA unreachable from any ref.
    subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', 'fetch', '--no-tags', str(root), sha],
                   cwd=checkout, check=True, env=env)
    subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', 'checkout', '--detach', sha],
                   cwd=checkout, check=True, env=env)


def main():
    shas = pushed_shas(sys.stdin)
    if not shas:
        return 0
    root = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())
    git_dir = Path(subprocess.check_output(['git', 'rev-parse', '--absolute-git-dir'], text=True).strip())
    if subprocess.check_output(['git', 'rev-parse', '--is-shallow-repository'], text=True).strip() != 'false':
        raise RuntimeError('Pre-push requires full Git history; unshallow this repository first.')
    home = Path(__file__).resolve().parent
    env = os.environ.copy()
    # A Git hook can export source-repository paths. Do not let them redirect clone checks.
    for name in subprocess.check_output(['git', 'rev-parse', '--local-env-vars'], text=True).splitlines():
        env.pop(name, None)
    for name in list(env):
        if name.startswith(('TF_CLI_ARGS', 'TF_VAR_', 'GITLEAKS_CONFIG')):
            env.pop(name)
    env['PATH'] = str(git_dir / 'public-ci/bin') + os.pathsep + env.get('PATH', '')
    for sha in shas:
        print('Pre-push: checking committed revision ' + sha, flush=True)
        with tempfile.TemporaryDirectory(prefix='sandbox-kit-prepush-') as folder:
            checkout = Path(folder) / 'checkout'
            clone_revision(root, checkout, sha, env)
            # Prefer the pushed revision's shared definitions. Older revisions use the installed copy.
            runner = checkout / 'scripts/implementation/public_ci_checks.py'
            if not runner.is_file():
                runner = home / 'public_ci_checks.py'
            subprocess.run([sys.executable, str(runner), '--root', str(checkout),
                            '--cache', str(git_dir / 'public-ci/cache'), '--revision', sha], check=True, env=env)
    print('Pre-push: all pushed revisions passed.', flush=True)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        print('Push blocked by local CI checks: ' + str(error), file=sys.stderr)
        raise SystemExit(1)
