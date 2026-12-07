#!/usr/bin/env python3
"""Quick CI regression checks against the files staged for commit."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

start = time.monotonic()
root = Path(subprocess.check_output(['git', 'rev-parse', '--show-toplevel'], text=True).strip())
with tempfile.TemporaryDirectory(prefix='sandbox-kit-precommit-') as folder:
    tree = Path(folder)
    subprocess.run(['git', 'checkout-index', '--all', '--prefix=' + str(tree) + '/'], cwd=root, check=True, stdout=subprocess.DEVNULL)
    fixture = tree / 'tests/fixtures/synthetic-kit-config.json'
    config = tree / 'sandbox-kit.config.json'
    config.unlink(missing_ok=True)  # Do not follow a staged symlink outside the temporary checkout.
    shutil.copyfile(fixture, config)
    for name in ('test_profile_external_inputs.py', 'test_profile_mosip_inputs.py'):
        source = (tree / 'tests/needs_cache' / name).read_text()
        if "(tree / 'sandbox-kit.config.json').write_bytes((KIT / 'sandbox-kit.config.json').read_bytes())" not in source:
            sys.exit('CI check: comparison tests must use the same configuration in both trees: ' + name)
    subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', '-p', 'test_credential_handoff_audit.py'], cwd=tree, check=True)
    terraform = shutil.which('terraform')
    if not terraform:
        sys.exit('CI check: Terraform is required for the fast pre-commit test')
    module = tree / 'terraform/modules/kit-environments'
    subprocess.run([terraform, 'init', '-backend=false', '-input=false', '-lockfile=readonly', '-no-color'], cwd=module, check=True, stdout=subprocess.DEVNULL, timeout=8)
    subprocess.run([terraform, 'test', '-no-color'], cwd=module, check=True, stdout=subprocess.DEVNULL, timeout=8)
print('Public CI pre-commit checks passed in %.2fs' % (time.monotonic() - start))
