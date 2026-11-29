#!/usr/bin/env python3
"""Run offline unit tests in a temporary copy with synthetic configuration."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def prepare(source, destination):
    """Copy the checkout without private inputs and replace config only in the copy."""
    source, destination = Path(source), Path(destination)
    shutil.copytree(source, destination, symlinks=True,
                    ignore=shutil.ignore_patterns('private', '.terraform', '__pycache__', '.venv', '.DS_Store'))
    config = destination / 'sandbox-kit.config.json'
    if config.exists() or config.is_symlink():
        config.unlink()  # Never follow a copied symlink back to the operator's live config.
    shutil.copyfile(destination / 'tests/fixtures/synthetic-kit-config.json', config)
    return destination


def main():
    with tempfile.TemporaryDirectory(prefix='sandbox-kit-tests-') as directory:
        checkout = prepare(ROOT, Path(directory) / 'checkout')
        return subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests', *sys.argv[1:]], cwd=checkout).returncode


if __name__ == '__main__':
    raise SystemExit(main())
