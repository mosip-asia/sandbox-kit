"""No fork-specific value from sandbox-kit.config.json appears in code, Terraform or workflows.

The literals are derived from the checked-in config, so the check protects whatever a fork configures:
its account, region, AWS profile, state bucket, DNS suffix, repository, AMI and environment ids. Anything
that must stay (product naming constants, detector patterns, the config defaults themselves) is listed in
tests/config_literal_allowlist.json with a path and a reason. Each entry must still match a real line.
"""
import ast
import json
from pathlib import Path
import re
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import kit_environments as ke

ALLOWLIST = KIT / 'tests/config_literal_allowlist.json'
PYTHON, LINES = {'.py'}, {'.sh', '.tf', '.tftpl', '.yml'}
SKIP_PARTS = {'upstream', '.terraform', '__pycache__'}


def literals(config):
    """The values a fork configures, which no implementation file may repeat."""
    suffix = config['dns']['dns_suffix']
    values = {config['aws']['account_id'], config['aws']['region'], config['aws']['profile'], config['aws']['state_bucket'],
              suffix, config['github']['repository'], config['github']['repository'].split('/')[0], config['shared_base']['id']}
    if isinstance(config.get('compute'), dict):
        values.add(config['compute']['ami_id'])
    values.update(config['environments'])
    return {value for value in values if value}


def files():
    for folder, suffixes in (('scripts', PYTHON | LINES), ('terraform', LINES), ('.github/workflows', LINES)):
        for path in sorted((KIT / folder).rglob('*')):
            if (path.is_file() and path.suffix in suffixes and not SKIP_PARTS & set(path.relative_to(KIT).parts)):
                yield path


def python_strings(source):
    """String constants outside docstrings, with constant concatenations folded, as (line, text)."""
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                docstrings.add(id(first.value))

    def fold(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = fold(node.left), fold(node.right)
            return left + right if left is not None and right is not None else None
        return None

    seen = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.BinOp) and fold(node) is not None:
            yield node.lineno, fold(node)
            for child in ast.walk(node):
                seen.add(id(child))
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings and id(node) not in seen:
            yield node.lineno, node.value


def candidate_lines(path):
    text = path.read_text()
    if path.suffix in PYTHON:
        for number, value in python_strings(text):
            yield number, value
    else:
        for number, line in enumerate(text.splitlines(), 1):
            if not line.lstrip().startswith(('#', '//')):
                yield number, line


def findings(values, allowlist):
    """(path, line, text) for every configured value found outside an allowlisted line, plus the entries that matched."""
    found, used = [], set()
    for path in files():
        relative = str(path.relative_to(KIT))
        for number, text in candidate_lines(path):
            if not any(value in text for value in values):
                continue
            entry = next((i for i, row in enumerate(allowlist)
                          if (row['path'] == relative or (row['path'].endswith('/') and relative.startswith(row['path']))) and row['contains'] in text), None)
            if entry is None:
                found.append((relative, number, text.strip()[:110]))
            else:
                used.add(entry)
    return found, used


class NoForkLiterals(unittest.TestCase):
    def setUp(self):
        self.allowlist = json.loads(ALLOWLIST.read_text())['exceptions']

    def test_no_configured_value_appears_outside_the_allowlist(self):
        found, _ = findings(literals(ke.load()), self.allowlist)
        self.assertEqual(found, [], 'Move these values to sandbox-kit.config.json or add a reviewed exception with a reason')

    def test_every_exception_has_a_reason_and_still_matches_a_line(self):
        candidates = list(files())
        for index, row in enumerate(self.allowlist):
            with self.subTest(path=row['path'], contains=row['contains']):
                self.assertTrue(row.get('reason', '').strip(), 'an exception needs a reason')
                matching = [p for p in candidates if str(p.relative_to(KIT)) == row['path'] or (row['path'].endswith('/') and str(p.relative_to(KIT)).startswith(row['path']))]
                self.assertTrue(any(row['contains'] in text for p in matching for _, text in candidate_lines(p)), 'stale exception: it no longer matches any source line')

    def test_literals_follow_the_configuration(self):
        config = ke.load()
        config['aws'].update(account_id='111122223333', region='eu-west-1', profile='forkprofile')
        config['network']['availability_zones'] = ['eu-west-1a', 'eu-west-1b']
        config['dns'].pop('hosted_zone_id', None)  # a fork has its own zone
        for environment in config['environments'].values():
            environment.pop('dns_records', None)
        config['dns'] = {'dns_suffix': 'labs.example.invalid'}
        reference = next(env for env in config['environments'].values() if env['profile'] == 'rdi-reference')
        config['environments'] = {'fork-ref': reference}
        values = literals(config)
        self.assertTrue({'111122223333', 'eu-west-1', 'forkprofile', 'labs.example.invalid', 'fork-ref'} <= values)
        self.assertFalse({'999900001111', 'ap-south-1', 'sandboxkit'} & values - {config['shared_base']['id']})

    def test_python_scan_ignores_docstrings_and_comments_but_folds_concatenations(self):
        sample = '"""mentions 999900001111"""\n# 999900001111\nx = "9999" + "00001111"\ndef f():\n    """999900001111"""\n    return "ok"\n'
        self.assertEqual(sorted(text for _, text in python_strings(sample)), ['999900001111', 'ok'])  # no docstrings, no comments


if __name__ == '__main__':
    unittest.main()
