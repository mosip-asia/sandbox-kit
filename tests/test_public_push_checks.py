"""Contract tests for the push gate: revision selection, isolation, and skip rules."""
import hashlib
import importlib.util
import io
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, KIT / 'scripts/implementation' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


checks = load('public_ci_checks')
hook = load('public_pre_push')
with patch.dict(sys.modules, {'public_ci_checks': checks}):
    installer = load('install_public_push_hook')


class PublicPushChecks(unittest.TestCase):
    def test_each_pushed_sha_once_and_deletions_skipped(self):
        a, b, zero = 'a' * 40, 'b' * 40, '0' * 40
        self.assertEqual(hook.pushed_shas([
            'refs/heads/main %s refs/heads/main %s' % (a, b),
            'refs/heads/other %s refs/heads/other %s' % (b, a),
            'refs/tags/copy %s refs/tags/copy %s' % (a, zero),
            '(delete) %s refs/heads/gone %s' % (zero, a)]), [a, b])

    def test_malformed_hook_input_fails_closed(self):
        for line in ('bad', 'a not-a-sha b c'):
            with self.assertRaises(ValueError):
                hook.pushed_shas([line])

    def test_hook_checks_exact_sha_and_propagates_failure(self):
        sha = 'a' * 40
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            replies = [str(root), str(root / '.git'), 'false', 'GIT_DIR\nGIT_WORK_TREE']
            calls = []

            def execute(command, **kwargs):
                calls.append((command, kwargs))
                if 'clone' in command:
                    Path(command[-1]).mkdir()
                if '--root' in command:
                    self.assertEqual(kwargs['env'].get('GIT_DIR'), None)
                    self.assertNotIn('TF_CLI_ARGS_test', kwargs['env'])
                    self.assertNotIn('GITLEAKS_CONFIG', kwargs['env'])
                    raise subprocess.CalledProcessError(1, command)
                return subprocess.CompletedProcess(command, 0)

            with patch('sys.stdin', io.StringIO('refs/heads/main %s refs/heads/main %s\n' % (sha, '0' * 40))), \
                 patch.dict(os.environ, {'GIT_DIR': 'do-not-use', 'TF_CLI_ARGS_test': '-filter=only-one', 'GITLEAKS_CONFIG': 'other.toml'}), \
                 patch.object(hook.subprocess, 'check_output', side_effect=replies), \
                 patch.object(hook.subprocess, 'run', side_effect=execute):
                with self.assertRaises(subprocess.CalledProcessError):
                    hook.main()
            self.assertIn('--no-hardlinks', calls[0][0])
            self.assertEqual(calls[1][0][-4:], ['fetch', '--no-tags', str(root), sha])
            self.assertEqual(calls[2][0][-3:], ['checkout', '--detach', sha])
            self.assertEqual(calls[3][0][1], str(Path(hook.__file__).parent / 'public_ci_checks.py'))
            self.assertNotEqual(Path(calls[3][0][3]), root)
            self.assertEqual(calls[3][0][-2:], ['--revision', sha])

    def test_private_input_skip_and_package_failure_differ(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            module = root / 'terraform/module'
            module.mkdir(parents=True)
            test = module / 'module.tftest.hcl'
            test.write_text('value = "../../private/generated/file"\n')
            with patch.object(checks, 'terraform_directories', return_value=['terraform/module']):
                with patch.object(checks, 'run') as run:
                    checks.terraform_tests(root)
                    run.assert_not_called()
                test.write_text('value = "../../private/upstream-artifacts/absent.tgz"\n')
                with self.assertRaises(RuntimeError):
                    checks.terraform_tests(root)

    def test_templated_private_reference_uses_existing_prefix(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'module').mkdir()
            (root / 'private/cache').mkdir(parents=True)
            (root / 'module/a.tftest.hcl').write_text('file("../private/cache/${var.name}.tgz")')
            self.assertEqual(checks.missing_inputs(root, 'module'), [])

    def test_config_symlink_cannot_overwrite_operator_file(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'tests/fixtures').mkdir(parents=True)
            (root / 'tests/fixtures/synthetic-kit-config.json').write_text('synthetic')
            real = root / 'operator-config'
            real.write_text('protected')
            (root / 'sandbox-kit.config.json').symlink_to(real)
            with patch.object(checks, 'run'):
                checks.prepare(root)
            self.assertEqual(real.read_text(), 'protected')
            self.assertEqual((root / 'sandbox-kit.config.json').read_text(), 'synthetic')

    def test_a_local_run_without_a_named_checkout_never_replaces_the_configuration(self):
        for group in ('all', 'unit', 'terraform'):
            with self.subTest(group=group), patch.dict(os.environ), patch.object(checks, 'require_tools'), \
                 patch.object(checks, 'prepare') as prepare, patch.object(checks, 'run') as execute:
                os.environ.pop('GITHUB_ACTIONS', None)
                with self.assertRaisesRegex(RuntimeError, 'throwaway clone with --root'):
                    checks.main(['--group', group])
                prepare.assert_not_called()
                execute.assert_not_called()

    def test_ci_and_the_secret_scan_still_use_the_current_directory(self):
        for environment, group in (({'GITHUB_ACTIONS': 'true'}, 'unit'), ({}, 'secrets')):
            with self.subTest(group=group), patch.dict(os.environ), patch.object(checks, 'require_tools') as tools, \
                 patch.object(checks, 'prepare'), patch.object(checks, 'run'), patch('sys.stdout', new_callable=io.StringIO):
                os.environ.pop('GITHUB_ACTIONS', None)
                os.environ.update(environment)
                self.assertEqual(checks.main(['--group', group]), 0)
                self.assertEqual(tools.call_args.args[0], Path.cwd().resolve())

    def test_terraform_failure_blocks_checks(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(checks, 'terraform_directories', return_value=['module']), \
                 patch.object(checks, 'missing_inputs', return_value=[]), \
                 patch.object(checks, 'run', side_effect=subprocess.CalledProcessError(1, ['terraform'])):
                with self.assertRaises(RuntimeError):
                    checks.terraform_tests(Path(folder))

    def test_unit_fixtures_ignore_host_git_hooks_without_changing_parent(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true', 'GITHUB_STEP_SUMMARY': '/run/summary', 'GIT_CONFIG_GLOBAL': '/host/config'}), \
             patch.object(checks, 'require_tools'), patch.object(checks, 'prepare'), \
             patch.object(checks, 'run') as execute:
            checks.main(['--root', str(KIT), '--group', 'unit'])
            env = execute.call_args.kwargs['env']
            self.assertNotIn('GITHUB_ACTIONS', env)
            self.assertNotIn('GITHUB_STEP_SUMMARY', env)
            self.assertEqual(env['GIT_CONFIG_GLOBAL'], os.devnull)
            self.assertEqual(env['GIT_CONFIG_NOSYSTEM'], '1')
            self.assertEqual(os.environ['GIT_CONFIG_GLOBAL'], '/host/config')

    def test_wrong_tool_version_and_shallow_history_are_rejected(self):
        for version, shallow in (('8.99.0', 'false'), ('8.21.2', 'true')):
            replies = [subprocess.CompletedProcess([], 0, version), subprocess.CompletedProcess([], 0, shallow)]
            with patch.object(checks, 'run', side_effect=replies):
                with self.assertRaises(RuntimeError):
                    checks.require_tools(KIT, 'secrets')


    def test_ci_annotations_and_local_messages(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}), patch('sys.stdout', new_callable=io.StringIO) as output:
            checks.report('warning', 'module reads 2 absent inputs', 'Terraform tests not run')
            checks.report('error', 'bad%input\nsecond line')
        self.assertIn('::warning title=Terraform tests not run::module reads 2 absent inputs', output.getvalue())
        self.assertIn('::error::bad%25input%0Asecond line', output.getvalue())
        with patch.dict(os.environ, {}, clear=True), patch('sys.stdout', new_callable=io.StringIO) as output:
            checks.report('warning', 'missing input', 'Terraform tests not run')
        self.assertEqual(output.getvalue(), 'WARNING: Terraform tests not run: missing input\n')

    def test_terraform_failure_emits_ci_error_annotation(self):
        with patch.dict(os.environ, {'GITHUB_ACTIONS': 'true'}), \
             patch.object(checks, 'terraform_directories', return_value=['module']), \
             patch.object(checks, 'missing_inputs', return_value=[]), \
             patch.object(checks, 'run', side_effect=subprocess.CalledProcessError(1, ['terraform'])), \
             patch('sys.stdout', new_callable=io.StringIO) as output:
            with self.assertRaises(RuntimeError):
                checks.terraform_tests(KIT)
        self.assertIn('::error::terraform test failed in module', output.getvalue())

    def test_install_gitleaks_cli_exits_without_running_checks(self):
        with patch.object(checks, 'install_gitleaks') as install, patch.object(checks, 'require_tools') as require:
            self.assertEqual(checks.main(['--install-gitleaks', '/tmp/public-check-tools']), 0)
        install.assert_called_once_with(Path('/tmp/public-check-tools'))
        require.assert_not_called()

    def test_custom_hook_path_requires_explicit_delegation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scripts = root / 'scripts/implementation'
            scripts.mkdir(parents=True)
            for name in ('public_pre_push.py', 'public_ci_checks.py'):
                (scripts / name).write_text('# fixture')
            git_dir = root / '.git'
            git_dir.mkdir()
            active = root / 'custom-hooks'
            active.mkdir()
            forwarding = active / 'pre-push'
            forwarding.write_text('#!/bin/sh\n# arbitrary delegator implementation\n')
            forwarding.chmod(0o755)
            with patch.object(installer.subprocess, 'check_output', return_value=str(git_dir)), \
                 patch.object(installer.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, str(active))):
                with self.assertRaisesRegex(RuntimeError, 'repository-hook-delegator'):
                    installer.install_hook(root, Path(sys.executable))
                installer.install_hook(root, Path(sys.executable), repository_hook_delegator=True)
            self.assertTrue((git_dir / 'hooks/pre-push').is_file())
            self.assertIn('arbitrary delegator implementation', forwarding.read_text())


class GitHistoryIsolation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='push-history-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / 'source'
        self.root.mkdir()
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1',
                        GIT_AUTHOR_NAME='fixture', GIT_AUTHOR_EMAIL='fixture@example.org',
                        GIT_COMMITTER_NAME='fixture', GIT_COMMITTER_EMAIL='fixture@example.org')
        self.git('init', '-q')
        (self.root / 'README').write_text('clean fixture\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'clean fixture')
        self.clean = self.git('rev-parse', 'HEAD')

    def git(self, *args):
        return subprocess.check_output(['git', *args], cwd=self.root, env=self.env, text=True, stderr=subprocess.PIPE).strip()

    def test_unreferenced_pushed_commit_is_checked_out(self):
        (self.root / 'README').write_text('unreferenced fixture\n')
        self.git('commit', '-qam', 'unreferenced fixture')
        sha = self.git('rev-parse', 'HEAD')
        self.git('reset', '--hard', self.clean)
        checkout = Path(self.temp.name) / 'checkout'
        hook.clone_revision(self.root, checkout, sha, self.env)
        self.assertEqual(subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=checkout,
                                                env=self.env, text=True).strip(), sha)

    def test_secret_scan_ignores_unrelated_refs_but_detects_pushed_history(self):
        binary = shutil.which('gitleaks')
        if not binary:
            cached = KIT / '.git/public-ci/bin/gitleaks'
            if cached.is_file():
                binary = str(cached)
        if not binary:
            self.skipTest('pinned Gitleaks is required for history isolation integration test')
        self.git('checkout', '-qb', 'unrelated')
        # A fixed value: Gitleaks skips about 1 in 65 random ones, which made this test fail by chance.
        (self.root / 'credentials.txt').write_text(
            'api_key = "' + hashlib.sha256(b'synthetic finding fixture').hexdigest() + '"\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'synthetic finding fixture')
        finding = self.git('rev-parse', 'HEAD')
        self.git('checkout', '--detach', self.clean)
        self.env['PATH'] = str(Path(binary).parent) + os.pathsep + self.env.get('PATH', '')
        command = [sys.executable, str(KIT / 'scripts/implementation/public_ci_checks.py'),
                   '--root', str(self.root), '--group', 'secrets']
        clean = subprocess.run(command, env=self.env, capture_output=True, text=True)
        self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)
        finding_scan = subprocess.run(command + ['--revision', finding], env=self.env, capture_output=True, text=True)
        self.assertNotEqual(finding_scan.returncode, 0)
        self.assertIn('leaks found', finding_scan.stdout + finding_scan.stderr)


if __name__ == '__main__':
    unittest.main()
