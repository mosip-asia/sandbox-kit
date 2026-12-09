"""A run that is not at the head of the branch never changes shared infrastructure, and the check fails closed."""
import io
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import branch_head

REPO, BRANCH = 'owner/kit', 'main'
CONFIG = {'github': {'repository': REPO, 'branch': BRANCH}}
OLD, NEW = 'a' * 40, 'b' * 40
ENV = {'GITHUB_REPOSITORY': REPO, 'GITHUB_REF': 'refs/heads/main', 'GITHUB_SHA': NEW}


def gh(sha='', code=0):
    return mock.Mock(side_effect=lambda argv, **kw: mock.Mock(returncode=code, stdout=sha + '\n', stderr='denied'))


class Check(unittest.TestCase):
    def refused(self, environ, run):
        with self.assertRaises(branch_head.Refused) as caught:
            branch_head.check(environ, CONFIG, run)
        return caught.exception.code

    def test_the_head_commit_passes_and_asks_github_for_exactly_that_branch(self):
        run = gh(NEW)
        branch_head.check(ENV, CONFIG, run)
        self.assertEqual(run.call_args[0][0][:3], ['gh', 'api', 'repos/owner/kit/git/ref/heads/main'])

    def test_an_older_commit_is_refused_so_it_cannot_put_older_content_back(self):
        self.assertEqual(self.refused(ENV, gh(OLD)), 'not_branch_head')
        self.assertEqual(self.refused(dict(ENV, GITHUB_SHA=OLD), gh(NEW)), 'not_branch_head')

    def test_an_unreadable_or_malformed_answer_refuses_never_passes(self):
        for run in (gh('', code=1), gh(''), gh('not-a-sha'), gh(NEW[:39]), gh(NEW, code=1)):
            self.assertEqual(self.refused(ENV, run), 'head_unreadable')

    def test_a_hung_or_missing_gh_refuses_with_the_fixed_reason(self):
        for failure in (subprocess.TimeoutExpired('gh', 60), FileNotFoundError('gh')):
            self.assertEqual(self.refused(ENV, mock.Mock(side_effect=failure)), 'head_unreadable')

    def test_another_repository_branch_or_a_missing_commit_refuses_before_asking_github(self):
        run = gh(NEW)
        for environ in (dict(ENV, GITHUB_REPOSITORY='other/kit'), dict(ENV, GITHUB_REF='refs/heads/dev'), dict(ENV, GITHUB_SHA=''), dict(ENV, GITHUB_SHA='abc')):
            self.assertEqual(self.refused(environ, run), 'scope')
        run.assert_not_called()


class Command(unittest.TestCase):
    def run_main(self, argv, sha):
        with mock.patch.dict(os.environ, ENV, clear=False), mock.patch.object(branch_head, 'head_of', return_value=sha), \
                mock.patch('kit_environments.load', return_value=CONFIG), mock.patch('os.execvp') as execute, mock.patch('sys.stdout', io.StringIO()) as printed:
            code = branch_head.main(argv)
        return code, printed.getvalue(), execute

    def test_the_command_runs_only_when_the_run_is_at_the_head(self):
        code, _, execute = self.run_main(['--', 'echo', 'go'], NEW)
        execute.assert_called_once_with('echo', ['echo', 'go'])
        code, printed, execute = self.run_main(['--', 'echo', 'go'], OLD)
        self.assertEqual(code, 1)
        execute.assert_not_called()
        self.assertIn('::error title=not_branch_head::', printed)
        self.assertIn('Dispatch the workflow again', printed)

    def test_without_a_command_it_only_checks_and_extra_arguments_are_refused(self):
        self.assertEqual(self.run_main([], NEW)[0], 0)
        self.assertEqual(self.run_main([], OLD)[0], 1)
        self.assertEqual(self.run_main(['--now'], NEW)[0], 2)


if __name__ == '__main__':
    unittest.main()
