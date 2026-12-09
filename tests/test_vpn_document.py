"""The SandboxKit-VpnPeers document is checked against this commit before a peer is registered, and a matching version is made the default."""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import review_shared_access as reviewer
import vpn_document as vd

OLD_PROGRAM = (KIT / 'scripts/operations/vpn_gateway_peers.py').read_text().replace('MAX_HOURS = 2160', 'MAX_HOURS = 168')


def stored(content):
    """What AWS keeps: the document text, its version's hash, which is the SHA-256 of that text."""
    text = json.dumps(content, sort_keys=True, separators=(',', ':'))
    return {'text': text, 'hash': hashlib.sha256(text.encode()).hexdigest()}


class FakeSsm:
    """describe-document, get-document, list-document-versions and update-document-default-version of one document."""
    def __init__(self, *versions, default=None):
        self.versions = {str(n + 1): stored(content) for n, content in enumerate(versions)}
        self.default = str(default or len(versions))
        self.calls = []
        self.fail = None
        self.hash_lie = False

    def __call__(self, service, command, *arguments):
        self.calls.append((command,) + arguments)
        if self.fail == command:
            raise RuntimeError('AccessDenied')
        options = dict(zip(arguments[::2], arguments[1::2]))
        assert service == 'ssm' and options['--name'] == vd.NAME if '--name' in options else True
        version = options.get('--document-version')
        number = self.default if version == '$DEFAULT' else version
        if command == 'describe-document':
            return {'Document': {'DocumentVersion': number, 'Hash': ('0' * 64) if self.hash_lie else self.versions[number]['hash'], 'HashType': 'Sha256'}}
        if command == 'get-document':
            if number not in self.versions:
                raise RuntimeError('InvalidDocumentVersion')
            return {'DocumentVersion': number, 'Content': self.versions[number]['text']}
        if command == 'list-document-versions':
            return {'DocumentVersions': [{'DocumentVersion': n, 'IsDefaultVersion': n == self.default} for n in sorted(self.versions)]}
        if command == 'update-document-default-version':
            assert number in self.versions
            self.default = number
            return {'Description': {'DefaultVersion': number}}
        raise AssertionError(command)


CURRENT, STALE = vd.expected_content(), vd.expected_content(OLD_PROGRAM)


class Expected(unittest.TestCase):
    def test_the_expected_document_is_what_the_shared_access_reviewer_accepts_and_terraform_builds(self):
        program = vd.PROGRAM.read_text()
        document = {'name': vd.NAME, 'document_type': 'Command', 'content': json.dumps(vd.expected_content())}
        self.assertIsNone(reviewer.vpn_document_problem(document, program))
        self.assertIsNotNone(reviewer.vpn_document_problem(dict(document, content=json.dumps(vd.expected_content(program + '# x'))), program))
        terraform = (KIT / 'terraform/modules/shared-access/vpn-peers.tf').read_text()
        for literal in (vd.DESCRIPTION, 'schemaVersion = "2.2"', 'type = "String"', 'allowedPattern = "^[A-Za-z0-9+/=]+$"', 'maxChars = 4000', 'description = "Base64 JSON request"',
                        'action = "aws:runShellScript"', 'name = "vpnPeers"', "KIT_VPN_PROGRAM'", 'split("\\n", file('):
            self.assertIn(literal, re.sub(r'[ ]{2,}', ' ', terraform))
        parameter = vd.expected_content()['parameters']['Request']
        self.assertEqual((parameter['allowedPattern'], parameter['maxChars']), ('^[A-Za-z0-9+/=]+$', 4000))

    def test_the_old_and_the_current_program_give_different_documents(self):
        self.assertNotEqual(CURRENT, STALE)
        self.assertIn('MAX_HOURS = 2160', '\n'.join(CURRENT['mainSteps'][0]['inputs']['runCommand']))


class Inspect(unittest.TestCase):
    def test_the_default_version_is_read_with_its_number_hash_and_content(self):
        live = vd.inspect(FakeSsm(STALE, CURRENT, default=1))
        self.assertEqual((live['version'], live['content']), ('1', STALE))
        self.assertEqual(live['hash'], stored(STALE)['hash'])

    def test_a_hash_that_does_not_describe_the_content_or_a_failed_read_is_unreadable_never_current(self):
        lying = FakeSsm(CURRENT)
        lying.hash_lie = True
        for ssm in (lying, self.failing('describe-document'), self.failing('get-document')):
            with self.assertRaises(vd.Stale) as caught:
                vd.inspect(ssm)
            self.assertEqual(caught.exception.code, 'document_unreadable')

    @staticmethod
    def failing(command):
        ssm = FakeSsm(CURRENT)
        ssm.fail = command
        return ssm


class Verify(unittest.TestCase):
    def test_only_a_default_that_equals_this_commit_gives_a_pin(self):
        ssm = FakeSsm(STALE, CURRENT, default=2)
        self.assertEqual(vd.verify(ssm), {'version': '2', 'hash': stored(CURRENT)['hash']})

    def test_a_stale_default_is_stale_even_when_the_latest_version_is_right(self):
        ssm = FakeSsm(STALE, CURRENT, default=1)                  # a partly applied update: LATEST is current, DEFAULT is not
        with self.assertRaises(vd.Stale) as caught:
            vd.verify(ssm)
        self.assertEqual(caught.exception.code, 'shared_base_stale')
        self.assertNotIn('MAX_HOURS', str(caught.exception) + caught.exception.detail)       # nothing of the program in a message

    def test_a_missing_or_unreadable_document_never_passes(self):
        ssm = FakeSsm(CURRENT)
        ssm.fail = 'describe-document'
        with self.assertRaises(vd.Stale) as caught:
            vd.verify(ssm)
        self.assertEqual(caught.exception.code, 'document_unreadable')


class Ensure(unittest.TestCase):
    def test_a_current_default_is_left_alone(self):
        ssm = FakeSsm(CURRENT)
        self.assertEqual(vd.ensure(ssm), {'version': '1', 'hash': stored(CURRENT)['hash'], 'promoted': False})
        self.assertNotIn('update-document-default-version', [call[0] for call in ssm.calls])

    def test_a_matching_version_that_is_not_the_default_is_promoted_and_then_verified(self):
        ssm = FakeSsm(STALE, CURRENT, default=1)
        got = vd.ensure(ssm)
        self.assertEqual((got['version'], got['promoted'], ssm.default), ('2', True, '2'))

    def test_without_a_matching_version_it_fails_and_creates_nothing(self):
        ssm = FakeSsm(STALE)
        with self.assertRaises(vd.Stale) as caught:
            vd.ensure(ssm)
        self.assertEqual(caught.exception.code, 'shared_base_stale')
        self.assertEqual(sorted(ssm.versions), ['1'])
        self.assertNotIn('update-document-default-version', [call[0] for call in ssm.calls])

    def test_an_unreadable_document_is_not_confused_with_a_stale_one(self):
        ssm = FakeSsm(CURRENT)
        ssm.fail = 'get-document'
        with self.assertRaises(vd.Stale) as caught:
            vd.ensure(ssm)
        self.assertEqual(caught.exception.code, 'document_unreadable')

    def test_the_newest_matching_version_is_chosen(self):
        ssm = FakeSsm(CURRENT, STALE, CURRENT, STALE, default=4)
        self.assertEqual(vd.ensure(ssm)['version'], '3')


class Command(unittest.TestCase):
    def run_main(self, ssm, mode='ensure'):
        directory = tempfile.mkdtemp()
        output = str(Path(directory, 'out'))
        with mock.patch.dict(os.environ, {'GITHUB_OUTPUT': output}), mock.patch('vpn_access.aws_cli', return_value=ssm), \
                mock.patch('sys.stdout', io.StringIO()) as printed:
            code = vd.main([mode, '--region', 'ap-south-1'])
        return code, printed.getvalue(), Path(output).read_text() if Path(output).exists() else ''

    def test_the_job_outputs_are_the_verified_version_and_hash_only(self):
        code, printed, outputs = self.run_main(FakeSsm(STALE, CURRENT, default=1))
        self.assertEqual(code, 0)
        self.assertEqual(outputs, 'version=2\nhash=%s\n' % stored(CURRENT)['hash'])
        self.assertIn('promoted', printed)

    def test_check_never_fails_and_says_only_whether_the_default_is_already_current(self):
        code, printed, outputs = self.run_main(FakeSsm(CURRENT), mode='check')
        self.assertEqual((code, outputs), (0, 'current=true\nversion=1\nhash=%s\n' % stored(CURRENT)['hash']))
        for ssm in (FakeSsm(STALE), FakeSsm(STALE, CURRENT, default=1), Inspect.failing('describe-document')):
            code, printed, outputs = self.run_main(ssm, mode='check')
            self.assertEqual((code, outputs), (0, 'current=false\n'))
            self.assertNotIn('::error', printed)
            self.assertNotIn('MAX_HOURS', printed)

    def test_a_stale_document_fails_with_an_instruction_and_no_output(self):
        code, printed, outputs = self.run_main(FakeSsm(STALE), mode='verify')
        self.assertEqual((code, outputs), (1, ''))
        self.assertIn('::error title=shared_base_stale::', printed)
        self.assertIn('run Deploy', printed)
        self.assertNotIn('MAX_HOURS', printed)


if __name__ == '__main__':
    unittest.main()
