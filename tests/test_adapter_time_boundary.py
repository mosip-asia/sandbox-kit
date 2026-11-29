"""The object time the AWS CLI prints, run through the real adapter into every consumer that reads one, in both profiles.

Chain 45151836190 failed at the RDI MOSIP review because the adapter returns `LastModified` as the CLI's string and the reader treated it as a datetime. Only the reference (RDI)
profile reads an object time: its review runner (`reference_review_runner`, the masterdata window) and the seed-window wait before its MOSIP review. The Hackathon profile's
runners (`platform_review_runner`, `mosip_review_runner`) read no object time; a scan here keeps that true, so a new reader there has to be added to this test.

REAL: ChainStoreAwsCli (its JSON parsing), chain_stage_output, seed_window_wait.main, reference_review_runner.build with its default object_time. SIMULATED: the `aws` process (the
head-object document has every field the CLI prints, with LastModified in each form AWS CLI v1 and v2 print) and the stores behind the review gate."""
import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import chain_store_aws_cli
import seed_window_wait
import test_reference_review_runner as base
from test_reference_review_runner import CONTRACT

WRITTEN = dt.datetime(2026, 11, 23, 8, 0, 12, tzinfo=dt.timezone.utc)
CLI_FORMS = ('2026-11-23T08:00:12+00:00', '2026-11-23T08:00:12Z', 'Mon, 23 Nov 2026 08:00:12 GMT', '2026-11-23T13:30:12+05:30')


def head_object_document(last_modified):
    return {'AcceptRanges': 'bytes', 'LastModified': last_modified, 'ContentLength': 812, 'ETag': '"0123456789abcdef0123456789abcdef"', 'VersionId': 'v1',
            'ContentType': 'application/json', 'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': 'arn:aws:kms:ap-south-1:123456789012:key/abc', 'Metadata': {}}


def cli_store(last_modified, inner=None):
    """A store whose client is the real adapter over a controlled `aws` process that prints what `aws s3api head-object --output json` prints."""
    def run(command, **kwargs):
        assert command[command.index('s3api') + 1] == 'head-object', command
        return subprocess.CompletedProcess(command, 0, json.dumps(head_object_document(last_modified), indent=4).encode(), b'')
    client = chain_store_aws_cli.ChainStoreAwsCli('ap-south-1', run=run)
    if inner is None:
        return types.SimpleNamespace(client=client, bucket='bucket', account_id='123456789012')

    class Wrapped:                                   # the review gate's own store, with its S3 client replaced by the real adapter
        def __getattr__(self, name):
            return getattr(inner, name)
    wrapped = Wrapped()
    wrapped.client, wrapped.bucket, wrapped.account_id = client, 'bucket', '123456789012'
    return wrapped


class SeedWindowConsumer(unittest.TestCase):
    def test_the_wait_receives_the_instant_the_cli_printed_in_every_form(self):
        for form in CLI_FORMS:
            with self.subTest(form=form):
                seen, out = [], io.StringIO()
                with mock.patch('chain_authorization_dispatch.authorization_store', return_value=cli_store(form)), mock.patch('kit_environments.load', return_value={}), \
                        mock.patch.object(seed_window_wait, 'wait', side_effect=lambda written: seen.append(written) or dt.timedelta(0)), contextlib.redirect_stdout(out):
                    seed_window_wait.main(['--environment', 'sandboxkit', '--chain-id', 'chain-1', '--platform-attempt', '1'])
                self.assertEqual(seen, [WRITTEN])


class ReviewConsumer(unittest.TestCase):
    """The review runner's DEFAULT object_time (no override) reads the retained receipt's time through the store's client; the handoff stub asks for it, as the masterdata window does."""
    setUp = base.ReferenceReviewTests.setUp
    applied_before = staticmethod(base.ReferenceReviewTests.applied_before)

    def test_the_default_object_time_reads_every_cli_form_as_the_same_utc_instant(self):
        for form in CLI_FORMS:
            with self.subTest(form=form):
                asked = []
                self.retained, self.handoffs = [], []
                self.applied_before('mosip')

                def handoff(review, bundle, detail, fetch_for, cluster_uid, **options):
                    asked.append(options['object_time']('4001', 'platform-first-initialization.json'))
                    return review
                from test_chain_gate import Chain, Owner, Store
                from test_reference_review_runner import Secrets, CAPTCHA, TLS, FakeBuilders
                import reference_review_runner as runner
                store = cli_store(form, Store(self.record))
                result = runner.build(self.env, 'chain-1', 'mosip', {'hosts': 1, 'capacity': 1, 'rancher': 1, 'platform': 1}, 'c' * 64, masterdata_contract=CONTRACT,
                                      actions=self.actions, now=self.now_value(), config=self.config, store=store, state_factory=Chain, ownership=Owner(), secret_factory=Secrets,
                                      captcha=CAPTCHA, tls_reader=lambda: TLS, cache_fn=lambda *a: None, git_fn=lambda destination: Path(destination),
                                      builders_factory=lambda environment, config, inputs, cache, work, revision, now, git: FakeBuilders(self, inputs, work),
                                      handoff_fn=handoff, retainer=lambda *a, **k: None, bundle_validator=lambda value, lock, cache: value,
                                      lock={'charts': [], 'foundation_artifacts': []})
                self.assertEqual(result['stage'], 'mosip')
                self.assertEqual(asked, [WRITTEN])

    def now_value(self):
        import test_reference_review_runner as t
        return t.NOW


class HackathonRunnersReadNoObjectTime(unittest.TestCase):
    def test_the_hackathon_profile_runners_never_read_an_object_time(self):
        for name in ('platform_review_runner.py', 'mosip_review_runner.py', 'hosts_review_runner.py'):
            source = (KIT / 'scripts/operations' / name).read_text()
            for marker in ('LastModified', 'chain_stage_output.modified', 'object_time'):
                self.assertNotIn(marker, source, '%s now reads an object time: add it to this test' % name)


if __name__ == '__main__':
    unittest.main()
