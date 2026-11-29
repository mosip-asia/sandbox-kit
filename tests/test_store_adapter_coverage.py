"""Every S3 method a chain script calls on a store client must exist on the real adapter the chains use (ChainStoreAwsCli), and every adapter response must keep the shape the
callers read. Chain 45151836190 passed the platform apply and then failed at the MOSIP review on a boto-shaped assumption (`LastModified.tzinfo`) the adapter does not meet,
which an offline fake of the store had hidden; The same class also affected the development-path collectors (`list_objects_v2`).

REAL: the scripts' source (scanned) and ChainStoreAwsCli. SIMULATED: nothing."""
from pathlib import Path
import re
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))

import chain_store_aws_cli

S3_METHOD = re.compile(r'\bclient\.((?:get|put|head|list|delete|copy|create)_[a-z_]+)\(')
# Scripts that talk to S3 through some other client on purpose (operator workstation boto/CLI sessions), not the chain store adapter.
OTHER_CLIENTS = frozenset()


class AdapterCoverage(unittest.TestCase):
    def test_every_s3_method_a_script_calls_exists_on_the_real_adapter(self):
        missing = {}
        for path in sorted((KIT / 'scripts/operations').glob('*.py')):
            for method in set(S3_METHOD.findall(path.read_text())):
                if not hasattr(chain_store_aws_cli.ChainStoreAwsCli, method):
                    missing.setdefault(path.name, []).append(method)
        self.assertEqual(missing, {})

    def test_the_adapter_returns_strings_for_times_so_no_script_may_read_a_datetime_attribute_of_an_object_time_directly(self):
        offenders = []
        for path in sorted((KIT / 'scripts/operations').glob('*.py')):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if "['LastModified']" in line and re.search(r"\.(tzinfo|astimezone|timestamp|isoformat)\b", line):
                    offenders.append('%s:%d' % (path.name, number))
        self.assertEqual(offenders, [])

    def test_no_script_reads_only_the_boto_error_form_to_recognise_an_s3_error(self):
        offenders = []
        for path in sorted((KIT / 'scripts/operations').glob('*.py')):
            if path.name == 'chain_store_aws_cli.py':
                continue
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if "getattr(exc, 'response', {})" in line and 'getattr(exc, \'code\'' not in line:
                    offenders.append('%s:%d' % (path.name, number))
        self.assertEqual(offenders, [])

    def test_every_object_time_reader_uses_the_shared_parser_which_reads_both_cli_formats(self):
        import datetime
        import chain_stage_output
        utc = datetime.datetime(2026, 11, 23, 8, 0, 12, tzinfo=datetime.timezone.utc)
        for text in ('2026-11-23T08:00:12+00:00', '2026-11-23T08:00:12Z', 'Mon, 23 Nov 2026 08:00:12 GMT', '2026-11-23T13:30:12+05:30'):
            self.assertEqual(chain_stage_output.object_time(text), utc, text)
        self.assertEqual(chain_stage_output.object_time(utc), utc)
        for bad in ('', 'yesterday', None, 12, '2026-13-45T00:00:00Z'):
            with self.assertRaises(ValueError):
                chain_stage_output.object_time(bad)
        self.assertIsNone(chain_stage_output.object_time('2026-11-23T08:00:12').tzinfo)   # zoneless stays zoneless so the caller refuses it
        reader = (KIT / 'scripts/operations/review_preparation.py').read_text()
        self.assertIn("chain_stage_output.object_time(head['LastModified'])", reader)
        self.assertNotIn("fromisoformat(head['LastModified']", reader)


if __name__ == '__main__':
    unittest.main()
