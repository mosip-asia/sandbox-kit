"""Tests for the standalone DNS resolution check, without live DNS."""
import contextlib
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
import test_private_dns as probe


class Resolution(unittest.TestCase):
    def test_requires_only_the_expected_private_address(self):
        one = [(None, None, None, None, ('10.0.3.10', 443))]
        mixed = one + [(None, None, None, None, ('8.8.8.8', 443))]
        for answers, expected in ((one, True), (mixed, False)):
            with self.subTest(expected=expected), patch.object(probe.socket, 'getaddrinfo', return_value=answers), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(probe.test_private_dns_resolution('example.test', '10.0.3.10'), expected)
        with self.assertRaises(ValueError):
            probe.test_private_dns_resolution('example.test', '8.8.8.8')


if __name__ == '__main__':
    unittest.main()
