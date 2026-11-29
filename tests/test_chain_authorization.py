"""Pure scope checks do not authenticate caller-supplied evidence."""
import copy
import datetime as dt
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
from chain_authorization import AuthorizationError, validate

NOW = dt.datetime(2026, 11, 16, tzinfo=dt.timezone.utc)


def fixture():
    auth = {'id': 'chain-01', 'actor': 'operator', 'repository': 'org/repo', 'ref': 'refs/heads/main',
            'commit': 'a' * 40, 'config_sha256': 'b' * 64, 'lock_sha256': {'upstream': 'c' * 64},
            'environments': {'event': {'profile': 'hackathon', 'capabilities': ['esignet', 'otp']}},
            'stages': {'capacity': ['plan', 'deploy'], 'mosip': ['recover'],
                       'teardown': ['teardown', 'delete-data']},
            'recovery_limit': 4, 'completion_mode': 'rehearsal',
            'issued_at': '2026-11-15T00:00:00Z', 'expires_at': '2026-11-17T00:00:00Z'}
    request = {key: copy.deepcopy(value) for key, value in auth.items()
               if key not in ('recovery_limit', 'issued_at', 'expires_at')}
    request['environments']['event']['capabilities'] = ['esignet']
    request['stages'] = {'capacity': ['plan']}
    request['recovery_attempt'] = 0
    context = {'actor': 'operator', 'repository': 'org/repo', 'ref': 'refs/heads/main', 'permitted': True}
    return auth, request, context


class ChainAuthorizationTests(unittest.TestCase):
    def test_valid_subsets_and_recovery_bound(self):
        auth, request, context = fixture()
        validate(auth, request, context, NOW)
        request['stages'] = {'mosip': ['recover']}
        request['recovery_attempt'] = 4
        validate(auth, request, context, NOW)

    def test_immutable_bindings_and_verified_context(self):
        for key in ('id', 'actor', 'repository', 'ref', 'commit', 'config_sha256', 'lock_sha256', 'completion_mode'):
            auth, request, context = fixture()
            request[key] = {'other': 'd' * 64} if key == 'lock_sha256' else 'different'
            with self.subTest(key=key), self.assertRaises(AuthorizationError):
                validate(auth, request, context, NOW)
        for key, value in [('actor', 'other'), ('repository', 'other/repo'), ('ref', 'refs/heads/other'), ('permitted', False)]:
            auth, request, context = fixture()
            context[key] = value
            with self.subTest(context=key), self.assertRaises(AuthorizationError):
                validate(auth, request, context, NOW)

    def test_scope_expansion_and_shared_or_bootstrap_are_refused(self):
        variants = [
            ('environment', lambda r: r['environments'].update({'other': {'profile': 'hackathon', 'capabilities': []}})),
            ('profile', lambda r: r['environments']['event'].update(profile='other')),
            ('capability', lambda r: r['environments']['event']['capabilities'].append('other')),
            ('stage', lambda r: r['stages'].update(platform=['deploy'])),
            ('action', lambda r: r['stages']['capacity'].append('teardown')),
            ('shared', lambda r: r['stages'].update(shared=['deploy'])),
            ('bootstrap', lambda r: r['stages'].update(bootstrap=['deploy'])),
        ]
        for label, change in variants:
            auth, request, context = fixture()
            change(request)
            with self.subTest(label=label), self.assertRaises(AuthorizationError):
                validate(auth, request, context, NOW)

    def test_expiry_recovery_and_completion_refusals(self):
        auth, request, context = fixture()
        for now in (dt.datetime(2026, 11, 17, tzinfo=dt.timezone.utc),
                    dt.datetime(2026, 11, 14, tzinfo=dt.timezone.utc), dt.datetime(2026, 11, 16)):
            with self.subTest(now=now), self.assertRaises(AuthorizationError):
                validate(auth, request, context, now)
        for attempt in (-1, 5, True):
            request['recovery_attempt'] = attempt
            with self.subTest(attempt=attempt), self.assertRaises(AuthorizationError):
                validate(auth, request, context, NOW)
        auth, request, context = fixture()
        auth['completion_mode'] = request['completion_mode'] = 'retain'
        with self.assertRaises(AuthorizationError):
            validate(auth, request, context, NOW)

    def test_recovery_limit_cannot_exceed_the_ceiling_and_a_normal_authorization_carries_four(self):
        import chain_authorization as ca
        import chain_authorization_dispatch as dispatch
        self.assertEqual((ca.NORMAL_RECOVERY_LIMIT, ca.MAX_RECOVERY_LIMIT), (4, 15))
        auth, request, context = fixture()
        auth['recovery_limit'] = 16
        request['recovery_attempt'] = 16
        with self.assertRaises(AuthorizationError):
            validate(auth, request, context, NOW)
        auth['recovery_limit'] = 15
        request['recovery_attempt'] = 15
        validate(auth, request, context, NOW)                                              # the diagnostic ceiling is allowed
        request['recovery_attempt'] = 16
        with self.assertRaises(AuthorizationError):
            validate(auth, request, context, NOW)
        self.assertEqual(dispatch.recovery_limit({}), 4)                                   # the normal orchestrator never sets the variable
        self.assertEqual(dispatch.recovery_limit({'KIT_DEV_RECOVERY_LIMIT': '15'}), 15)
        for bad in ('3', '16', 'x', '-1', '4.5'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                dispatch.recovery_limit({'KIT_DEV_RECOVERY_LIMIT': bad})

    def test_deletion_requires_teardown_on_teardown_stage(self):
        for stages in ({'mosip': ['delete-data', 'teardown']},
                       {'mosip': ['teardown']},
                       {'teardown': ['delete-data']},
                       {'mosip': ['delete-data'], 'teardown': ['teardown']}):
            auth, request, context = fixture()
            auth['stages'] = stages
            request['stages'] = stages
            with self.subTest(stages=stages), self.assertRaises(AuthorizationError):
                validate(auth, request, context, NOW)
        auth, request, context = fixture()
        request['stages'] = {'teardown': ['teardown', 'delete-data']}
        validate(auth, request, context, NOW)
        auth, request, context = fixture()
        del auth['stages']['teardown']
        with self.assertRaises(AuthorizationError):
            validate(auth, request, context, NOW)

    def test_unknown_fields_duplicates_and_malformed_bindings_fail(self):
        for mutate in (lambda a, r: r.update(extra=True),
                       lambda a, r: r['stages']['capacity'].append('plan'),
                       lambda a, r: a.update(expires_at='tomorrow'),
                       lambda a, r: a.update(commit='bad'),
                       lambda a, r: a.update(lock_sha256={})):
            auth, request, context = fixture()
            mutate(auth, request)
            with self.assertRaises(AuthorizationError):
                validate(auth, request, context, NOW)


if __name__ == '__main__':
    unittest.main()
