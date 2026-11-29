"""A refused Main IAM token request names what the server answered and nothing else.

Run 45076650658 deployed the Main platform and then stopped at the first initialization's verification with "Main IAM token handoff failed" and no
status, so the retained evidence could not separate a refused credential from a route that was not serving Keycloak. The message now carries the token
endpoint's HTTP status, a Keycloak error code only when it is on a fixed allowlist, and the status of one bounded, unauthenticated master-realm read.
Nothing else the server or the failure says is repeated, and no failure of the diagnostic can replace the original error.

REAL: reference_first_run.iam_handoff_failure, FirstRun.verify's call of it (its other collaborators replaced) and rancher_http.LockedHTTP's request
rules. SIMULATED: the HTTP consumer and its responses, and the requests session. Not proven: what the live server answered."""
import re
from pathlib import Path
import sys
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import rancher_http
import reference_first_run as rfr

SECRET = 'S3cretAdminPassword-0123456789abcdef0123456789'
URL = 'https://iam.example.org/private/path?token=' + SECRET
SHAPE = re.compile(r'^Main IAM token handoff failed( \(token HTTP (\d{3}|unknown)( via [a-z-]+)?( [a-z_]+)?; realm (HTTP (\d{3}|unknown)( via [a-z-]+)?|read (timeout|tls|connection|error))\))?$')


class Timeout(Exception):
    pass


class ReadTimeout(Timeout):
    pass


class ConnectionError(Exception):          # noqa: A001 - the name is the point: requests' own class is matched by name
    pass


class SSLError(ConnectionError):
    pass


class Response:
    def __init__(self, status, body=None, headers=None):
        self.status_code, self._body = status, body
        if headers is not None:
            self.headers = headers

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class Http:
    def __init__(self, token, realm):
        self.token, self.realm, self.calls = token, realm, []

    def post(self, url, **kw):
        self.calls.append(('post', url, kw))
        return self.token

    def get(self, url, **kw):
        self.calls.append(('get', url, kw))
        if isinstance(self.realm, Exception):
            raise self.realm
        return self.realm


class Message(unittest.TestCase):
    def message(self, token, realm):
        text = rfr.iam_handoff_failure(Http(token, realm), token)
        self.assertRegex(text, SHAPE)
        for leaked in (SECRET, 'https://', 'iam.example.org', 'private', 'Traceback', 'html'):
            self.assertNotIn(leaked, text)
        return text

    def test_every_recognized_error_code_is_repeated_and_nothing_else_from_the_body(self):
        for code in sorted(rfr.IAM_ERROR_CODES):
            with self.subTest(code):
                text = self.message(Response(401, {'error': code, 'error_description': 'Invalid user credentials ' + SECRET}), Response(200))
                self.assertEqual(text, 'Main IAM token handoff failed (token HTTP 401 %s; realm HTTP 200)' % code)

    def test_an_unexpected_value_is_omitted_even_when_it_is_a_plain_lowercase_word(self):
        for value in ('secret_word', 'password_is_wrong', 'invalid_grant_extra', 'INVALID_GRANT', 'invalid grant', SECRET.lower(), '', 7, None, ['invalid_grant']):
            with self.subTest(value):
                text = self.message(Response(401, {'error': value}), Response(200))
                self.assertEqual(text, 'Main IAM token handoff failed (token HTTP 401; realm HTTP 200)')

    def test_the_two_statuses_separate_a_refused_credential_from_a_route_that_is_not_serving_keycloak(self):
        self.assertEqual(self.message(Response(401, {'error': 'invalid_grant'}), Response(200)),
                         'Main IAM token handoff failed (token HTTP 401 invalid_grant; realm HTTP 200)')
        self.assertEqual(self.message(Response(503, '<html>upstream not ready</html>'), Response(503)),
                         'Main IAM token handoff failed (token HTTP 503; realm HTTP 503)')
        self.assertEqual(self.message(Response(404, {}), Response(404)), 'Main IAM token handoff failed (token HTTP 404; realm HTTP 404)')

    def test_a_realm_timeout_a_tls_failure_a_dropped_connection_and_any_other_error_each_read_as_a_fixed_word(self):
        cases = {'timeout': [Timeout(URL), ReadTimeout(SECRET), TimeoutError(URL)], 'tls': [SSLError(URL)],
                 'connection': [ConnectionError(URL + SECRET)], 'error': [ValueError(SECRET), RuntimeError(URL), KeyError(SECRET), OSError(URL)]}
        for kind, errors in cases.items():
            for error in errors:
                with self.subTest(kind=kind, error=type(error).__name__):
                    self.assertEqual(self.message(Response(502, None), error), 'Main IAM token handoff failed (token HTTP 502; realm read %s)' % kind)

    def test_the_realm_read_is_unauthenticated_bounded_and_the_only_extra_request(self):
        http = Http(Response(401, {'error': 'invalid_grant'}), Response(200))
        rfr.iam_handoff_failure(http, http.token)
        self.assertEqual(http.calls, [('get', rfr.ORIGIN + '/auth/realms/master', {'timeout': rfr.REALM_PROBE_TIMEOUT})])      # no header, body or credential
        self.assertLessEqual(rfr.REALM_PROBE_TIMEOUT, 10)

    def test_a_status_that_is_missing_odd_or_out_of_range_reads_as_unknown(self):
        for status in ('x', None, 99, 600, True, 12345, 'HTTP 401'):
            with self.subTest(status):
                self.assertEqual(self.message(Response(status, {}), Response(status)), 'Main IAM token handoff failed (token HTTP unknown; realm HTTP unknown)')

    def test_no_failure_inside_the_diagnostic_can_replace_the_original_error(self):
        class Exploding:
            @property
            def status_code(self):
                raise RuntimeError(SECRET)

            def json(self):
                raise RuntimeError(SECRET)
        class BadRealm:
            @property
            def status_code(self):
                raise RuntimeError(URL)
        for token, realm in ((Exploding(), Response(200)), (Response(401, {}), BadRealm()), (object(), object()), (None, None)):
            with self.subTest(type(token).__name__):
                text = rfr.iam_handoff_failure(Http(token, realm), token)
                self.assertRegex(text, SHAPE)
                self.assertNotIn(SECRET, text)
        self.assertEqual(rfr.iam_handoff_failure(None, Response(401, {})), 'Main IAM token handoff failed (token HTTP 401; realm read error)')   # no consumer at all


class InVerify(unittest.TestCase):
    """The adapter's verify: a refused request raises the message; a good response behaves exactly as before."""
    def adapter(self, http):
        adapter = object.__new__(rfr.FirstRun)
        adapter.stage, adapter.http = 'platform', http
        adapter.credentials = {'keycloak_admin_password': SECRET}
        adapter.identity = lambda: None
        adapter.schemas = mock.Mock(verify=lambda: b'{}')
        adapter.wait_platform_initializers = lambda: None      # the wait before the checks has its own tests (test_reference_first_run)
        return adapter

    def test_a_refused_request_raises_the_message_with_the_status_and_never_the_password(self):
        http = Http(Response(401, {'error': 'invalid_grant'}), Response(200))
        with self.assertRaises(RuntimeError) as caught:
            self.adapter(http).verify()
        self.assertEqual(str(caught.exception), 'Main IAM token handoff failed (token HTTP 401 invalid_grant; realm HTTP 200)')
        self.assertNotIn(SECRET, str(caught.exception))
        self.assertEqual([call[0] for call in http.calls], ['post', 'get'])

    def test_the_token_request_itself_is_unchanged(self):
        http = Http(Response(401, {}), Response(200))
        with self.assertRaises(RuntimeError):
            self.adapter(http).verify()
        method, url, kwargs = http.calls[0]
        self.assertEqual((method, url), ('post', rfr.ORIGIN + '/auth/realms/master/protocol/openid-connect/token'))
        self.assertEqual(kwargs, {'data': {'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'admin', 'password': SECRET}})      # no timeout, nothing new

    def test_a_good_response_never_reaches_the_diagnostic_and_makes_no_extra_request(self):
        http = Http(Response(200, {'access_token': ''}), Response(200))                   # 200, then the existing token check refuses the empty token
        with mock.patch.object(rfr, 'iam_handoff_failure', side_effect=AssertionError('the diagnostic ran on a 200')):
            with self.assertRaisesRegex(ValueError, 'Invalid runtime IAM token'):
                self.adapter(http).verify()
        self.assertEqual([call[0] for call in http.calls], ['post'])

    def test_a_realm_probe_that_times_out_still_reports_the_original_failure(self):
        http = Http(Response(503, {}), Timeout(URL))
        with self.assertRaises(RuntimeError) as caught:
            self.adapter(http).verify()
        self.assertEqual(str(caught.exception), 'Main IAM token handoff failed (token HTTP 503; realm read timeout)')


class Requests:
    """A stand-in for the requests session LockedHTTP wraps: it records what it was asked and can fail."""
    def __init__(self):
        self.seen, self.fail = [], None

    def Session(self):
        return self

    def request(self, method, url, **kwargs):
        self.seen.append((method, url, kwargs))
        if self.fail:
            raise self.fail
        return mock.Mock(status_code=200, content=b'{}')


class LockedHttp(unittest.TestCase):
    def client(self):
        self.requests = Requests()
        return rancher_http.LockedHTTP(self.requests, allowed_hosts={'iam.' + rancher_http.REF['domain']})

    def url(self, path='/auth/realms/master'):
        return 'https://iam.%s%s' % (rancher_http.REF['domain'], path)

    def test_a_request_without_a_timeout_keeps_the_thirty_second_bound_and_the_security_options(self):
        self.client().post(self.url('/token'), data={'x': 1})
        self.assertEqual(self.requests.seen[0][2], {'data': {'x': 1}, 'verify': True, 'allow_redirects': False, 'timeout': 30})

    def test_a_shorter_timeout_is_honoured_and_a_longer_or_invalid_one_is_refused(self):
        client = self.client()
        client.get(self.url(), timeout=5)
        self.assertEqual(self.requests.seen[-1][2]['timeout'], 5)
        client.get(self.url(), timeout=30)
        self.assertEqual(self.requests.seen[-1][2]['timeout'], 30)
        before = len(self.requests.seen)
        for bad in (31, 600, 0, -1, '5', None, True, float('inf')):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, 'between zero and thirty'):
                client.get(self.url(), timeout=bad)
        self.assertEqual(len(self.requests.seen), before)                                   # a refused request is never sent

    def test_the_origin_tls_and_redirect_rules_are_unchanged(self):
        client = self.client()
        for bad in ('http://iam.%s/x' % rancher_http.REF['domain'], 'https://other.example.org/x', self.url() + '#f', 'https://u:p@iam.%s/x' % rancher_http.REF['domain']):
            with self.assertRaises(ValueError):
                client.get(bad, timeout=5)
        with self.assertRaises(ValueError):
            client.get(self.url(), verify=False, timeout=5)
        with self.assertRaises(ValueError):
            client.get(self.url(), allow_redirects=True, timeout=5)

    def test_a_realm_probe_through_the_real_consumer_reports_a_timeout_as_one_fixed_word(self):
        client = self.client()
        self.requests.fail = ReadTimeout(self.url() + SECRET)
        text = rfr.iam_handoff_failure(client, Response(502, {}))
        self.assertEqual(text, 'Main IAM token handoff failed (token HTTP 502; realm read timeout)')
        self.assertEqual(self.requests.seen[0][2]['timeout'], rfr.REALM_PROBE_TIMEOUT)


class AnsweredBy(unittest.TestCase):
    """Chain 45112880177 answered 404 to both requests and nothing said which layer: the gateway, the host proxy or Keycloak."""
    def said(self, headers):
        return rfr._answered_by(Response(404, None, headers))

    def test_the_server_header_is_reduced_to_a_fixed_word(self):
        self.assertEqual(self.said({'Server': 'istio-envoy'}), 'envoy')
        self.assertEqual(self.said({'server': 'istio-envoy', 'x-envoy-upstream-service-time': '3'}), 'envoy-upstream')
        self.assertEqual(self.said({'Server': 'nginx/1.24.0 (Ubuntu)'}), 'nginx')
        self.assertEqual(self.said({'Server': 'openresty'}), 'nginx')
        self.assertEqual(self.said({'Server': 'Undertow - 2.2'}), 'keycloak')
        self.assertEqual(self.said({'Server': 'Apache-Coyote/1.1; secret=' + SECRET}), 'other')
        self.assertEqual(self.said({'Content-Type': 'text/html'}), 'none')
        self.assertEqual(rfr._answered_by(Response(404)), 'unknown')                   # no headers at all
        self.assertEqual(rfr._answered_by(object()), 'unknown')

    def test_the_message_names_the_layer_for_the_token_and_the_realm_request_and_repeats_no_header_text(self):
        envoy = Response(404, ValueError('html'), {'server': 'istio-envoy', 'x-request-id': SECRET})
        nginx = Response(404, ValueError('html'), {'server': 'nginx/' + SECRET})
        text = rfr.iam_handoff_failure(Http(envoy, nginx), envoy)
        self.assertEqual(text, 'Main IAM token handoff failed (token HTTP 404 via envoy; realm HTTP 404 via nginx)')
        self.assertNotIn(SECRET, text)
        self.assertRegex(text, SHAPE)

    def test_a_response_without_readable_headers_keeps_the_message_as_it_was(self):
        text = rfr.iam_handoff_failure(Http(Response(401, {'error': 'invalid_grant'}), Response(200)), Response(401, {'error': 'invalid_grant'}))
        self.assertEqual(text, 'Main IAM token handoff failed (token HTTP 401 invalid_grant; realm HTTP 200)')


if __name__ == '__main__':
    unittest.main()
