"""Offline tests for the default small VPN journey and protected credential handoff."""
from urllib.parse import urlsplit
import json
from pathlib import Path
import sys
import unittest

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))
import small_vpn_journey as journey
import kit_environments as ke


def setUpModule():
    # These tests call the script's `main`, which configures the process-wide masking switch from the lab configuration (allow_sensitive_debug_logs: true). They
    # assume the protected default, so the switch is held there for this module and nothing leaks into the tests that follow.
    import unittest.mock
    import credential_redaction
    patcher = unittest.mock.patch.object(credential_redaction, 'configure_or_protected', return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)
    # Offline: the diagnostics look page hosts up in DNS, and a configured domain whose servers do not answer would stall every case.
    lookup = unittest.mock.patch.object(journey, '_resolved_ips', return_value=[])
    lookup.start()
    unittest.addModuleCleanup(lookup.stop)
    credential_redaction.set_sensitive_debug(False)


class Response:
    def __init__(self, status=200, content_type='text/html', body='<html>entry page</html>'):
        self.status = status
        self.headers = {'content-type': content_type, 'Server': 'nginx'}
        self.body = body

    def text(self):
        return self.body


class Locator:
    def __init__(self, page, selector):
        self.page, self.selector = page, selector

    def count(self):
        return int(self.selector == '#username' and '/auth/admin/master/console/' in self.page.url)

    def fill(self, value):
        if self.selector == '#password':
            self.page.password = value

    def click(self):
        self.page.url = 'https://iam.hackathon-small.sandbox.fixture.invalid/auth/admin/master/console/#/master'


class ApiResponse:
    def __init__(self, status, body=None):
        self.status, self.body = status, body

    def json(self):
        return self.body


class Api:
    """What the browser context's request client answers: the grant, then the client list. A subclass may raise."""
    SECRET = 'SECRET-ACCESS-VALUE'

    def __init__(self, grant=None, clients=None):
        self.grant = grant if grant is not None else ApiResponse(200, {'access_token': self.SECRET})
        self.clients = clients if clients is not None else ApiResponse(200, [{'clientId': 'mosip-admin-client', 'secret': 'client-secret'}, {'clientId': 'other'}])
        self.calls = []

    def post(self, url, **kw):
        self.calls.append(('post', url, sorted(kw.get('form', {}))))
        return self.grant

    def get(self, url, **kw):
        self.calls.append(('get', url, kw.get('headers', {}).get('Authorization', '')[:7]))
        return self.clients


class Page:
    def __init__(self, bad_host=None):
        self.request = Api()
        self.url = ''
        self.password = None
        self.bad_host = bad_host
        self.visited = []

    def goto(self, url, **_):
        self.url = url
        self.visited.append(url)
        return Response(503 if self.bad_host and self.bad_host in url else 200)

    def locator(self, selector):
        return Locator(self, selector)

    def title(self):
        return 'Sign in to master'

    def wait_for_url(self, pattern, **_):
        if '/auth/admin/master/console/' not in self.url:
            raise AssertionError('admin console redirect missing')


class Store:
    client = object()
    bucket = 'protected-store'
    account_id = '123456789012'
    kms_key_arn = 'arn:aws:kms:ap-south-1:123456789012:key/abc'
    storage_protection_verifier = object()

    def read(self, name):
        self.asserted_name = name
        return ({'id': 'chain-123456789', 'commit': 'a' * 40}, 'v1', None)


class State:
    def __init__(self, *_args, **_kwargs):
        pass

    def read(self):
        return ({'chain_id': 'chain-123456789', 'revision': 'a' * 40,
                 'deployment_generation': 'gen-1234567890abcdef',
                 'stages': {'mosip': [['planned', 'authorized', 'applying', 'applied', 'verified']]}}, 'etag', 'v2')



class CurrentOwner:
    def __init__(self, *_args, **_kwargs):
        pass

    def require_owner(self, **identity):
        if identity != {'chain_id': 'chain-123456789', 'deployment_generation': 'gen-1234567890abcdef',
                        'revision': 'a' * 40, 'authorization_id': 'chain-123456789'}:
            raise ValueError('ownership mismatch')


class Secrets:
    def __init__(self, *_args, **_kwargs):
        pass

    def read(self, name):
        if name != 'runner-inputs':
            raise AssertionError(name)
        # The Observation alias differs from the external value on purpose: the journey must use the external one.
        return json.dumps({'external_generated': {'keycloak_admin_password': 'p' * 40},
                           'main_generated': {'keycloak_admin_password': 'o' * 40}}).encode(), 'v1'


class AuthenticatedAction(unittest.TestCase):
    """The Keycloak admin API read is its own assertion: page loads and the console sign-in can pass while it fails, and it never carries a credential into a record."""
    DOMAIN = 'hackathon-small.sandbox.fixture.invalid'

    def exercise(self, api):
        page = Page()
        page.request = api
        try:
            return journey.exercise(page, self.DOMAIN, 'p' * 40), None
        except journey.JourneyFailure as failure:
            return None, failure

    def test_a_passing_read_is_a_third_assertion_and_names_clients_without_secrets(self):
        api = Api()
        result, failure = self.exercise(api)
        self.assertIsNone(failure)
        self.assertTrue(result['checks']['keycloak_admin_signed_in'] and result['checks']['keycloak_admin_api_read'])
        read = result['diagnostics'][-1]['admin_api_read']
        self.assertEqual((read['grant_status'], read['clients_status'], read['client_count']), (200, 200, 2))
        self.assertEqual(read['named_clients_present'], {'mosip-admin-client': True, 'mosip-prereg-client': False})
        rendered = json.dumps(result)
        self.assertNotIn(Api.SECRET, rendered)
        self.assertNotIn('client-secret', rendered)
        self.assertEqual([c[0] for c in api.calls], ['post', 'get'])
        self.assertEqual(api.calls[1][2], 'Bearer ')
        record = journey.journey_record('e', 'chain-1', self.DOMAIN, result['checks'], result['diagnostics'], [])
        self.assertTrue(record['assertions']['keycloak_admin_api_read'] and record['assertions']['keycloak_admin_signed_in'])
        self.assertNotIn(Api.SECRET, json.dumps(record))

    def test_each_failure_mode_fails_the_journey_after_a_successful_sign_in(self):
        cases = {'the grant is refused': Api(grant=ApiResponse(401, {})), 'no access value in the grant': Api(grant=ApiResponse(200, {})),
                 'the client list is forbidden': Api(clients=ApiResponse(403, None)), 'the client list is empty': Api(clients=ApiResponse(200, [])),
                 'the client list is not a list': Api(clients=ApiResponse(200, {'error': 'x'}))}
        for label, api in cases.items():
            with self.subTest(label):
                result, failure = self.exercise(api)
                self.assertIsNone(result)
                self.assertIn('Keycloak admin API read failed', str(failure))
                self.assertTrue(failure.record['assertions']['keycloak_admin_signed_in'])        # the sign-in itself is reported as it happened
                self.assertFalse(failure.record['assertions']['keycloak_admin_api_read'])
                self.assertNotIn(Api.SECRET, json.dumps(failure.record))

    def test_a_raising_request_client_is_a_failed_read_with_only_the_error_class(self):
        class Boom(Api):
            def post(self, url, **kw):
                raise TimeoutError('contains ' + Api.SECRET)
        result, failure = self.exercise(Boom())
        self.assertIsNone(result)
        read = failure.record['sites'][-1]['admin_api_read']
        self.assertEqual(read['error_class'], 'TimeoutError')
        self.assertNotIn(Api.SECRET, json.dumps(failure.record) + str(failure))


class SmallVpnJourneyTests(unittest.TestCase):
    def test_a_captured_sign_in_document_response_is_recorded_without_failing_the_journey(self):
        """Found offline (24 Nov): the `finally` block named an undefined variable, so any run that captured a document response aborted after a successful sign-in."""
        class Request:
            resource_type = 'document'
            url = 'https://iam.hackathon-small.sandbox.fixture.invalid/auth/realms/master/protocol/openid-connect/auth'
        class Landing(Response):
            request = Request()
        class Capturing(Page):
            listeners = []
            def on(self, event, handler): self.listeners.append(handler)
            def off(self, event, handler): self.listeners.remove(handler)
        page = Capturing()
        original_click = Locator.click
        def click(locator):
            original_click(locator)
            for handler in list(page.listeners):
                handler(Landing(302))
        with unittest.mock.patch.object(Locator, 'click', click), unittest.mock.patch.object(journey, '_resolved_ips', return_value=[]):
            result = journey.exercise(page, 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)
        self.assertTrue(result['checks']['keycloak_admin_signed_in'])
        keycloak = result['diagnostics'][2]
        self.assertEqual(keycloak['login_response']['status'], 302)
        self.assertEqual(keycloak['login_response']['host'], 'iam.hackathon-small.sandbox.fixture.invalid')
        self.assertEqual(page.listeners, [])

    def test_the_journey_waits_a_bounded_time_for_the_hosts_and_never_judges(self):
        """After a resume the hosts run again before the workloads behind them answer; the first page load has one attempt and no retry."""
        class Warming(Page):
            def __init__(self, bad_calls, clock=None, request_seconds=0):
                super().__init__()
                self.calls, self.bad_calls, self.timeouts, self.clock, self.request_seconds = 0, bad_calls, [], clock, request_seconds
            def goto(self, url, **options):
                self.calls += 1
                self.timeouts.append(options['timeout'])
                if self.clock is not None:
                    self.clock['now'] += self.request_seconds
                return Response(503 if self.calls <= self.bad_calls else 200)
        clock = {'now': 0}
        def sleep(seconds): clock['now'] += seconds
        def wait(page, **options):
            clock['now'] = 0
            return journey.wait_until_served(page, 'hackathon-small.sandbox.fixture.invalid', sleep=sleep, clock=lambda: clock['now'], **options)
        ready = wait(Warming(0))
        self.assertEqual((ready['ready'], ready['attempts'], ready['waited_seconds']), (True, 1, 0))
        warmed = wait(Warming(6))                    # three hosts per attempt: attempts 1 and 2 see a 503, attempt 3 is clean
        self.assertEqual((warmed['ready'], warmed['attempts'], warmed['waited_seconds']), (True, 3, 30))
        never = wait(Warming(10 ** 6), seconds=100, interval=20)
        self.assertEqual((never['ready'], never['waited_seconds']), (False, 100))
        self.assertEqual(sorted(never['last_statuses']), ['admin', 'iam', 'prereg'])
        class Raising(Page):
            def goto(self, url, **_): raise TimeoutError('no answer')
        self.assertEqual(wait(Raising(), seconds=30, interval=15)['last_statuses']['admin'], 'TimeoutError')

    def test_the_wait_cannot_overrun_its_deadline_whatever_the_requests_cost(self):
        """Three sequential requests per round used to be able to overrun the bound by their own timeouts; each request is now capped by what is left."""
        for request_seconds in (0, 10, 25, 30):
            with self.subTest(request_seconds=request_seconds):
                clock = {'now': 0}
                class Slow(Page):
                    timeouts = []
                    def goto(self, url, **options):
                        self.timeouts.append(options['timeout'])
                        clock['now'] += min(request_seconds, options['timeout'] / 1000)       # a request never outlasts its own timeout
                        return Response(503)
                page = Slow()
                result = journey.wait_until_served(page, 'hackathon-small.sandbox.fixture.invalid', seconds=100, interval=1,
                                                   sleep=lambda s: clock.__setitem__('now', clock['now'] + s), clock=lambda: clock['now'])
                self.assertFalse(result['ready'])
                self.assertLessEqual(clock['now'], 100)
                self.assertLessEqual(max(page.timeouts), journey.READINESS_REQUEST_SECONDS * 1000)
                if request_seconds:
                    self.assertTrue(any(value < journey.READINESS_REQUEST_SECONDS * 1000 for value in page.timeouts))     # the last requests were shortened to the deadline

    def test_a_sub_millisecond_deadline_never_becomes_a_zero_timeout(self):
        """Playwright reads timeout=0 as no timeout, so a request with less than a millisecond left must not be made at all."""
        for left in (0.0004, 0.0009999, 0.0, -1):
            with self.subTest(left=left):
                clock = {'now': 0.0}
                timeouts = []
                class Recording(Page):
                    def goto(self, url, **options):
                        timeouts.append(options['timeout'])
                        return Response(503)
                def step_clock():
                    value = clock['now']
                    clock['now'] = 100 - left          # after the first reading the deadline is `left` seconds away
                    return value
                result = journey.wait_until_served(Recording(), 'hackathon-small.sandbox.fixture.invalid', seconds=100, interval=1,
                                                   sleep=lambda s: clock.__setitem__('now', 100), clock=step_clock)
                self.assertTrue(all(value >= 1 for value in timeouts), timeouts)
                self.assertFalse(result['ready'])
                self.assertIn('not_tried_deadline', result['last_statuses'].values())

    def test_the_journey_output_stays_one_document_the_summary_can_read(self):
        """Found in review of 2a891fc: the readiness line went to stdout, the workflow tees stdout into journey-result.json, and the summary parses it as one document."""
        import contextlib, io, tempfile
        import sites_summary
        class Factory:
            def __enter__(self): return Page()
            def __exit__(self, *_): return False
        retained = []
        with unittest.mock.patch.object(journey, 'read_chain_credentials', return_value=(None, 'p' * 40)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                journey.main(['--environment', 'hackathon-small', '--chain-id', 'chain-123456789'],
                             runner=lambda environment, chain: journey.run(environment, chain, browser_factory=Factory),
                             retainer=lambda *args: retained.append(args))
        document = json.loads(out.getvalue())                              # raises if stdout holds more than one JSON document
        self.assertTrue(document['checks']['keycloak_admin_signed_in'])
        self.assertIn('readiness', document)
        self.assertEqual(json.loads(err.getvalue().strip())['readiness']['ready'], True)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'journey-result.json'
            path.write_text(out.getvalue())
            summary = io.StringIO()
            with contextlib.redirect_stdout(summary):
                sites_summary.main(['--environment', 'hackathon-small', '--chain-id', 'chain-123456789', '--domain', 'hackathon-small.sandbox.fixture.invalid', '--result', str(path)])
        self.assertNotIn('produced no result', summary.getvalue())
        self.assertIn('| yes |', summary.getvalue())

    def test_the_job_budget_covers_installs_the_wait_the_journey_and_retention(self):
        import re
        text = (Path(__file__).resolve().parents[1] / '.github/workflows/sandbox-kit-chain-small-vpn-journey.yml').read_text()
        minutes = int(re.search(r'(?m)^    timeout-minutes: (\d+)', text)[1])
        setup, retention = 600, 300                                         # apt, pip, Chromium with its dependencies and the tunnel; the journey record and the marks
        needed = setup + journey.READINESS_SECONDS + journey.worst_case_journey_seconds() + retention
        self.assertEqual(journey.worst_case_journey_seconds(), 8 * 90 + 4 * 15 + 2 * 90)
        self.assertLess(needed, minutes * 60)

    def test_run_waits_before_the_journey_and_returns_what_it_saw(self):
        order = []
        class Factory:
            def __enter__(self): return Page()
            def __exit__(self, *_): return False
        with unittest.mock.patch.object(journey, 'read_chain_credentials', return_value=(None, 'p' * 40)), \
                unittest.mock.patch.object(journey, 'wait_until_served', side_effect=lambda *a, **k: order.append('wait') or {'ready': True, 'attempts': 1, 'waited_seconds': 0, 'last_statuses': {}}), \
                unittest.mock.patch.object(journey, 'exercise', side_effect=lambda *a, **k: order.append('exercise') or {'checks': {}, 'diagnostics': [], 'runtime_accepted': False}):
            result = journey.run('hackathon-small', 'chain-123456789', browser_factory=Factory)
        self.assertEqual(order, ['wait', 'exercise'])
        self.assertEqual(result['readiness']['ready'], True)

    def test_loads_both_pages_and_signs_in_to_keycloak_admin_console(self):
        page = Page()
        result = journey.exercise(page, 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)
        self.assertEqual(result['checks'], {'admin_page_loaded': True, 'prereg_page_loaded': True,
                                            'keycloak_admin_signed_in': True, 'keycloak_admin_api_read': True})
        self.assertEqual([row['step'] for row in result['diagnostics']], ['admin', 'prereg', 'Keycloak admin sign-in'])
        self.assertFalse(result['runtime_accepted'])
        self.assertEqual(len(page.visited), sum(map(len, journey.CANDIDATE_PATHS.values())) + 1)
        self.assertEqual(page.password, 'p' * 40)
        self.assertEqual([urlsplit(item['url']).path for item in result['diagnostics'][1]['candidates']],
                         ['/pre-registration-ui/', '/'])
        for step, expected_paths in zip(result['diagnostics'], journey.CANDIDATE_PATHS.values()):
            self.assertEqual([urlsplit(item['url']).path for item in step['candidates']],
                             list(expected_paths))
            self.assertTrue(all(item['status'] == 200 and item['headers']['server'] == 'nginx'
                                and item['body_prefix'].startswith('<html>')
                                and 'likely_layer_guess' in item for item in step['candidates']))

    def test_page_failure_reports_all_three_steps(self):
        with self.assertRaises(RuntimeError) as caught:
            journey.exercise(Page('prereg.'), 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)
        message = str(caught.exception)
        for step in ('"step": "admin"', '"step": "prereg"', '"step": "Keycloak admin sign-in"'):
            self.assertIn(step, message)
        self.assertIn('"status": 503', message)
        self.assertIn('"host": "admin.hackathon-small.sandbox.fixture.invalid"', message)
        self.assertIn('"resolved_ips":', message)

    def test_failure_diagnostics_mask_location_and_bound_key_headers(self):
        from unittest.mock import patch

        class RoutedFailure(Page):
            def goto(self, url, **_):
                self.url = url
                self.visited.append(url)
                response = Response(404, body='Not Found token=hidden')
                response.headers.update({'Server': 'istio-envoy', 'Via': 'edge-proxy',
                                         'x-envoy-upstream-service-time': '7',
                                         'Location': 'https://iam.hackathon-small.sandbox.fixture.invalid/login?code=private-value'})
                response.headers.update({'x-envoy-debug-%02d' % index: 'x' * 500 for index in range(20)})
                return response

        with patch.object(journey, '_resolved_ips', return_value=['10.20.0.4']):
            with self.assertRaises(RuntimeError) as caught:
                journey.exercise(RoutedFailure(), 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)
        message = str(caught.exception)
        self.assertLessEqual(len(message), journey.MAX_DIAGNOSTIC + 64)
        self.assertNotIn('private-value', message)
        self.assertIn('"location": "https://iam.hackathon-small.sandbox.fixture.invalid/login"', message)
        self.assertIn('"server": "istio-envoy"', message)
        self.assertIn('"via": "edge-proxy"', message)
        self.assertIn('"x-envoy-upstream-service-time": "7"', message)
        self.assertIn('Istio Envoy handled the request', message)
        self.assertIn('likely_layer_guess', message)
        self.assertNotIn('hidden', message)
        self.assertIn('body_prefix', message)
        self.assertIn('Not Found token=[redacted]', message)
        self.assertIn('10.20.0.4', message)
        for step in ('"step": "admin"', '"step": "prereg"', '"step": "Keycloak admin sign-in"'):
            self.assertIn(step, message)

    def test_likely_layer_uses_via_when_server_header_is_absent(self):
        self.assertIn('Main NGINX default is plausible', journey._likely_layer({'via': 'nginx'}, 404))

    def test_page_failure_reports_only_safe_response_location(self):
        class FailedPage(Page):
            def goto(self, url, **_):
                self.url = url + '?token=do-not-print'
                return Response(502)

        with self.assertRaises(RuntimeError) as caught:
            journey.exercise(FailedPage(), 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)
        message = str(caught.exception)
        self.assertIn('"status": 502', message)
        self.assertIn('admin.hackathon-small.sandbox.fixture.invalid/', message)
        self.assertNotIn('token', message)
        self.assertNotIn('do-not-print', message)
        self.assertIn('"step": "prereg"', message)
        self.assertIn('"step": "Keycloak admin sign-in"', message)

    def test_page_failure_without_response_is_reported_safely(self):
        class NoResponsePage(Page):
            def goto(self, url, **_):
                self.url = ''
                return None

        with self.assertRaisesRegex(RuntimeError, r'"status": "no-response"'):
            journey.exercise(NoResponsePage(), 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)

    def test_requires_a_keycloak_sign_in_form(self):
        class NoLoginForm(Page):
            def locator(self, selector):
                locator = super().locator(selector)
                if selector == '#username':
                    locator.count = lambda: 0
                return locator
        with self.assertRaisesRegex(RuntimeError, 'sign-in form'):
            journey.exercise(NoLoginForm(), 'hackathon-small.sandbox.fixture.invalid', 'p' * 40)

    def test_released_or_replaced_owner_refuses_before_reading_secrets(self):
        import chain_ownership
        active = {'schema': 1, 'environment': 'hackathon-small', 'chain_id': 'chain-123456789',
                  'deployment_generation': 'gen-1234567890abcdef', 'revision': 'a' * 40,
                  'authorization_id': 'chain-123456789'}
        class MustNotRead(Secrets):
            def read(self, name):
                raise AssertionError('secret was read')
        for current in (dict(active, status='released'),
                        dict(active, chain_id='chain-987654321', authorization_id='chain-987654321'),
                        dict(active, deployment_generation='gen-fedcba0987654321')):
            class NotCurrent(chain_ownership.ChainOwnership):
                def __init__(self, *_args, **_kwargs):
                    self.environment = 'hackathon-small'
                def read(self):
                    return current, 'v1'
            with self.subTest(current=current), self.assertRaises(chain_ownership.OwnershipConflict):
                journey.read_chain_credentials('hackathon-small', 'chain-123456789', config=ke.load(),
                    store_factory=lambda *_: Store(), state_factory=State, secret_factory=MustNotRead, owner_factory=NotCurrent)

    def test_owner_change_during_secret_read_is_refused(self):
        class OwnerChanges(CurrentOwner):
            def __init__(self, *_args, **_kwargs):
                self.calls = 0
            def require_owner(self, **identity):
                self.calls += 1
                if self.calls == 2:
                    raise ValueError('ownership changed')
                return super().require_owner(**identity)
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            journey.read_chain_credentials('hackathon-small', 'chain-123456789', config=ke.load(),
                store_factory=lambda *_: Store(), state_factory=State, secret_factory=Secrets, owner_factory=OwnerChanges)

    def test_reads_keycloak_admin_secret_only_from_a_verified_chain_generation(self):
        state, password = journey.read_chain_credentials(
            'hackathon-small', 'chain-123456789', config=ke.load(), store_factory=lambda *_: Store(),
            state_factory=State, secret_factory=Secrets, owner_factory=CurrentOwner)
        self.assertEqual(password, 'p' * 40)
        self.assertEqual(state['deployment_generation'], 'gen-1234567890abcdef')

    def test_refuses_credentials_from_an_unverified_mosip_stage(self):
        class Unverified(State):
            def read(self):
                result, etag, version = super().read()
                result['stages']['mosip'][-1][-1] = 'applied'
                return result, etag, version
        with self.assertRaisesRegex(ValueError, 'verified MOSIP'):
            journey.read_chain_credentials('hackathon-small', 'chain-123456789', config=ke.load(),
                store_factory=lambda *_: Store(), state_factory=Unverified, secret_factory=Secrets, owner_factory=CurrentOwner)


DOMAIN = 'hackathon-small.sandbox.fixture.invalid'


class JourneyRecord(unittest.TestCase):
    def record_of(self, page):
        try:
            result = journey.exercise(page, DOMAIN, 'p' * 40)
            return journey.journey_record('e1', 'chain-123456', DOMAIN, result['checks'], result['diagnostics'], []), None
        except journey.JourneyFailure as failure:
            return failure.record, failure

    def test_a_clean_journey_records_each_assertion_apart_for_page_load_and_sign_in(self):
        record, failure = self.record_of(Page())
        self.assertIsNone(failure)
        self.assertEqual(record['assertions'], {'admin_page_loaded': True, 'prereg_page_loaded': True, 'keycloak_sign_in_form_presented': True,
                                                'keycloak_admin_signed_in': True, 'keycloak_admin_api_read': True})
        keycloak = next(s for s in record['sites'] if s['site'] == 'keycloak_admin_console')
        self.assertEqual((keycloak['sign_in_form_presented'], keycloak['sign_in']), (True, 'passed'))
        admin = next(s for s in record['sites'] if s['site'] == 'admin')
        self.assertNotIn('sign_in', admin)                              # a page load never claims a sign-in
        self.assertEqual([c['path'] for c in admin['candidates']], ['/', '/admin-ui/'])
        self.assertEqual({c['status'] for c in admin['candidates']}, {200})
        self.assertFalse(record['runtime_accepted'])

    def test_a_failed_page_gives_a_record_with_the_status_and_the_sign_in_kept_separate(self):
        record, failure = self.record_of(Page('prereg.'))
        self.assertIsNotNone(failure)
        self.assertIs(failure.record, record)
        self.assertEqual((record['assertions']['admin_page_loaded'], record['assertions']['prereg_page_loaded']), (True, False))
        prereg = next(s for s in record['sites'] if s['site'] == 'prereg')
        self.assertEqual({c['status'] for c in prereg['candidates']}, {503})
        self.assertEqual(record['failures'], ['prereg page check failed'])

    def test_a_missing_sign_in_form_is_not_attempted_not_failed(self):
        class NoLoginForm(Page):
            def locator(self, selector):
                locator = super().locator(selector)
                if selector == '#username':
                    locator.count = lambda: 0
                return locator
        record, failure = self.record_of(NoLoginForm())
        keycloak = next(s for s in record['sites'] if s['site'] == 'keycloak_admin_console')
        self.assertEqual((keycloak['sign_in_form_presented'], keycloak['sign_in']), (False, 'not_attempted'))
        self.assertTrue(record['assertions']['admin_page_loaded'])

    def test_a_form_that_signs_in_badly_is_a_failed_sign_in_with_the_page_load_still_true(self):
        class BadSignIn(Page):
            def wait_for_url(self, pattern, **_):
                raise AssertionError('Keycloak returned to the login form; password=Hunter2Hunter2')
        record, failure = self.record_of(BadSignIn())
        keycloak = next(s for s in record['sites'] if s['site'] == 'keycloak_admin_console')
        self.assertEqual((keycloak['sign_in_form_presented'], keycloak['sign_in']), (True, 'failed'))
        self.assertEqual(keycloak['error_class'], 'AssertionError')
        self.assertNotIn('Hunter2', json.dumps(record))

    def test_redirects_lose_their_query_and_fragment_and_no_header_or_body_is_recorded(self):
        steps = [{'step': 'admin', 'host': 'admin.' + DOMAIN, 'candidates': [
            {'url': 'https://admin.%s/?token=abc' % DOMAIN, 'status': 302, 'redirect_target': 'https://iam.%s/auth/?code=SECRETCODE&state=x#frag' % DOMAIN,
             'headers': {'set-cookie': 'S=SECRETCOOKIE'}, 'body_prefix': 'password=Hunter2Hunter2'}]}]
        record = journey.journey_record('e1', 'chain-123456', DOMAIN, {}, steps, [])
        text = json.dumps(record)
        self.assertIn('https://iam.%s/auth/' % DOMAIN, text)
        for leaked in ('SECRETCODE', 'SECRETCOOKIE', 'token=abc', '#frag', 'Hunter2', 'set-cookie', 'body_prefix', 'headers'):
            self.assertNotIn(leaked, text)

    def test_the_record_is_retained_on_failure_and_the_journey_failure_still_propagates(self):
        kept = []
        def failing_runner(environment, chain_id):
            raise journey.JourneyFailure('Small VPN journey failed', {'schema': 1})
        with self.assertRaises(journey.JourneyFailure):
            journey.main(['--environment', 'e1', '--chain-id', 'chain-123456'], runner=failing_runner, retainer=lambda e, c, r: kept.append((e, c, r)))
        self.assertEqual(kept, [('e1', 'chain-123456', {'schema': 1})])

    def test_a_retention_failure_never_replaces_or_hides_the_journey_result(self):
        def broken(environment, chain_id, record):
            raise RuntimeError('S3 said password=Hunter2Hunter2')
        def failing_runner(environment, chain_id):
            raise journey.JourneyFailure('Small VPN journey failed', {'schema': 1})
        import io
        from unittest import mock
        with mock.patch('sys.stdout', new_callable=io.StringIO) as out, self.assertRaises(journey.JourneyFailure):
            journey.main(['--environment', 'e1', '--chain-id', 'chain-123456'], runner=failing_runner, retainer=broken)
        self.assertIn('could not be retained', out.getvalue())
        self.assertNotIn('Hunter2', out.getvalue())
        with mock.patch('sys.stdout', new_callable=io.StringIO) as out:
            journey.main(['--environment', 'hackathon-small', '--chain-id', 'chain-123456'],
                         runner=lambda e, c: {'checks': {}, 'diagnostics': [], 'runtime_accepted': False}, retainer=broken)
        self.assertIn('"runtime_accepted": false', out.getvalue())            # a clean journey still prints its result when retention fails


if __name__ == '__main__':
    unittest.main()


class LayerAndFormEvidence(unittest.TestCase):
    """Retained-shape fixtures from chain 44888146256: the admin and prereg hosts answered 404 with only `server: nginx`
    and an empty body; the Keycloak console answered 200 through Envoy with a script shell and no form at DOMContentLoaded."""
    def steps(self, headers, status, body_bytes):
        return [{'step': 'admin', 'host': 'admin.' + DOMAIN, 'candidates': [
            {'url': 'https://admin.%s/' % DOMAIN, 'status': status, 'headers': headers, 'body_bytes': body_bytes}]}]

    def row(self, headers, status=404, body_bytes=0):
        record = journey.journey_record('e1', 'chain-123456', DOMAIN, {}, self.steps(headers, status, body_bytes), [])
        return record['sites'][0]['candidates'][0]

    def test_nginx_only_with_no_envoy_header_is_labelled_as_not_reaching_istio(self):
        row = self.row({'server': 'nginx'})
        self.assertEqual((row['server'], row['envoy_header_present'], row['layer'], row['body_bytes']),
                         ('nginx', False, 'nginx_answered_no_envoy_header', 0))

    def test_an_envoy_header_marks_the_mesh_as_having_handled_it(self):
        row = self.row({'server': 'nginx', 'x-envoy-upstream-service-time': '22'}, 200, 4096)
        self.assertEqual((row['envoy_header_present'], row['layer']), (True, 'istio_envoy_handled'))

    def test_no_header_value_cookie_or_body_text_is_carried_into_the_record(self):
        row = self.row({'server': 'nginx/1.2 SECRETSERVER token=abc', 'set-cookie': 'S=SECRETCOOKIE', 'x-envoy-upstream-service-time': '9'})
        text = json.dumps(row)
        self.assertIsNone(row['server'])                       # not a plain product token
        for leaked in ('SECRETSERVER', 'SECRETCOOKIE', 'token=abc', 'set-cookie'):
            self.assertNotIn(leaked, text)

    def test_a_form_that_appears_only_after_the_script_redirect_is_found_and_the_wait_is_recorded(self):
        class Delayed(Page):
            ready = False
            def wait_for_selector(self, selector, timeout=None):
                self.ready = True
            def locator(self, selector):
                locator = super().locator(selector)
                if selector == '#username':
                    locator.count = lambda: int(self.ready)
                return locator
        page = Delayed()
        result = journey.exercise(page, DOMAIN, 'p' * 40)
        self.assertTrue(result['checks']['keycloak_admin_signed_in'])
        waits = [c['form_wait'] for step in result['diagnostics'] if step['step'] == 'Keycloak admin sign-in' for c in step['candidates']]
        self.assertIn('present_after_wait', waits)

    def test_a_form_that_never_appears_is_recorded_as_absent_after_the_wait(self):
        waited = []
        class Never(Page):
            def wait_for_selector(self, selector, timeout=None):
                waited.append(timeout)
                raise TimeoutError('no form')
            def locator(self, selector):
                locator = super().locator(selector)
                if selector == '#username':
                    locator.count = lambda: 0
                return locator
        with self.assertRaises(journey.JourneyFailure) as caught:
            journey.exercise(Never(), DOMAIN, 'p' * 40)
        keycloak = next(s for s in caught.exception.record['sites'] if s['site'] == 'keycloak_admin_console')
        self.assertEqual({c['form_wait'] for c in keycloak['candidates'] if c['status'] == 200}, {'absent_after_wait'})
        self.assertEqual(keycloak['sign_in'], 'not_attempted')
        self.assertTrue(waited and all(t == journey.FORM_WAIT_MS for t in waited))
        self.assertEqual(keycloak['candidates'][0]['page_title'], 'Sign in to master')

    def portals(self, on):
        import kit_environments as ke
        config = ke.load()
        config['environments']['hackathon-small']['optional_groups']['portals'] = on
        return config

    def test_the_shipped_hackathon_baseline_follows_the_track_2_spec_and_checks_neither_portal_page(self):
        self.assertEqual(set(journey.profile_exclusions('hackathon-small')), {'admin', 'prereg'})
        self.assertEqual(journey.checked_sites('hackathon-small'), ())
        self.assertEqual(journey.checked_sites('sandboxkit'), ('admin', 'prereg'))       # RDI keeps both checks
        self.assertEqual(journey.checked_sites('hackathon-small', self.portals(True)), ('admin', 'prereg'))   # the optional capability is intact

    def test_with_the_portals_group_off_admin_and_prereg_are_marked_not_deployed_without_changing_the_result(self):
        off = self.portals(False)
        self.assertEqual(set(journey.profile_exclusions('hackathon-small', off)), {'admin', 'prereg'})
        record, failure = JourneyRecord.record_of(self, Page('prereg.'))
        before = json.dumps(record['failures']), dict(record['assertions'])
        journey.annotate_profile(record, 'hackathon-small', off)
        sites = {s['site']: s for s in record['sites']}
        self.assertFalse(sites['admin']['deployed_by_profile'])
        self.assertFalse(sites['prereg']['deployed_by_profile'])
        self.assertTrue(sites['keycloak_admin_console']['deployed_by_profile'])
        self.assertIn('portals optional group is off', sites['admin']['profile_note'])
        self.assertEqual((json.dumps(record['failures']), record['assertions']), before)

    def test_the_reference_environment_expects_all_three_journeys_and_the_page_checks_do_not_depend_on_captcha(self):
        self.assertEqual(journey.profile_exclusions('sandboxkit'), {})                 # admin and prereg are in scope for the reference profile
        result = journey.exercise(Page(), DOMAIN, 'p' * 40)                              # admin, prereg and Keycloak admin sign-in, all three
        self.assertEqual(set(result['checks']), {'admin_page_loaded', 'prereg_page_loaded', 'keycloak_admin_signed_in', 'keycloak_admin_api_read'})
        self.assertEqual(journey.CANDIDATE_PATHS['prereg'][0], '/pre-registration-ui/')   # the page, not the CAPTCHA widget or its provider
        record = journey.annotate_profile(journey.journey_record('sandboxkit', 'chain-123456', DOMAIN, result['checks'], result['diagnostics'], []), 'sandboxkit')
        self.assertTrue(all(site['deployed_by_profile'] for site in record['sites']))

    def test_a_journey_without_portal_pages_visits_only_keycloak_and_records_them_as_not_applicable(self):
        page = Page()
        result = journey.exercise(page, DOMAIN, 'p' * 40, ())
        self.assertEqual(result['sites_checked'], ['iam'])
        self.assertEqual(set(result['checks']), {'keycloak_admin_signed_in', 'keycloak_admin_api_read'})
        self.assertFalse([u for u in page.visited if '//admin.' in u or '//prereg.' in u])
        record = journey.journey_record('hackathon-small', 'chain-123456', DOMAIN, result['checks'], result['diagnostics'], [], ())
        self.assertEqual(record['assertions'], {'admin_page_loaded': None, 'prereg_page_loaded': None, 'keycloak_sign_in_form_presented': True,
                                                'keycloak_admin_signed_in': True, 'keycloak_admin_api_read': True})
        self.assertEqual(record['failures'], [])
        self.assertEqual([s['site'] for s in record['sites']], ['keycloak_admin_console'])
        import sites_summary
        rows = {r['name']: r for r in sites_summary.rows(result, DOMAIN)}
        self.assertEqual(rows['Admin console']['loaded'], 'not deployed in this profile')
        self.assertEqual(rows['Pre-registration']['loaded'], 'not deployed in this profile')
        self.assertIs(rows['Keycloak admin console']['loaded'], True)
        self.assertIn('not deployed in this profile', sites_summary.render(result, 'hackathon-small', 'chain-123456', DOMAIN))

    def test_a_missing_keycloak_still_fails_a_journey_that_checks_no_portal_page(self):
        class NoLogin(Page):
            def locator(self, selector):
                locator = super().locator(selector)
                if selector == '#username':
                    locator.count = lambda: 0
                return locator
        with self.assertRaises(journey.JourneyFailure) as caught:
            journey.exercise(NoLogin(), DOMAIN, 'p' * 40, ())
        self.assertIn('Keycloak admin sign-in form was not presented', str(caught.exception))
        self.assertIsNone(caught.exception.record['assertions']['admin_page_loaded'])

    def test_the_readiness_wait_asks_only_for_the_hosts_the_journey_will_check(self):
        class Recorder:
            def __init__(self): self.urls = []
            def goto(self, url, **_):
                self.urls.append(url)
                return Response(200)
        for sites, expected in (((), ['iam']), (('admin', 'prereg'), ['admin', 'prereg', 'iam'])):
            recorder = Recorder()
            journey.wait_until_served(recorder, DOMAIN, sites=sites, sleep=lambda _: None)
            self.assertEqual([u.split('//')[1].split('.')[0] for u in recorder.urls], expected)

    def test_turning_the_portals_group_on_makes_the_journey_expect_both_pages(self):
        import kit_environments as ke
        config = ke.load()
        config['environments']['hackathon-small']['optional_groups']['portals'] = True
        self.assertEqual(journey.profile_exclusions('hackathon-small', config), {})
        config['environments']['hackathon-small']['optional_groups']['portals'] = False
        self.assertEqual(set(journey.profile_exclusions('hackathon-small', config)), {'admin', 'prereg'})
        config['environments']['hackathon-small']['optional_groups']['portals'] = True
        record = journey.annotate_profile(journey.journey_record('hackathon-small', 'chain-123456', DOMAIN, {}, [{'step': 'admin', 'host': 'admin.' + DOMAIN, 'candidates': []}], []),
                                          'hackathon-small', config)
        self.assertTrue(record['sites'][0]['deployed_by_profile'])

    def test_an_environment_with_no_selection_file_claims_nothing(self):
        self.assertEqual(journey.profile_exclusions('no-such-environment'), {})
