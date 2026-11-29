#!/usr/bin/env python3
"""Run the default admin, pre-registration and Keycloak admin-console VPN check."""
import argparse
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from urllib.parse import urlparse

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))


class JourneyFailure(RuntimeError):
    """A journey assertion failed; `record` is the structured, sanitized account of what was loaded and what was signed in."""
    def __init__(self, message, record=None):
        super().__init__(message)
        self.record = record


def _page_assertion(checks, site, sites_checked):
    """True or False for a page the profile selects; None (not applicable) for one it does not deploy, so an absent portal is never a failure and never a pass."""
    if sites_checked is not None and site not in sites_checked:
        return None
    return bool(checks.get(site + '_page_loaded'))


def _path_of(url):
    return urlparse(str(url or '')).path or '/'


PAGE_SITES = ('admin', 'prereg')      # the two portal pages; the Keycloak admin console is always checked


def journey_record(environment, chain_id, domain, checks, diagnostics, failures, sites_checked=None):
    """Per site: the URL host and path, the response status, the redirect destination (no query or fragment), and which assertion
    passed or failed. Page load and authenticated sign-in are separate assertions and are never merged. No header, body or token."""
    sites = []
    for step in diagnostics:
        name = step.get('step')
        rows = [{'path': _path_of(c.get('url')), 'status': c.get('status'),
                 'redirect_destination': _safe_url(c.get('redirect_target')) if c.get('redirect_target') else None,
                 'error_class': (c.get('error') or '').split(':')[0][:40] or None,
                 **_layer_evidence(c),
                 **({'sign_in_form_present': bool(c.get('sign_in_form_present'))} if 'sign_in_form_present' in c else {}),
                 **({'form_wait': c['form_wait'], 'page_path_after_wait': c.get('page_path_after_wait'),
                     'page_title': c.get('page_title')} if 'form_wait' in c else {})}
                for c in step.get('candidates', [])][:8]
        site = {'site': 'keycloak_admin_console' if name == 'Keycloak admin sign-in' else name, 'host': step.get('host'), 'candidates': rows}
        if name == 'Keycloak admin sign-in':
            site['sign_in_form_presented'] = any(r.get('sign_in_form_present') for r in rows)
            site['sign_in'] = 'passed' if checks.get('keycloak_admin_signed_in') else ('failed' if site['sign_in_form_presented'] else 'not_attempted')
            site['final_url'] = _safe_url(step.get('final_url')) if step.get('final_url') else None
            if isinstance(step.get('admin_api_read'), dict):
                site['admin_api_read'] = {k: step['admin_api_read'].get(k) for k in ('grant_status', 'clients_status', 'client_count', 'named_clients_present', 'passed', 'error_class')}
            if isinstance(step.get('login_response'), dict):
                response = step['login_response']
                site['login_response'] = {'status': response.get('status'), 'redirect_destination': _safe_url(response.get('redirect_target')) if response.get('redirect_target') else None}
            if step.get('error'):
                site['error_class'] = str(step['error']).split(':')[0][:40]
        sites.append(site)
    return {'schema': 1, 'environment': environment, 'chain_id': chain_id, 'domain': domain,
            'sites_checked': list(PAGE_SITES if sites_checked is None else sites_checked) + ['iam'],
            'assertions': {'admin_page_loaded': _page_assertion(checks, 'admin', sites_checked), 'prereg_page_loaded': _page_assertion(checks, 'prereg', sites_checked),
                           'keycloak_sign_in_form_presented': any(s.get('sign_in_form_presented') for s in sites),
                           'keycloak_admin_signed_in': bool(checks.get('keycloak_admin_signed_in')),
                           'keycloak_admin_api_read': bool(checks.get('keycloak_admin_api_read'))},
            'failures': [_safe_text(f, 120) for f in failures][:8], 'sites': sites, 'runtime_accepted': False}


LAYER_LABELS = {'envoy': 'istio_envoy_handled', 'nginx': 'nginx_answered_no_envoy_header', 'other': 'layer_not_identified'}
SERVER_TOKEN = re.compile(r'^[a-z0-9][a-z0-9._-]{0,39}$')
FORM_WAIT_MS = 15000


def _layer_evidence(candidate):
    """Fixed-vocabulary account of which hop answered: the server token (only if it is a plain product token), whether an Envoy
    header was present, the response size and a fixed layer label. No header value, body text or cookie is carried over."""
    headers = candidate.get('headers') if isinstance(candidate.get('headers'), dict) else {}
    server = str(headers.get('server', '')).lower()
    envoy = any(str(key).startswith('x-envoy-') for key in headers) or 'envoy' in server
    label = 'envoy' if envoy else ('nginx' if 'nginx' in server else 'other')
    size = candidate.get('body_bytes')
    return {'server': server if SERVER_TOKEN.match(server) else None, 'envoy_header_present': envoy,
            'layer': LAYER_LABELS[label], 'body_bytes': size if isinstance(size, int) and 0 <= size < 10**9 else None}


def profile_exclusions(environment, config=None):
    """Sites the environment's profile selection deliberately does not deploy ({} when the profile has no selection file)."""
    import kit_environments as ke
    import profile_selection as ps
    try:
        declared = ke.environment(environment, config)
        selection = ps.for_environment(declared, ps.load(declared['profile']))
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    kept = ps.kept_names(selection)
    reasons = {}
    for site, release in (('admin', 'admin-ui'), ('prereg', 'prereg-ui')):
        if release in kept:
            continue
        member = next((c for c in selection['components'] if c['name'] == release), None)
        if member is not None and member.get('group'):
            reasons[site] = 'not deployed: the %s optional group is off for this environment' % member['group']
        else:
            reasons[site] = 'excluded by the %s profile selection (%s)' % (declared['profile'], (selection.get('excluded') or {}).get(release, 'not selected'))
    return reasons


def annotate_profile(record, environment, config=None):
    """Mark each site the profile does not deploy, so an absent page is not read as a routing fault. Pass or fail is unchanged."""
    exclusions = profile_exclusions(environment, config)
    for site in record.get('sites', []):
        site['deployed_by_profile'] = site.get('site') not in exclusions
        if site.get('site') in exclusions:
            site['profile_note'] = _safe_text(exclusions[site['site']], 160)
    return record


def checked_sites(environment, config=None):
    """The portal pages this environment's profile deploys and the journey therefore checks: both for the reference profile and for a selection with the portals group on, none
    for the Hackathon baseline (the Track 2 specification skips Pre-Registration and Administration entirely). A page that is not deployed is never checked, never passed and never failed."""
    excluded = profile_exclusions(environment, config)
    return tuple(site for site in PAGE_SITES if site not in excluded)


MAX_DIAGNOSTIC_VALUE = 180
MAX_DIAGNOSTIC = 14000
MAX_DIAGNOSTIC_HEADERS = 8
DIAGNOSTIC_HEADERS = ('server', 'via', 'location')
CANDIDATE_PATHS = {
    # Pinned admin-ui chart configMap sets adminUrl "/" and NGINX serves location /.
    'admin': ('/', '/admin-ui/'),
    # Pinned prereg-ui values set the probe and Istio prefix to /pre-registration-ui/.
    'prereg': ('/pre-registration-ui/', '/'),
    # Pinned Keycloak chart ingress is /; MOSIP's locked external DSF sets public base /auth.
    # Keep the current console path plus root-context fallbacks as runtime candidates.
    'iam': ('/auth/admin/master/console/', '/admin/master/console/', '/auth/', '/'),
}
SECRET_VALUE = re.compile(r'(?i)(bearer\s+)[^\s,;]+|((?:token|secret|password|passwd|authorization|code)=)[^&\s]+')


def _safe_text(value, limit=MAX_DIAGNOSTIC_VALUE):
    """Bound and redact text that may contain response credentials or user data."""
    value = SECRET_VALUE.sub(lambda match: (match.group(1) or '') + '[redacted]' if match.group(1)
                             else match.group(2) + '[redacted]', str(value))
    return ' '.join(value.split())[:limit]


def _safe_url(value):
    parsed = urlparse(str(value or ''))
    if not parsed.hostname:
        return _safe_text(parsed.path or '/') if str(value or '').startswith('/') else 'unavailable'
    # Queries and fragments can carry authorization codes or session material.
    return _safe_text(parsed._replace(netloc=parsed.hostname, query='', fragment='').geturl())


def _resolved_ips(host):
    try:
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return []
    return list(dict.fromkeys(row[4][0] for row in rows))[:4]


def _headers(response):
    source = getattr(response, 'headers', {}) or {}
    selected = [(key.lower(), value) for key, value in source.items()
                if key.lower() in DIAGNOSTIC_HEADERS or key.lower().startswith('x-envoy-')]
    result = {}
    for key, value in selected[:MAX_DIAGNOSTIC_HEADERS]:
        result[key] = _safe_url(value) if key == 'location' else _safe_text(value, 140)
    return result


def _likely_layer(headers, status):
    server = headers.get('server', '').lower()
    via = headers.get('via', '').lower()
    if any(key.startswith('x-envoy-') for key in headers) or 'envoy' in server or 'envoy' in via:
        return 'Istio Envoy handled the request; an upstream application may have originated the response'
    if ('nginx' in server or 'nginx' in via) and str(status) == '404':
        return 'Main NGINX default is plausible; nginx alone cannot exclude an app proxy'
    if 'nginx' in server or 'nginx' in via:
        return 'NGINX or an app behind NGINX; headers do not identify the exact hop'
    if status in (200, 201, 204):
        return 'application or upstream likely answered; proxy headers are inconclusive'
    return 'unknown from returned headers'


def _capture(page, name, url):
    host = urlparse(url).hostname or 'unknown-host'
    item = {'step': name, 'url': _safe_url(url), 'host': host, 'resolved_ips': _resolved_ips(host),
            'status': 'no-response', 'redirect_target': None, 'headers': {},
            'body_prefix': '', 'likely_layer_guess': 'unknown from returned headers'}
    try:
        response = page.goto(url, wait_until='domcontentloaded', timeout=PAGE_TIMEOUT_SECONDS * 1000)
    except Exception as exc:
        item['error'] = _safe_text(type(exc).__name__ + ': ' + str(exc))
        final_url = getattr(page, 'url', '')
    else:
        item['status'] = 'no-response' if response is None else getattr(response, 'status', 'unknown')
        item['headers'] = _headers(response) if response is not None else {}
        if response is not None:
            try:
                body = response.text()
                item['body_bytes'] = len(str(body).encode('utf-8', 'replace'))
                item['body_prefix'] = _safe_text(body, 180)
            except Exception as exc:
                item['body_prefix'] = '[body unavailable: ' + _safe_text(type(exc).__name__, 40) + ']'
        final_url = getattr(page, 'url', '')
        location = item['headers'].get('location')
        if location:
            item['redirect_target'] = _safe_url(location)
    final_safe = _safe_url(final_url)
    if final_url and final_safe != item['url'] and item['redirect_target'] is None:
        item['redirect_target'] = final_safe
    item['likely_layer_guess'] = _likely_layer(item['headers'], item['status'])
    return item, response if 'response' in locals() else None


def _is_successful_page(item, name, domain, response):
    final_host = urlparse(item.get('redirect_target') or item['url']).hostname
    return (item['status'] == 200 and final_host in (name + '.' + domain, 'iam.' + domain) and
            getattr(response, 'headers', {}).get('content-type', '').lower().startswith('text/html'))


def _await_sign_in_form(page, item):
    """The admin console is a script-driven page: the first response is a shell and the login form appears after a redirect, so a
    count taken at DOMContentLoaded cannot tell 'no form' from 'not yet'. Wait a bounded time, then record what the page is."""
    present = False
    try:
        present = bool(page.locator('#username').count())
        if present:
            item['form_wait'] = 'present_immediately'
        elif item.get('status') == 200 and hasattr(page, 'wait_for_selector'):
            try:
                page.wait_for_selector('#username', timeout=FORM_WAIT_MS)
                present = bool(page.locator('#username').count())
            except Exception:
                present = False
            item['form_wait'] = 'present_after_wait' if present else 'absent_after_wait'
        else:
            item['form_wait'] = 'not_waited'
    except Exception:
        present = False
        item['form_wait'] = 'check_failed'
    item['sign_in_form_present'] = present
    if item.get('status') == 200:
        item['page_path_after_wait'] = _path_of(_safe_url(getattr(page, 'url', '')))
        try:
            item['page_title'] = _safe_text(page.title(), 60)
        except Exception:
            item['page_title'] = None


READINESS_SECONDS = 600
READINESS_INTERVAL = 15
READINESS_REQUEST_SECONDS = 30
PAGE_TIMEOUT_SECONDS = 90


def wait_until_served(page, domain, *, sites=PAGE_SITES, seconds=READINESS_SECONDS, interval=READINESS_INTERVAL, sleep=time.sleep, clock=time.monotonic):
    """Wait, bounded, until the three hosts answer below 500, and say how long it took. It judges nothing.

    The journey follows a resume, when the hosts are running again but the workloads behind them are still returning; its first page load has one 90 second attempt and no
    retry, so a stale 502 or 503 would fail it for a reason that is not the journey's. Whether or not the hosts become ready, the journey runs afterwards and makes every
    assertion itself; a host that never answers is reported here and then fails there.

    The wait never outlasts `seconds` by more than the clock's own resolution: the deadline is checked before every request, and each request is capped by what is left."""
    urls = ['https://%s.%s%s' % (name, domain, CANDIDATE_PATHS[name][0]) for name in tuple(sites) + ('iam',)]
    started = clock()
    deadline = started + seconds
    attempts = 0
    while True:
        attempts += 1
        statuses = {}
        for url in urls:
            host = url.split('//', 1)[1].split('.', 1)[0]
            timeout_ms = int(min(READINESS_REQUEST_SECONDS, deadline - clock()) * 1000)
            if timeout_ms < 1:                  # a timeout that rounds to 0 means NO timeout to Playwright: too little time left to ask is not a reason to wait forever
                statuses[host] = 'not_tried_deadline'
                continue
            try:
                response = page.goto(url, wait_until='domcontentloaded', timeout=timeout_ms)
                statuses[host] = getattr(response, 'status', None)
            except Exception as error:
                statuses[host] = type(error).__name__
        ready = all(isinstance(value, int) and value < 500 for value in statuses.values())
        remaining = deadline - clock()
        if not ready and remaining > 0:
            sleep(min(interval, remaining))
        if ready or deadline - clock() <= 0:             # the last measured statuses are reported; a round that could try nothing is not opened
            return {'ready': ready, 'attempts': attempts, 'waited_seconds': int(clock() - started), 'last_statuses': statuses}


def worst_case_journey_seconds():
    """What `exercise` can take when every wait runs to its limit: each candidate page load, the form wait on each Keycloak candidate, the console load and the redirect wait."""
    pages = sum(len(paths) for paths in CANDIDATE_PATHS.values())
    return pages * PAGE_TIMEOUT_SECONDS + len(CANDIDATE_PATHS['iam']) * (FORM_WAIT_MS // 1000) + 2 * PAGE_TIMEOUT_SECONDS


REALM = 'mosip'
ADMIN_CLIENTS = ('mosip-admin-client', 'mosip-prereg-client')   # clients the deployment's Keycloak client set creates; named, never read for their secrets


def keycloak_admin_api_read(page, domain, password):
    """A real authenticated action, separate from the page loads and the console sign-in: with the admin credential the browser context obtains a token and READS the
    `mosip` realm's client list through the Keycloak admin REST API. Passes only on HTTP 200 for both calls and at least one client. The token, the response body and every
    client secret stay in this function: the record holds statuses, a count and whether two named clients exist."""
    host = 'https://iam.' + domain
    record = {'grant_status': None, 'clients_status': None, 'client_count': None, 'named_clients_present': None, 'passed': False}
    try:
        token = page.request.post(host + '/auth/realms/master/protocol/openid-connect/token', form={
            'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'admin', 'password': password}, timeout=PAGE_TIMEOUT_SECONDS * 1000)
        record['grant_status'] = token.status
        access = token.json().get('access_token') if token.status == 200 else None
        if not isinstance(access, str) or not access:
            return record
        clients = page.request.get(host + '/auth/admin/realms/%s/clients?max=500' % REALM, headers={'Authorization': 'Bearer ' + access}, timeout=PAGE_TIMEOUT_SECONDS * 1000)
        record['clients_status'] = clients.status
        rows = clients.json() if clients.status == 200 else None
        if isinstance(rows, list):
            names = {row.get('clientId') for row in rows if isinstance(row, dict)}
            record['client_count'] = len(rows)
            record['named_clients_present'] = {name: name in names for name in ADMIN_CLIENTS}
            record['passed'] = bool(rows)
    except Exception as exc:
        record['error_class'] = _safe_text(type(exc).__name__, 40)
    return record


def exercise(page, domain, password, sites=PAGE_SITES):
    """Probe every candidate path for all three hosts and report bounded evidence."""
    diagnostics = []
    failures = []
    results = {}
    for name in sites:
        candidates = []
        successful = False
        for path in CANDIDATE_PATHS[name]:
            item, response = _capture(page, name, 'https://' + name + '.' + domain + path)
            candidates.append(item)
            successful = _is_successful_page(item, name, domain, response) or successful
        diagnostics.append({'step': name, 'host': name + '.' + domain, 'candidates': candidates})
        if successful:
            results[name + '_page_loaded'] = True
        else:
            failures.append(name + ' page check failed')

    iam_host = 'iam.' + domain
    keycloak_candidates = []
    console_url = None
    for path in CANDIDATE_PATHS['iam']:
        item, _ = _capture(page, 'Keycloak admin sign-in', 'https://' + iam_host + path)
        _await_sign_in_form(page, item)
        keycloak_candidates.append(item)
        if item['sign_in_form_present'] and console_url is None:
            console_url = item['url']
    keycloak = {'step': 'Keycloak admin sign-in', 'host': iam_host,
                'candidates': keycloak_candidates}
    diagnostics.append(keycloak)
    if console_url:
        observed_responses = []
        listener = None
        if hasattr(page, 'on'):
            listener = lambda item: observed_responses.append(item) if getattr(
                getattr(item, 'request', None), 'resource_type', None) == 'document' else None
            page.on('response', listener)
        try:
            page.goto(console_url, wait_until='domcontentloaded', timeout=PAGE_TIMEOUT_SECONDS * 1000)
            page.locator('#username').fill('admin')
            page.locator('#password').fill(password)
            page.locator('#kc-login').click()
            page.wait_for_url('**/auth/admin/master/console/**', timeout=PAGE_TIMEOUT_SECONDS * 1000)
            if (urlparse(page.url).hostname != 'iam.' + domain or
                    '/auth/admin/master/console' not in page.url):
                raise RuntimeError('Keycloak admin sign-in did not reach the console')
            results['keycloak_admin_signed_in'] = True
            keycloak['admin_api_read'] = keycloak_admin_api_read(page, domain, password)
            if keycloak['admin_api_read']['passed']:
                results['keycloak_admin_api_read'] = True
            else:
                failures.append('Keycloak admin API read failed')
        except Exception as exc:
            keycloak['error'] = _safe_text(type(exc).__name__ + ': ' + str(exc))
            failures.append('Keycloak admin sign-in failed')
        finally:
            if listener is not None and hasattr(page, 'off'):
                page.off('response', listener)
            keycloak['final_url'] = _safe_url(getattr(page, 'url', ''))
            if observed_responses:
                login_response = observed_responses[-1]
                request_url = getattr(getattr(login_response, 'request', None), 'url', console_url)
                keycloak['login_response'] = {
                    'url': _safe_url(request_url),
                    'host': urlparse(request_url).hostname or 'unknown-host',
                    'resolved_ips': _resolved_ips(urlparse(request_url).hostname or ''),
                    'status': getattr(login_response, 'status', 'unknown'),
                    'redirect_target': _headers(login_response).get('location'),
                    'headers': _headers(login_response),
                    'likely_layer_guess': _likely_layer(_headers(login_response), getattr(login_response, 'status', 'unknown')),
                }
    else:
        failures.append('Keycloak admin sign-in form was not presented at any candidate path')

    if failures:
        rendered = json.dumps({'failures': failures, 'steps': diagnostics}, sort_keys=True)
        if len(rendered) > MAX_DIAGNOSTIC:
            # Preserve every candidate and its identifying result if header/body text is unusually large.
            compact = []
            for step in diagnostics:
                rows = []
                for row in step.get('candidates', []):
                    rows.append({key: row.get(key) for key in
                                 ('step', 'url', 'host', 'resolved_ips', 'status', 'redirect_target',
                                  'headers', 'body_prefix', 'likely_layer_guess', 'sign_in_form_present')})
                compact.append({'step': step['step'], 'host': step.get('host'), 'candidates': rows})
            rendered = json.dumps({'failures': failures, 'steps': compact}, sort_keys=True)
        raise JourneyFailure('Small VPN journey failed; routing diagnostics: ' + rendered[:MAX_DIAGNOSTIC],
                             journey_record(None, None, domain, results, diagnostics, failures, sites))
    return {'checks': results, 'diagnostics': diagnostics, 'sites_checked': list(sites) + ['iam'], 'runtime_accepted': False}


def read_chain_bundle(environment, chain_id, *, config=None, store_factory=None,
                      state_factory=None, secret_factory=None, owner_factory=None):
    """(chain state, generated credential bundle) of a verified deployment, from its protected SSE-KMS store."""
    import chain_authorization_dispatch as dispatch
    import chain_secret_store
    import chain_ownership
    import chain_state_store
    import kit_environments as ke

    config = config or ke.load()
    store = (store_factory or dispatch.authorization_store)(environment, config)
    record, _, _ = store.read(chain_id)
    common = (store.client, store.bucket, store.account_id, store.kms_key_arn, environment)
    verifier = {'storage_protection_verifier': store.storage_protection_verifier}
    state, _, _ = (state_factory or chain_state_store.ChainStateStore)(*common, chain_id, **verifier).read()
    if (record.get('id') != chain_id or state.get('chain_id') != chain_id or
            state.get('revision') != record.get('commit') or
            not state.get('stages', {}).get('mosip') or state['stages']['mosip'][-1][-1] != 'verified'):
        raise ValueError('Journey requires this chain commit and a verified MOSIP stage')
    # Check ownership around the secret read. This rejects an observed release
    # or replacement, but is not atomic with a concurrent lifecycle operation.
    owner = (owner_factory or chain_ownership.ChainOwnership)(*common, **verifier)
    identity = dict(chain_id=chain_id, deployment_generation=state['deployment_generation'],
                    revision=state['revision'], authorization_id=chain_id)
    owner.require_owner(**identity)
    secrets_store = (secret_factory or chain_secret_store.ChainSecretStore)(
        *common, state['deployment_generation'], **verifier)
    raw, _ = secrets_store.read('runner-inputs')
    owner.require_owner(**identity)
    return state, json.loads(raw)


def read_chain_credentials(environment, chain_id, *, config=None, store_factory=None,
                           state_factory=None, secret_factory=None, owner_factory=None):
    """Read the chain generation's retained Keycloak password from its protected SSE-KMS store."""
    state, bundle = read_chain_bundle(environment, chain_id, config=config, store_factory=store_factory,
                                      state_factory=state_factory, secret_factory=secret_factory, owner_factory=owner_factory)
    # The main cluster's IAM Keycloak (iam.<domain>) takes the external layer's admin password
    # (build_external_inputs / profile_external_inputs: auth.adminPassword). `main_generated` is the Observation
    # Keycloak's, a different value, so it would be rejected there.
    password = bundle.get('external_generated', {}).get('keycloak_admin_password') if isinstance(bundle, dict) else None
    if not isinstance(password, str) or len(password) < 32:
        raise ValueError('Protected Keycloak admin credential is unavailable')
    return state, password


def run(environment, chain_id, *, config=None, browser_factory=None, store_factory=None,
        state_factory=None, secret_factory=None):
    import kit_environments as ke

    env = ke.environment(environment, config)
    _, password = read_chain_credentials(environment, chain_id, config=config,
        store_factory=store_factory, state_factory=state_factory, secret_factory=secret_factory)
    browser_factory = browser_factory or _playwright_browser
    with browser_factory() as page:
        sites = checked_sites(environment, config)
        readiness = wait_until_served(page, env['domain'], sites=sites)
        # stderr, never stdout: the workflow tees stdout into journey-result.json, which the summary parses as one document
        print(json.dumps({'readiness': readiness}, sort_keys=True), file=sys.stderr, flush=True)
        return {'environment': environment, 'chain_id': chain_id, 'readiness': readiness,
                **exercise(page, env['domain'], password, sites)}


def _playwright_browser():
    from playwright.sync_api import sync_playwright

    class BrowserPage:
        def __enter__(self):
            self.playwright = sync_playwright().start()
            self.browser = self.playwright.chromium.launch(headless=True)
            self.page = self.browser.new_page()
            return self.page

        def __exit__(self, *_):
            self.browser.close()
            self.playwright.stop()

    return BrowserPage()


def retain_record(environment, chain_id, record, attempt=1):
    """Keep the sanitized record in the protected store under the chain, stage and attempt (vpn-journey, diagnostics, <attempt>)."""
    import tempfile
    import chain_authorization_dispatch as dispatch
    import chain_stage_output
    import diag_safety
    import kit_environments as ke
    record = annotate_profile(dict(record, environment=environment, chain_id=chain_id), environment)
    with tempfile.TemporaryDirectory(prefix='journey-record-') as directory:
        Path(directory, 'journey-record.json').write_bytes(diag_safety.cap_json(record))
        return chain_stage_output.retain(environment, chain_id, 'vpn-journey', 'diagnostics', attempt, directory, ['journey-record.json'],
                                         store=dispatch.authorization_store(environment, ke.load()))


def main(argv=None, runner=None, retainer=None):
    import diag_safety
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--attempt', type=int, default=1)
    args = parser.parse_args(argv)
    os.umask(0o077)
    import credential_redaction
    credential_redaction.configure_or_protected()
    keep = retainer or retain_record
    retainer = keep if args.attempt == 1 else (lambda environment, chain_id, record: keep(environment, chain_id, record, args.attempt))
    try:
        result = (runner or run)(args.environment, args.chain_id)
    except JourneyFailure as failure:
        if failure.record is not None:
            try:                      # keeping the record must never replace the journey's own failure
                retainer(args.environment, args.chain_id, failure.record)
            except Exception as error:
                print('Journey record could not be retained (%s)' % diag_safety.fixed_label(type(error).__name__.lower(), 'error'))
        import public_facts
        if public_facts.required():            # the failure text holds page and error text; the protected record keeps it
            print('Journey failed: ' + public_facts.text(str(failure)), file=sys.stderr)
            raise SystemExit(1)
        raise
    try:
        from kit_environments import environment as env_row
        domain = env_row(args.environment)['domain']
        retainer(args.environment, args.chain_id, journey_record(args.environment, args.chain_id, domain, result.get('checks', {}), result.get('diagnostics', []), [],
                                  tuple(s for s in result.get('sites_checked', PAGE_SITES) if s != 'iam')))
    except Exception as error:
        print('Journey record could not be retained (%s)' % diag_safety.fixed_label(type(error).__name__.lower(), 'error'))
    import public_facts
    print(json.dumps(public_facts.scrub(result), sort_keys=True))


if __name__ == '__main__':
    raise SystemExit(main())
