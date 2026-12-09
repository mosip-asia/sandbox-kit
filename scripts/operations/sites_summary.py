#!/usr/bin/env python3
"""(No workflow runs the browser journey any more; kept for old records.) The "Sites and sign-ins" summary of a journey run: what a person can open, whether it stays up, and what was verified.

It is built only from the journey's own result (`small_vpn_journey.exercise`): the pages that loaded and the sign-ins that
succeeded. It never reads a credential store, prints no password, header or query string, and reports a sign-in as
verified only for the one the journey really performed (the Keycloak admin console). Everything else is "not tested".

The lifecycle is reported in two separate parts. What happens to the environment comes from the operation that was dispatched
(`deploy` keeps it, `start` is a rehearsal that tears it down, `resume` and `verify` act on a kept deployment) together with this
journey's outcome; the Actions event file holds the dispatch inputs. Observed final availability comes only from an independent
inventory taken after teardown or retention; without one it says "not observed". The summary never states "available" or "not
available" as a completed result on the strength of the plan.
"""
import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import site_catalog

SITES = (
    ('admin', 'Admin console', 'admin_page_loaded', None, 'Administrators manage MOSIP data and users.'),
    ('prereg', 'Pre-registration', 'prereg_page_loaded', None, 'Residents book an appointment and register online.'),
    ('iam', 'Keycloak admin console', None, 'keycloak_admin_signed_in', 'Administrators manage identity and access for the main cluster.'),
)


def _clean(url):
    parsed = urlparse(str(url or ''))
    return '%s://%s%s' % (parsed.scheme, parsed.hostname, parsed.path) if parsed.scheme in ('http', 'https') and parsed.hostname else ''


def _loaded_url(step):
    """The first candidate that answered 200 with a page, or the page the sign-in reached."""
    for row in step.get('candidates', []):
        if row.get('status') == 200 and (row.get('sign_in_form_present') or step.get('step') != 'Keycloak admin sign-in'):
            return _clean(row.get('url'))
    return ''


def rows(result, domain):
    checks = (result or {}).get('checks', {})
    steps = {s.get('step'): s for s in (result or {}).get('diagnostics', [])}
    out = []
    checked = (result or {}).get('sites_checked')
    for key, name, loaded_key, signin_key, purpose in SITES:
        if checked is not None and key in ('admin', 'prereg') and key not in checked:
            out.append({'name': name, 'host': '%s.%s' % (key, domain), 'url': 'not deployed', 'purpose': purpose, 'loaded': 'not deployed in this profile', 'sign_in': 'not tested'})
            continue
        step = steps.get('Keycloak admin sign-in' if key == 'iam' else key, {})
        host = ('%s.%s' % (key, domain))
        url = _clean(step.get('final_url')) if key == 'iam' and checks.get('keycloak_admin_signed_in') else _loaded_url(step)
        loaded = bool(checks.get(loaded_key)) if loaded_key else bool(_loaded_url(step))
        signed = bool(checks.get(signin_key)) if signin_key else None
        out.append({'name': name, 'host': host, 'url': url or 'https://%s/' % host, 'purpose': purpose, 'loaded': loaded,
                    'sign_in': 'verified' if signed else ('failed or not reached' if signin_key else 'not tested')})
    return out


KEPT = {'deploy-and-verify'}


def planned(event_path, journey=None):
    """(state, sentence): what happens to the environment after this run, from the dispatched operation and this journey's outcome. A plan, never a result.

    `journey` is the journey step's outcome ('success', 'failure', other) or None when unknown. The lifecycle scope alone says nothing: `deploy` uses the same scope
    as the rehearsal and keeps the environment."""
    try:
        with open(event_path) as stream:
            inputs = json.load(stream).get('inputs') or {}
        operation, scope = inputs.get('operation'), inputs.get('lifecycle_scope')
    except (OSError, ValueError, TypeError, AttributeError):
        operation = scope = None
    failed = journey is not None and journey != 'success'
    check = ' The journey did **not** pass, so do not rely on these addresses until that is understood.' if failed else ''
    if operation == 'deploy':
        return 'retain', ('**What happens next (`deploy`):** the environment is **kept running** after this run, whether or not the journey passes, and keeps costing '
                          'money until `destroy`. Only a failure or cancellation before the run\'s keep step finishes tears it down.' + check)
    if operation in ('resume', 'verify'):
        return 'retain', ('**What happens next (`%s`):** this run does not remove the environment. It stays running until someone runs `pause` or `destroy`.' % operation + check)
    if operation == 'start':
        return 'teardown', ('**What happens next (`start`, a rehearsal):** the environment is torn down after the journeys, after which these addresses are expected to '
                            'stop working. If that teardown fails or is interrupted, resources can remain: check `status` and the inventory.' + check)
    if operation is None and scope in KEPT:
        return 'retain', ('**What happens next:** this chain is set to leave the environment running (lifecycle scope `%s`); it keeps costing money until it is torn '
                          'down.' % scope + check)
    return 'unknown', '**What happens next:** unknown from this run. Check the `status` operation.' + check


def observed(inventory_path, environment=None, chain_id=None, run_id=None):
    """(state, sentence): the final state as an independent inventory saw it, or that none was observed.

    An inventory counts only if it is bound to this environment and chain (and run, when one is given), every read worked
    (`listing_complete` and no errors), its counts add up, and it says when it was taken. Anything else is "not observed".
    It lists resources, not services: resources that remain never show that a site is available or working."""
    nothing = ('not-observed', '**Observed final availability: not observed.** This summary is written during the run, before it has ended, so it states no '
               'outcome. The run\'s result and the `status` operation are the evidence.')
    if not inventory_path or not environment or not chain_id:
        return nothing
    try:
        with open(inventory_path) as stream:
            data = json.load(stream)
        binding = data['binding']
        owned = data['owned']
        count = data['owned_count']
        taken = dt.datetime.strptime(data['observed_at'], '%Y-%m-%dT%H:%M:%SZ')
        if (data['environment'] != environment or binding.get('chain_id') != chain_id or (run_id and binding.get('run_id') != str(run_id))
                or data['listing_complete'] is not True or data['errors'] != [] or not isinstance(owned, dict)
                or any(not isinstance(v, list) for v in owned.values()) or type(count) is not int or count != sum(len(v) for v in owned.values())):
            return nothing
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return nothing
    when = taken.strftime('%Y-%m-%d %H:%M UTC')
    if count == 0:
        return 'gone', ('**Observed after the run (independent inventory, %s, chain `%s`):** no resources owned by this environment were found, so nothing '
                        'of it can be serving the sites above.' % (when, chain_id))
    return 'resources-remain', ('**Observed after the run (independent inventory, %s, chain `%s`):** %d resource(s) owned by this environment remain. '
                                'This is a list of resources, not a test of any service: it does not show that any site above is available or working.'
                                % (when, chain_id, count))


def environment_profile(environment):
    try:
        import kit_environments as ke
        config = ke.load()
        return ke.environment(environment, config)['profile'] if environment in config['environments'] else None
    except Exception:
        return None


def table_rows(result, environment, domain):
    """The journey's own rows first, with their results; then every other site the profile deploys, marked not tested. A selection profile without portals keeps
    them marked not deployed."""
    profile = environment_profile(environment)
    tested = rows(result, domain)
    keys = [key for key, *_ in SITES]
    for key, row in zip(keys, tested):
        row['key'] = key
    if profile is not None:
        for site in site_catalog.for_profile(profile):
            if site['key'] not in keys:
                url = site_catalog.address(site, domain)
                tested.append({'key': site['key'], 'name': site['name'], 'url': url or 'no address of its own', 'loaded': 'not tested', 'sign_in': 'not tested'})
    for row in tested:
        site = site_catalog.by_key(row['key'])
        deployed = row['url'] != 'not deployed'
        row['audience'] = site['audience']
        row['account'] = site['account'] + (' ' + site['note'] if site['note'] else '') if deployed else 'not applicable'
        row['password'] = ('`%s`' % site['key']) if deployed and site['password'] else ('none from the Kit' if deployed else 'not applicable')
    return tested


def render(result, environment, chain_id, domain, event_path=None, inventory_path=None, run_id=None, journey=None):
    lines = ['## Sites and sign-ins', '',
             'Environment `%s`, chain `%s`. The "Loaded" and "Sign-in" columns come from this run\'s own journey; it lists no credential.' % (environment, chain_id), '',
             '| Site | URL | Who it is for | Account | Password (retrieval name) | Loaded | Sign-in |', '| --- | --- | --- | --- | --- | --- | --- |']
    for row in table_rows(result, environment, domain):
        loaded = row['loaded'] if isinstance(row['loaded'], str) else ('yes' if row['loaded'] else 'no')
        lines.append('| %s | %s | %s | %s | %s | %s | %s |' % (row['name'], row['url'], row['audience'], row['account'], row['password'], loaded, row['sign_in']))
    api = (result or {}).get('checks', {}).get('keycloak_admin_api_read')
    lines += ['', 'Authenticated action (Keycloak admin API read of the `mosip` realm\'s clients, separate from the page loads and the sign-in): **%s**.' % ('verified' if api else 'not verified'),
              'No MOSIP application function (for example a pre-registration or an administration change) is exercised by this journey.', '',
              '**Reaching the sites:** you need personal VPN access (workflow "Sandbox Kit personal VPN access", operation `add`, with your device\'s public key).', '',
              '**Passwords** are kept in the active generation of the protected store. Use the retrieval command below, which checks current ownership; fixed-path convenience copies can be stale. '
              'A person with a registered reader role gets one into a file on their own computer:', '',
              '```', 'python3 scripts/operations/retrieve_credential.py --environment %s --chain-id %s --site <retrieval name> --output <new file>' % (environment, chain_id), '```', '',
              'API hosts (`api`, `api-internal`) are for programs, not browsing. The database and message broker ports are not opened to personal VPN access.']
    lines += ['', planned(event_path or os.environ.get('GITHUB_EVENT_PATH', ''), journey)[1], observed(inventory_path, environment, chain_id, run_id)[1], '', '"Loaded" means the page answered with HTML. "Sign-in verified" means the journey signed in and reached the console; "not tested" means nothing was tried.',
              '**Not accepted:** this summary is generated, but it is not verified by a completed acceptance run (`runtime_accepted` stays false).']
    return '\n'.join(lines) + '\n'


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--domain', required=True)
    parser.add_argument('--event', default=os.environ.get('GITHUB_EVENT_PATH', ''), help='Actions event file holding the run inputs')
    parser.add_argument('--inventory', default='', help='independent inventory JSON from after teardown or retention; without it nothing is observed')
    parser.add_argument('--journey-outcome', default='', help="the journey step's outcome: success, failure or empty when unknown")
    parser.add_argument('--result', required=True, help='journey result JSON; a missing file reports that the journey produced none')
    args = parser.parse_args(argv)
    try:
        result = json.load(open(args.result))
    except (OSError, ValueError):
        result = None
    text = render(result, args.environment, args.chain_id, args.domain, args.event, args.inventory, os.environ.get('GITHUB_RUN_ID') or None, args.journey_outcome or None)
    if result is None:
        text += '\nThe journey produced no result, so nothing is shown as loaded or signed in.\n'
    print(text)
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if path:
        with open(path, 'a', encoding='utf-8') as stream:
            stream.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
