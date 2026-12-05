"""Website sign-ins: one catalogue for what is deployed, the summary that shows it, the copies kept at fixed places in the protected store, and retrieval to a file.

REAL: the catalogue, summary, retrieval and publication code, the Kit's configuration and credential generator shape. SIMULATED: the protected store."""
import contextlib
import datetime as dt
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

KIT = Path(__file__).resolve().parents[1]
for folder in ('scripts/operations', 'scripts/implementation'):
    sys.path.insert(0, str(KIT / folder))

import kit_environments as ke
import retrieve_credential as rc
import site_catalog
import sites_summary

CONFIG = ke.load()
RDI, HACKATHON = ke.reference(CONFIG)['id'], 'hackathon-small'
NOW = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
# One recognisable value per generated secret, in the places the Kit's generator puts them.
BUNDLE = {'external_generated': {'keycloak_admin_password': 'MAIN' * 10, 'bootstrap': {'minio_root_user': 'kituser', 'minio_root_password': 'MINIO' * 8}},
          'observation': {'keycloak_admin_password': 'OBSV' * 10}, 'rancher_runtime': {'admin_password': 'RNCH' * 10},
          'prerequisites': {'grafana_admin_password': 'GRAF' * 10}}
SECRETS = ['MAIN' * 10, 'MINIO' * 8, 'OBSV' * 10, 'RNCH' * 10, 'GRAF' * 10]


def failure(code):
    error = RuntimeError(code)
    error.code = code
    return error


class Store:
    """Versioned objects with conditional writes, as the protected bucket enforces them, read with the environment role: no listing, so a missing object answers 403."""
    def __init__(self):
        self.objects, self.puts = {}, []

    def head_object(self, **arguments):
        if arguments['Key'] not in self.objects:
            raise failure('403')
        return {'ETag': self.objects[arguments['Key']][1]}

    def put_object(self, **arguments):
        key = arguments['Key']
        assert arguments['ServerSideEncryption'] == 'aws:kms' and arguments['SSEKMSKeyId'] == 'kms' and arguments['ExpectedBucketOwner'] == 'account'
        assert ('IfNoneMatch' in arguments) != ('IfMatch' in arguments), 'every write is conditional'
        if 'IfNoneMatch' in arguments:
            if key in self.objects:
                raise failure('PreconditionFailed')
        elif arguments['IfMatch'] != self.objects[key][1]:
            raise failure('PreconditionFailed')
        self.puts.append(key)
        self.objects[key] = (arguments['Body'], 'etag-%d' % len(self.puts))


def publish(store, environment, generation='gen-1', bundle=BUNDLE):
    env = ke.environment(environment, CONFIG)
    return site_catalog.publish(environment, env['profile'], env['domain'], 'chain-1', generation, bundle, client=store, bucket='b', account='account',
                                kms_key_arn='kms', now=NOW)


class Catalogue(unittest.TestCase):
    def test_every_listed_secret_is_where_the_generator_puts_it_and_nothing_unknown_claims_one(self):
        import runner_credentials
        source = Path(runner_credentials.__file__).read_text()
        for site in site_catalog.SITES:
            if site['password']:
                for part in site['password'].split('.')[:1]:
                    self.assertIn("'%s'" % part, source, site['key'])
        for key in ('kibana', 'kafka', 'activemq', 'smtp', 'admin', 'prereg', 'pmp', 'resident', 'regclient'):
            self.assertIsNone(site_catalog.by_key(key)['password'], key)
        self.assertIn('does not create', site_catalog.by_key('admin')['account'])

    def test_the_reference_sites_are_all_routed_names_and_a_selection_lists_only_its_own(self):
        reference = [s['key'] for s in site_catalog.for_profile('rdi-reference')]
        self.assertEqual(reference, ['admin', 'prereg', 'pmp', 'resident', 'regclient', 'iam', 'iam-observ', 'rancher', 'minio', 'grafana', 'kibana', 'kafka',
                                     'activemq', 'smtp'])
        self.assertEqual([s['key'] for s in site_catalog.for_profile('hackathon')], ['admin', 'prereg', 'iam'])


class Summary(unittest.TestCase):
    def render(self, environment, result=None):
        domain = ke.environment(environment, CONFIG)['domain']
        return sites_summary.render(result, environment, 'chain-9', domain), domain

    def test_the_reference_summary_lists_every_site_with_who_account_and_untested_results(self):
        result = {'checks': {'admin_page_loaded': True, 'prereg_page_loaded': True, 'keycloak_admin_signed_in': True, 'keycloak_admin_api_read': True},
                  'diagnostics': [], 'sites_checked': ['admin', 'prereg', 'iam']}
        text, domain = self.render(RDI, result)
        rows = {line.split('|')[1].strip(): [c.strip() for c in line.split('|')[1:-1]] for line in text.splitlines() if line.startswith('| ') and 'URL' not in line and '---' not in line}
        self.assertEqual(len(rows), len(site_catalog.for_profile('rdi-reference')))
        self.assertEqual(rows['Admin console'][5:], ['yes', 'not tested'])
        self.assertEqual(rows['Keycloak admin console'][2:5], ['Operators', 'Generated user `admin`', '`iam`'])
        self.assertEqual(rows['Rancher'][1:], ['https://rancher.%s/' % domain, 'Operators', 'Generated user `admin`', '`rancher`', 'not tested', 'not tested'])
        self.assertEqual(rows['Kibana (logs)'][4:], ['none from the Kit', 'not tested', 'not tested'])
        self.assertIn('The Kit does not create one', rows['Partner Management portal'][3])
        self.assertEqual(rows['Grafana (inside Rancher monitoring, no address of its own)'][1], 'no address of its own')
        self.assertIn('Sandbox Kit personal VPN access', text)
        self.assertIn('checks current ownership', text)
        self.assertIn('fixed-path convenience copies can be stale', text)
        self.assertIn('No MOSIP application function', text)
        for secret in SECRETS:
            self.assertNotIn(secret, text)
        self.assertNotIn(CONFIG['aws']['account_id'], text)

    def test_a_selection_without_portals_marks_them_not_deployed_and_lists_nothing_it_does_not_deploy(self):
        text, _ = self.render(HACKATHON, {'checks': {'keycloak_admin_signed_in': True}, 'diagnostics': [], 'sites_checked': ['iam']})
        self.assertIn('| Admin console | not deployed | MOSIP administrators | not applicable | not applicable | not deployed in this profile | not tested |', text)
        for absent in ('Rancher', 'Kibana', 'Partner Management'):
            self.assertNotIn(absent, text)


class Publication(unittest.TestCase):
    def test_each_generated_sign_in_is_written_to_its_fixed_place_and_replaced_for_the_next_deployment(self):
        store = Store()
        self.assertEqual(publish(store, RDI), ['iam', 'iam-observ', 'rancher', 'minio', 'grafana'])
        rancher = json.loads(store.objects['environments/' + RDI + '/credentials/rancher.json'][0])
        self.assertEqual((rancher['username'], rancher['password'], rancher['deployment_generation']), ('admin', 'RNCH' * 10, 'gen-1'))
        self.assertEqual(json.loads(store.objects['environments/' + RDI + '/credentials/minio.json'][0])['username'], 'kituser')
        self.assertEqual(json.loads(store.objects['environments/' + RDI + '/credentials/iam.json'][0])['password'], 'MAIN' * 10)
        publish(store, RDI, 'gen-2')
        self.assertEqual(json.loads(store.objects['environments/' + RDI + '/credentials/iam.json'][0])['deployment_generation'], 'gen-2')
        self.assertEqual(len(store.puts), 10)

    def test_a_selection_publishes_only_what_its_bundle_holds(self):
        store = Store()
        self.assertEqual(publish(store, HACKATHON, bundle={'external_generated': {'keycloak_admin_password': 'MAIN' * 10}}), ['iam'])

    def test_another_store_error_is_not_treated_as_an_existing_object(self):
        store = Store()

        def denied(**arguments):
            raise failure('AccessDenied')
        store.put_object = denied
        store.head_object = lambda **a: self.fail('nothing is read after a refused write')
        with self.assertRaises(RuntimeError):
            publish(store, RDI)
        self.assertEqual(store.puts, [])


class Retrieval(unittest.TestCase):
    def run_main(self, *arguments):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = rc.main(list(arguments), reader=lambda *a, **k: ({}, 'MAIN' * 10), bundle_reader=lambda *a, **k: ({}, BUNDLE))
        return code, out.getvalue(), err.getvalue()

    def test_each_site_is_written_to_a_file_and_no_password_reaches_the_screen(self):
        expected = {'iam': ('admin', 'MAIN' * 10), 'iam-observ': ('admin', 'OBSV' * 10), 'rancher': ('admin', 'RNCH' * 10), 'minio': ('kituser', 'MINIO' * 8),
                    'grafana': ('admin', 'GRAF' * 10)}
        with tempfile.TemporaryDirectory() as directory:
            for site, (user, password) in expected.items():
                path = Path(directory, site)
                code, out, err = self.run_main('--environment', RDI, '--chain-id', 'chain-1', '--site', site, '--output', str(path))
                self.assertEqual(code, 0, err)
                self.assertIn('username=%s\npassword=%s\n' % (user, password), path.read_text())
                for secret in SECRETS + ['kituser']:
                    self.assertNotIn(secret, out + err, site)

    def test_a_site_without_a_generated_sign_in_or_outside_the_profile_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            for environment, site in ((RDI, 'kibana'), (RDI, 'admin'), (HACKATHON, 'rancher'), (RDI, 'nope')):
                path = Path(directory, site)
                code, out, err = self.run_main('--environment', environment, '--chain-id', 'chain-1', '--site', site, '--output', str(path))
                self.assertEqual((code, path.exists()), (2, False), (environment, site))
                self.assertIn('--list', err)

    def test_listing_names_places_and_reads_nothing(self):
        code, out, _ = self.run_main('--environment', RDI, '--list')
        self.assertEqual(code, 0)
        self.assertEqual([row['site'] for row in json.loads(out)], ['iam', 'iam-observ', 'rancher', 'minio', 'grafana'])
        for secret in SECRETS:
            self.assertNotIn(secret, out)


if __name__ == '__main__':
    unittest.main()
