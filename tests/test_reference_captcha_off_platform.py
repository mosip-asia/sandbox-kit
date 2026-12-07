"""A reference platform review builds when the environment states CAPTCHA off.

Regression for run 45039517657 (sandboxkit): `platform_review` failed closed with "All six CAPTCHA fields are required, and no placeholder is
invented". With CAPTCHA off the chain writes `credentials/external.json` with the six CAPTCHA fields explicitly empty (an off-state the
external bootstrap compiler accepts). `Builders.build_platform` merged those credentials through `reference_credentials.merged`, which still
demanded non-empty fields. The runner tests replace the builders with fakes, so the two never met.

REAL: reference_credentials.merged, reference_chain_builders.Builders.build_platform up to the compiler, and, where the private locked
artifacts exist (the operator's checkout), the real generator, the real compilers and the real platform and MOSIP review builders end to end.
SIMULATED (portable tests): the compiler call, which records the credentials it is given. Not proven: the live platform apply."""
import copy
import datetime as dt
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'tests'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import build_external_bootstrap as beb
import kit_environments as ke
import reference_chain_builders as rcb
import reference_credentials as rc
import reference_review_runner as rrr
import runner_credentials as rcreds
from test_reference_review_runner import CONTRACT, SAML, SSH, TLS

ENV = ke.reference_identity()['id']
EMPTY = {key: '' for key in beb.CAPTCHA_KEYS}
REAL = {key: 'real-value-' + key for key in beb.CAPTCHA_KEYS}


def generated_external():
    """The external credentials as the chain writes them, from the real generator (its chart-dependent helpers stubbed) and `input_files`."""
    class Store:
        def __init__(self):
            self.objects = {}

        def create_or_read(self, name, value):
            self.objects.setdefault(name, value)
            return self.objects[name], 'v1'
    with mock.patch.object(rcreds, 'conf_secret_contracts', return_value={}), mock.patch.object(rcreds, 'validate_conf_secrets'), \
            mock.patch.object(rcreds, '_client_names', return_value=['client-a']):
        generated, _ = rcreds.generate_and_retain(Store(), {}, '/nonexistent')
    return json.loads(rrr.input_files(generated, SAML, ('', ''), SSH, TLS, CONTRACT, rrr.admin_identity('x.example.org'))['credentials/external.json'])


BASE = None


def external(captcha):
    global BASE
    BASE = BASE or generated_external()
    document = copy.deepcopy(BASE)
    document['bootstrap']['captcha'] = dict(captcha)
    return document


def merge(captcha, enabled):
    return rc.merged(external(captcha), 'P' * 40, captcha_enabled=enabled)


class Merged(unittest.TestCase):
    def test_an_environment_that_states_captcha_off_accepts_six_explicitly_empty_fields(self):
        document, bootstrap = merge(EMPTY, False)
        self.assertEqual(set(bootstrap['captcha'].values()), {''})
        self.assertEqual(document['bootstrap']['captcha'], EMPTY)

    def test_off_refuses_a_real_or_a_partial_value_so_an_empty_field_is_a_stated_absence_not_a_placeholder(self):
        partial = dict(EMPTY, **{beb.CAPTCHA_KEYS[0]: 'x'})
        for captcha in (REAL, partial):
            with self.assertRaisesRegex(ValueError, 'CAPTCHA is off'):
                merge(captcha, False)

    def test_on_still_requires_every_field_and_refuses_empty_or_partial_values_with_the_original_message(self):
        merge(REAL, True)
        for captcha in (EMPTY, dict(REAL, **{beb.CAPTCHA_KEYS[0]: ''})):
            with self.assertRaisesRegex(ValueError, 'All six CAPTCHA fields are required, and no placeholder is invented'):
                merge(captcha, True)

    def test_the_default_is_on_so_the_operator_path_is_unchanged(self):
        with self.assertRaisesRegex(ValueError, 'All six CAPTCHA fields are required'):
            rc.merged(external(EMPTY), 'P' * 40)
        rc.merged(external(REAL), 'P' * 40)

    def test_the_state_must_be_explicit_and_the_fields_must_be_text_and_complete(self):
        for state in (None, 'off', 0):
            with self.assertRaisesRegex(ValueError, 'must be explicit'):
                rc.merged(external(EMPTY), 'P' * 40, captcha_enabled=state)
        for captcha in ({k: None for k in beb.CAPTCHA_KEYS}, {k: v for k, v in EMPTY.items() if k != beb.CAPTCHA_KEYS[0]}):
            with self.assertRaisesRegex(ValueError, 'All six CAPTCHA fields'):
                merge(captcha, False)


class Sentinel(Exception):
    pass


class BuilderPath(unittest.TestCase):
    """The real Builders.build_platform, stopped at the compiler: it must hand the compiler the merged credentials, in the environment's state."""
    def build(self, enabled, captcha):
        config = ke.load()
        config = copy.deepcopy(config)
        config['environments'][ENV]['mosip_captcha'] = enabled
        seen = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            inputs = rrr.materialize(root / 'inputs', {'credentials/external.json': (json.dumps(external(captcha)) + '\n').encode()})
            work = root / 'work'
            work.mkdir(mode=0o700)
            builders = rrr._builders(ENV, config, inputs, root / 'cache', work, 'a' * 40, dt.datetime.now(dt.timezone.utc), root / 'git')

            def compile_inputs(environment, output, cache, lock, cluster_id, offline, **options):
                seen.append(json.loads(Path(options['external_credentials']).read_text()))
                raise Sentinel()
            with mock.patch.object(rcb.cri, 'compile_inputs', compile_inputs), self.assertRaises(Sentinel):
                builders.build_platform(work / 'platform')
        return seen

    def test_with_captcha_off_the_merge_passes_and_the_compiler_receives_six_empty_fields(self):
        seen = self.build(False, EMPTY)
        self.assertEqual(seen[0]['bootstrap']['captcha'], EMPTY)

    def test_with_captcha_on_empty_fields_are_still_refused_before_the_compiler(self):
        config = copy.deepcopy(ke.load())
        config['environments'][ENV]['mosip_captcha'] = True
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            inputs = rrr.materialize(root / 'inputs', {'credentials/external.json': (json.dumps(external(EMPTY)) + '\n').encode()})
            work = root / 'work'
            work.mkdir(mode=0o700)
            builders = rrr._builders(ENV, config, inputs, root / 'cache', work, 'a' * 40, dt.datetime.now(dt.timezone.utc), root / 'git')
            with mock.patch.object(rcb.cri, 'compile_inputs', side_effect=AssertionError('compiler reached')), \
                    self.assertRaisesRegex(ValueError, 'All six CAPTCHA fields are required'):
                builders.build_platform(work / 'platform')

    def test_with_captcha_on_and_all_six_supplied_the_compiler_is_reached(self):
        self.assertEqual(self.build(True, REAL)[0]['bootstrap']['captcha'], REAL)


PRIVATE = KIT / 'private'
HAVE = (PRIVATE / 'upstream-artifacts').is_dir() and (PRIVATE / 'locked-source-git').is_dir()




if __name__ == '__main__':
    unittest.main()
