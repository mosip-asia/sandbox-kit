"""The selection template builder produces a bundle that the real rebind and candidate code accept."""
import datetime
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import review_preparation as rp
import selection_template as st
import kit_environments as ke

REFERENCE = ke.reference()['id']
SELECTION_DOMAIN = ke.environment('hackathon-small')['domain']

NOW = datetime.datetime(2026, 11, 13, tzinfo=datetime.timezone.utc)
FOUNDATION = {'vpc_id': 'vpc-1', 'private_subnet_id': 'subnet-1', 'availability_zone': 'ap-south-1a',
              'vpn_cidr': '10.0.1.4/32', 'ssh_public_key': 'ssh-ed25519 AAAA test'}


def inputs(environment='hackathon-small', **changes):
    value = {'configuration': {'environment_id': environment}, 'foundation': dict(FOUNDATION)}
    value.update(changes)
    return json.dumps(value).encode()


class SelectionTemplate(unittest.TestCase):
    def test_template_is_unapproved_and_holds_only_the_machine_inputs(self):
        review = st.template('hackathon-small', inputs(), 'abc', NOW)
        stage = review['stages']['capacity']
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
        self.assertEqual([r['path'] for r in stage['bound_files']], [st.BUNDLE+'machines.tfvars.json'])
        self.assertTrue(stage['bound_files'][0]['private'])
        self.assertEqual(list(review['stages']), ['capacity'])

    def test_refuses_wrong_environment_reference_environment_and_secrets(self):
        with self.assertRaisesRegex(ValueError, 'different environment'):
            st.template('hackathon-small', inputs(REFERENCE), 'abc', NOW)
        with self.assertRaisesRegex(ValueError, 'public key only'):
            st.template('hackathon-small', inputs() + b' -----BEGIN OPENSSH PRIVATE KEY-----', 'abc', NOW)
        bad = dict(FOUNDATION, ssh_public_key='-----BEGIN')
        with self.assertRaisesRegex(ValueError, 'SSH public key'):
            st.template('hackathon-small', json.dumps({'configuration': {'environment_id': 'hackathon-small'}, 'foundation': bad}).encode(), 'abc', NOW)
        with self.assertRaisesRegex(ValueError, 'exactly'):
            st.template('hackathon-small', json.dumps({'configuration': {'environment_id': 'hackathon-small'}}).encode(), 'abc', NOW)

    def test_written_bundle_rebinds_and_becomes_a_candidate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root/'machines.tfvars.json'
            source.write_bytes(inputs())
            sha = st.write('hackathon-small', source, root/'bundle', 'abc', NOW)
            self.assertEqual(sha, rp.digest((root/'bundle/stage.json').read_bytes()))
            self.assertEqual(oct((root/'bundle/stage.json').stat().st_mode & 0o777), '0o600')
            with self.assertRaises(FileExistsError):
                st.write('hackathon-small', source, root/'bundle', 'abc', NOW)
            review = json.loads((root/'bundle/stage.json').read_bytes())
            rebound = rp.stage_rebind(review)
            stage = rebound['stages']['capacity']
            paths = {r['path'] for r in stage['bound_files']}
            self.assertIn(rp.BUNDLE+'machines.tfvars.json', paths)
            self.assertTrue(any(p.startswith(rp.SOURCE+'terraform/layers/machines/') for p in paths))
            self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
            candidate, names = rp.write_candidate(rebound, root/'bundle', root/'candidate')[0], rp.inventory(rebound)
            self.assertEqual(names, ['machines.tfvars.json'])
            self.assertTrue((root/'candidate/stage.json').is_file())


class CapacityReapply(unittest.TestCase):
    def test_reapply_review_marks_existing_machines_and_stays_unapproved(self):
        review = st.template('hackathon-small', inputs(), 'abc', NOW)
        result = rp.capacity_reapply(review)
        stage = result['stages']['capacity']
        self.assertIs(stage['reapply'], True)
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
        self.assertIn(rp.BUNDLE+'machines.tfvars.json', {r['path'] for r in stage['bound_files']})

    def test_reapply_refuses_the_reference_environment_and_other_stages(self):
        with self.assertRaisesRegex(ValueError, 'selection environments'):
            rp.capacity_reapply(st.template(REFERENCE, inputs(REFERENCE), 'abc', NOW))
        hosts = st.template('hackathon-small', inputs(), 'abc', NOW)
        hosts['stages'] = {'hosts': hosts['stages']['capacity']}
        with self.assertRaisesRegex(ValueError, 'capacity stage'):
            rp.capacity_reapply(hosts)

    def test_planning_skips_the_new_instance_check_only_for_teardown_and_reapply(self):
        source = (Path(rp.__file__).parent / 'reference_stages.py').read_text()
        self.assertIn("if selection and (review.get('disposal') or review.get('reapply')):", source)

    def test_the_recipe_is_dispatched(self):
        import re
        source = (Path(rp.__file__)).read_text()
        self.assertIn("|capacity-reapply|", source)
        self.assertIn("elif name == 'capacity-reapply':", source)


class ReferenceTemplate(unittest.TestCase):
    """The rdi-reference capacity template has the shape of the retained reference capacity reviews."""

    def test_template_matches_the_retained_reference_shape(self):
        review = st.template(REFERENCE, inputs(REFERENCE), 'abc', NOW)
        stage = review['stages']['capacity']
        self.assertEqual(list(review['stages']), ['capacity'])
        self.assertEqual((stage['approved'], stage['capacity_apply_allowed'], stage['disposal'], stage['reapply']),
                         (False, False, False, False))
        self.assertEqual([r['path'] for r in stage['bound_files']], [st.BUNDLE+'machines.tfvars.json'])
        self.assertEqual(stage['tfvars_sha256'], stage['bound_files'][0]['sha256'])
        # A selection template leaves the two reference flags out.
        self.assertNotIn('disposal', st.template('hackathon-small', inputs(), 'abc', NOW)['stages']['capacity'])

    def test_reference_template_keeps_every_safety_check(self):
        with self.assertRaisesRegex(ValueError, 'different environment'):
            st.template(REFERENCE, inputs('hackathon-small'), 'abc', NOW)
        with self.assertRaisesRegex(ValueError, 'public key only'):
            st.template(REFERENCE, inputs(REFERENCE) + b' aws_secret_access_key', 'abc', NOW)
        with self.assertRaisesRegex(ValueError, 'exactly'):
            st.template(REFERENCE, json.dumps({'configuration': {'environment_id': REFERENCE}}).encode(), 'abc', NOW)

    def test_written_reference_bundle_rebinds_with_the_reference_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root/'machines.tfvars.json'
            source.write_bytes(inputs(REFERENCE))
            sha = st.write(REFERENCE, source, root/'bundle', 'abc', NOW)
            self.assertEqual(sha, rp.digest((root/'bundle/stage.json').read_bytes()))
            with self.assertRaises(FileExistsError):
                st.write(REFERENCE, source, root/'bundle', 'abc', NOW)
            rebound = rp.stage_rebind(json.loads((root/'bundle/stage.json').read_bytes()))
            stage = rebound['stages']['capacity']
            paths = {r['path'] for r in stage['bound_files']}
            self.assertIn(rp.BUNDLE+'machines.tfvars.json', paths)
            self.assertTrue(any(p.startswith(rp.SOURCE+'terraform/layers/machines/') for p in paths))
            self.assertTrue(any(p.endswith('scripts/operations/reference_capacity.py') for p in paths))
            self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
            self.assertEqual(rp.inventory(rebound), ['machines.tfvars.json'])

    def test_other_reference_stage_templates_still_refuse(self):
        with self.assertRaisesRegex(ValueError, 'reference environment'):
            st.hosts_template(REFERENCE, revision='abc', now=NOW, **hosts_inputs())


HOSTS = ['hackathon-small.sandbox.fixture.invalid', 'api.hackathon-small.sandbox.fixture.invalid']
SSH = b'-----BEGIN OPENSSH PRIVATE KEY-----\nkey\n-----END OPENSSH PRIVATE KEY-----\n'
CRT = b'-----BEGIN CERTIFICATE-----\nc\n-----END CERTIFICATE-----\n'
KEY = b'-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----\n'


def artifact_rows():
    return [{'path': st.BUNDLE+'artifacts/rke2/install.sh', 'sha256': 'a'*64, 'private': False},
            {'path': st.BUNDLE+'artifacts/csi.tgz', 'sha256': 'b'*64, 'private': False}]


def hosts_inputs(**changes):
    value = dict(ssh_key=SSH, certificate=CRT, private_key=KEY, vpc_id='vpc-0d6978e85716cac88',
                 public_hosts=HOSTS, artifact_rows=artifact_rows())
    value.update(changes)
    return value


class SelectionHostsTemplate(unittest.TestCase):
    def test_refusals(self):
        for change, message in (({'public_hosts': ['evil.example.com']}, 'one label below'),
                                ({'public_hosts': []}, 'one label below'),
                                ({'ssh_key': b'not a key'}, 'SSH private key'),
                                ({'certificate': KEY}, 'SSH private key'),
                                ({'vpc_id': 'vpc'}, 'VPC'),
                                ({'artifact_rows': [{'path': '/elsewhere', 'sha256': 'a'*64, 'private': False}]}, 'artifacts directory'),
                                ({'artifact_rows': artifact_rows()[1:]}, 'RKE2 installer')):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                st.hosts_template('hackathon-small', revision='abc', now=NOW, **hosts_inputs(**change))
        with self.assertRaisesRegex(ValueError, 'reference environment'):
            st.hosts_template(REFERENCE, revision='abc', now=NOW, **hosts_inputs())

    def test_hosts_template_goes_through_the_real_hosts_prepare(self):
        from tests.test_profile_cluster import inventory
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sha = st.write_hosts('hackathon-small', root/'bundle', 'abc', NOW, **hosts_inputs())
            self.assertEqual(sha, rp.digest((root/'bundle/stage.json').read_bytes()))
            for name in ('ssh-key', 'materials/tls/main.key', 'host-review.json', 'inventory.json'):
                self.assertEqual((root/'bundle'/name).stat().st_mode & 0o077, 0)
            review = json.loads((root/'bundle/stage.json').read_bytes())
            stage = review['stages']['hosts']
            self.assertEqual((stage['approved'], stage['capacity_apply_allowed']), (False, False))
            fetch = lambda name, target: Path(target).write_text(json.dumps(inventory()))
            prepared = rp.hosts_prepare(review, root/'bundle', fetch, NOW)
            stage = prepared['stages']['hosts']
            host_review = json.loads((root/'bundle/host-review.json').read_bytes())
            self.assertEqual(host_review['scope'], 'hackathon-small-host-bootstrap')
            self.assertEqual(len(host_review['initialize_volume_ids']), 2)
            self.assertEqual(stage['host_bootstrap']['review']['sha256'], rp.digest((root/'bundle/host-review.json').read_bytes()))
            paths = {r['path'] for r in stage['bound_files']}
            self.assertIn(st.BUNDLE+'artifacts/rke2/install.sh', paths)
            self.assertTrue(any(p.startswith(rp.SOURCE+'scripts/operations/profile_transport.py') for p in paths))
            for row in artifact_rows():  # In a run the S3 sync restores these beside the small files.
                target = root/'bundle'/row['path'][len(st.BUNDLE):]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b'artifact')
            rp.write_candidate(prepared, root/'bundle', root/'candidate')
            self.assertTrue((root/'candidate/stage.json').is_file())


KIT = Path(__file__).resolve().parents[1]
CACHE = KIT / 'private/upstream-artifacts'
OLD_IP, NEW_IP = st.PLACEHOLDER_IP, '10.0.1.77'






class SelectionLifecycleTemplate(unittest.TestCase):
    def test_pause_template_rebinds_to_the_live_machines_through_the_real_lifecycle_review(self):
        from tests.test_profile_cluster import inventory
        selected = inventory()
        env = 'hackathon-small'
        instances = [{'InstanceId': host['id'], 'PrivateIpAddress': host['private_ip'],
                      'Tags': [{'Key': k, 'Value': v} for k, v in {'created-by-sandbox-kit': 'true',
                               'sandbox-kit-environment': env + '-sandbox-kit', 'KitEnvironment': env}.items()],
                      'BlockDeviceMappings': [{'Ebs': {'VolumeId': d['volume_id']}} for d in host['data_disks'].values()]}
                     for host in selected['hosts'].values()]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sha = st.write_lifecycle(env, 'pause', root/'bundle', 'abc', NOW)
            self.assertEqual(sha, rp.digest((root/'bundle/stage.json').read_bytes()))
            review = json.loads((root/'bundle/stage.json').read_bytes())
            stage = review['stages']['capacity']
            self.assertEqual((stage['action'], stage['approved'], stage['capacity_apply_allowed']), ('pause', False, False))
            self.assertTrue(any(r['path'].startswith(rp.SOURCE+'scripts/operations/profile_capacity.py') for r in stage['bound_files']))
            fetch = lambda name, target: Path(target).write_text(json.dumps(selected))
            describe = lambda ids: {'Reservations': [{'Instances': instances}]}
            result = rp.lifecycle_review(review, KIT, root/'bundle', 'new', 'pause', fetch=fetch, describe=describe)
            stage = result['stages']['capacity']
            self.assertEqual(len(stage['retained_volumes']), 2)
            self.assertEqual(stage['inventory']['sha256'], rp.digest((root/'bundle/inventory.json').read_bytes()))
            self.assertIsNotNone(rp.single_stage(result))
            with self.assertRaisesRegex(ValueError, 'earlier resume review'):
                rp.lifecycle_review(json.loads((root/'bundle/stage.json').read_bytes()), KIT, root/'bundle', 'new', 'resume')
        with self.assertRaisesRegex(ValueError, 'reference environment'):
            st.lifecycle_template(REFERENCE, 'pause', [], 'abc', NOW)


def subprocess_machines():
    import subprocess
    return subprocess.check_output([sys.executable, str(KIT / 'scripts/implementation/kit_machines.py'),
                                    '--environment', 'hackathon-small'], text=True)


if __name__ == '__main__':
    unittest.main()
