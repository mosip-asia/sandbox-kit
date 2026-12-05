"""Offline guard/recovery tests. No AWS, SSH, mounts, package install or database."""
import contextlib
import base64
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]
import foundation_runner as runner
import kit_environments as ke

REFERENCE = ke.reference()['id']
DOMAIN = ke.reference()['domain']
import foundation_probe as probe
import foundation_support as support
import pin_manifest_images as renderer
from install_locked_os import stage_archives
from foundation_bundle import unpack, bind_authenticated_hosts


class FoundationSafety(unittest.TestCase):
    def host_key_fixture(self):
        raw = b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20' + bytes(range(32))
        key = '10.0.3.10 ssh-ed25519 ' + base64.b64encode(raw).decode()
        fingerprint = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
        return key, fingerprint

    def test_first_boot_requires_authenticated_console_proof(self):
        key, fingerprint = self.host_key_fixture()
        for console in [fingerprint, base64.b64encode(fingerprint.encode()).decode()]:
            self.assertEqual(runner.authenticate_host_key('10.0.3.10', [key], console)[1], fingerprint)
        with self.assertRaises(ValueError):
            runner.authenticate_host_key('10.0.3.10', [key], 'New boot without first-boot fingerprints')

    def test_reviewed_pin_survives_console_rotation_and_rejects_changed_keys(self):
        key, fingerprint = self.host_key_fixture()
        self.assertEqual(runner.authenticate_host_key('10.0.3.10', [key], expected=fingerprint)[1], fingerprint)
        changed = 'SHA256:' + base64.b64encode(hashlib.sha256(b'changed').digest()).decode().rstrip('=')
        with self.assertRaises(ValueError):
            runner.authenticate_host_key('10.0.3.10', [key], console=fingerprint, expected=changed)
        with self.assertRaises(ValueError):
            runner.authenticate_host_key('10.0.3.11', [key], expected=fingerprint)

    def test_host_pins_are_bound_to_exact_instance_ids(self):
        _, fingerprint = self.host_key_fixture()
        with self.assertRaises(ValueError):
            runner.reviewed_host_fingerprints({'authenticated_host_fingerprints': {'i-old': fingerprint}}, ['i-new'])
        with self.assertRaises(ValueError):
            runner.reviewed_host_fingerprints({'authenticated_host_fingerprints': {'i-new': 'invalid'}}, ['i-new'])

    def test_reapply_review_carries_verified_identity_across_source_updates(self):
        _, fingerprint = self.host_key_fixture()
        ids = ['i-11111111111111111', 'i-22222222222222222']
        plan = {'resource_changes': [{'mode': 'managed', 'type': 'aws_instance', 'change': {'before': {'id': identity}}} for identity in ids]}
        previous = {'phase': 'deploy', 'host_identity_lock_sha256': 'a' * 64,
                    'authenticated_host_fingerprints': {identity: fingerprint for identity in ids}}
        review = {'reapply': True, 'lock_sha256': 'c' * 64}
        bound = bind_authenticated_hosts(review, plan, previous, 'b' * 64)
        self.assertEqual(bound['authenticated_host_fingerprints'], previous['authenticated_host_fingerprints'])
        self.assertEqual(bound['host_identity_source']['lock_sha256'], 'a' * 64)
        with self.assertRaises(ValueError):
            bind_authenticated_hosts(review, plan, None, None)
        plan['resource_changes'][0]['change']['before']['id'] = 'i-33333333333333333'
        with self.assertRaises(ValueError):
            bind_authenticated_hosts(review, plan, previous, 'b' * 64)
        self.assertEqual(bind_authenticated_hosts({'reapply': False}, {}, None, None), {'reapply': False})

    def test_postrenderer_selects_yaml_stream_before_multiple_json_documents(self):
        docs = [{'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': name}}
                for name in ['first', 'second']]
        lock = {'schema_version': 1, 'profile': 'rdi-reference',
                'esignet': {'deployment': False, 'integration': False},
                'reference_image_manifests': [], 'foundation_vendor_image_manifests': []}
        output = io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'lock.json'
            path.write_text(json.dumps(lock))
            # Isolate serialization from optional workstation YAML dependencies.
            with patch.dict(sys.modules, {'yaml': types.SimpleNamespace(safe_load_all=lambda raw: copy.deepcopy(docs))}), \
                 patch.object(sys, 'argv', ['pin_manifest_images.py', '--lock', str(path)]), \
                 patch.object(sys, 'stdin', types.SimpleNamespace(buffer=io.BytesIO(b'input'))), \
                 contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                renderer.main()
        stream = output.getvalue()
        # A leading '{' selects Helm's JSON decoder, which rejects subsequent ---.
        self.assertTrue(stream.startswith('---\n'))
        self.assertEqual([json.loads(part) for part in stream.split('---\n') if part.strip()], docs)

    def test_postgres_settings_create_and_activate_missing_include_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = Path(folder) / 'main/conf.d/kit.conf'
            with patch.object(support, 'Path', return_value=settings), patch.object(support, 'command') as command:
                previous = os.umask(0o077)
                try:
                    support.configure_postgres_settings('/srv/postgres/postgresql/15/main')
                finally:
                    os.umask(previous)
                first = settings.read_text()
                self.assertEqual(settings.parent.stat().st_mode & 0o777, 0o755)
                self.assertEqual(settings.stat().st_mode & 0o777, 0o644)
                self.assertIn("port = 5433\n", first)
                self.assertIn("max_connections = 1000\n", first)
                self.assertIn("data_directory = '/srv/postgres/postgresql/15/main'\n", first)
                command.assert_called_with('pg_conftool', '15', 'main', 'set', 'include_dir', 'conf.d')
                support.configure_postgres_settings('/srv/postgres/postgresql/15/main')
                self.assertEqual(settings.read_text(), first)

    def test_offline_apt_cache_uses_locked_archive_names_and_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            payloads = folder / 'payloads'
            payloads.mkdir()
            content = b'locked fixture archive'
            digest = hashlib.sha256(content).hexdigest()
            package = {'filename': 'fixture_1.0_all.deb', 'cache_filename': digest + '.deb',
                       'sha256': digest, 'bytes': len(content)}
            (payloads / package['cache_filename']).write_bytes(content)
            cache = stage_archives([package], payloads, folder / 'archives')
            self.assertEqual((cache / package['filename']).read_bytes(), content)
            self.assertTrue((cache / 'partial').is_dir())
            changed = dict(package, filename='../escaped.deb')
            with self.assertRaises(ValueError):
                stage_archives([changed], payloads, cache)
            (cache / package['filename']).write_bytes(b'changed')
            with self.assertRaises(ValueError):
                stage_archives([package], payloads, cache)
            (payloads / package['cache_filename']).write_bytes(b'wrong payload')
            with self.assertRaises(ValueError):
                stage_archives([package], payloads, cache)

    def test_guard_required_before_any_aws_or_terraform(self):
        with tempfile.TemporaryDirectory() as folder:
            argv = ['runner', '--profile', 'fixture-profile', '--phase', 'plan', '--bucket', 'unused',
                    '--work', folder, '--output', folder + '/result.json']
            with patch.object(sys, 'argv', argv), patch.dict(os.environ, {}, clear=True), patch.object(subprocess, 'run') as execute:
                with self.assertRaisesRegex(ValueError, 'environment guard'):
                    runner.main()
                execute.assert_not_called()

    def test_machine_replacement_and_extra_owner_denied(self):
        tags = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': 'sandboxkit-sandbox-kit', 'KitEnvironment': 'sandboxkit'}
        value = {'tags': tags, 'volume_tags': tags, 'ami': 'ami-00000000000000001', 'associate_public_ip_address': False,
                 'root_block_device': [{'encrypted': True}], 'metadata_options': [{'http_tokens': 'required'}]}
        kinds = ['aws_instance'] * 2 + ['aws_ebs_volume'] * 3 + ['aws_volume_attachment'] * 3 + ['aws_key_pair', 'aws_security_group']
        plan = {'resource_changes': [{'mode': 'managed', 'type': kind, 'change': {'actions': ['create'], 'after': value}} for kind in kinds]}
        runner.machine_changes(plan)
        for field in ['tags', 'volume_tags']:
            changed = copy.deepcopy(plan)
            changed['resource_changes'][0]['change']['after'][field] = {}
            with self.assertRaisesRegex(ValueError, 'ownership tags'):
                runner.machine_changes(changed)
        changed = copy.deepcopy(plan)
        changed['resource_changes'][0]['change']['after']['tags']['sandbox-kit-environment'] = 'another-sandbox-kit'
        with self.assertRaisesRegex(ValueError, 'ownership tags'):
            runner.machine_changes(changed)
        changed = copy.deepcopy(plan)
        changed['resource_changes'][0]['change']['actions'] = ['delete', 'create']
        with self.assertRaises(ValueError):
            runner.machine_changes(changed)
        changed = copy.deepcopy(plan)
        changed['resource_changes'].append(copy.deepcopy(changed['resource_changes'][0]))
        with self.assertRaises(ValueError):
            runner.machine_changes(changed)
        with self.assertRaises(ValueError):
            runner.machine_changes(plan, reapply=True)

    def test_environment_operations_reject_shared_marker_even_with_environment_tag(self):
        tags = {'KitEnvironment': REFERENCE, 'created-by-sandbox-kit': 'true',
                'sandbox-kit-environment': REFERENCE + '-sandbox-kit'}
        hosts = [{'Tags': [{'Key': key, 'Value': value} for key, value in tags.items()]} for _ in range(2)]
        runner.verify_environment_instances(hosts)
        hosts[0]['Tags'][-1]['Value'] = 'shared-sandbox-kit'
        with self.assertRaisesRegex(ValueError, 'shared resources are excluded'):
            runner.verify_environment_instances(hosts)

    def test_translated_private_source_checked_before_machine_creation(self):
        config = {'foundation': {'vpc_id': 'vpc-reviewed', 'vpn_cidr': '10.0.1.7/32'}}
        access = {'VpcId': 'vpc-reviewed', 'PrivateIpAddress': '10.0.1.7', 'State': {'Name': 'running'},
                  'Tags': [{'Key': 'KitSharedBase', 'Value': 'sandboxkit'},
                           {'Key': 'KitRole', 'Value': 'wireguard'}]}
        runner.verify_private_source(config, [access])
        for cidr in ['10.100.0.0/24', '10.0.1.0/24', '10.0.1.8/32', '0.0.0.0/0']:
            changed = copy.deepcopy(config)
            changed['foundation']['vpn_cidr'] = cidr
            with self.assertRaisesRegex(ValueError, 'translated access host'):
                runner.verify_private_source(changed, [access])
        for hosts in [[], [access, access]]:
            with self.assertRaises(ValueError):
                runner.verify_private_source(config, hosts)
        for key, value in [('VpcId', 'vpc-other'), ('State', {'Name': 'stopped'}), ('Tags', [])]:
            changed = dict(access, **{key: value})
            with self.assertRaises(ValueError):
                runner.verify_private_source(config, [changed])

    def test_disposable_platform_cleanup_rejects_foreign_owners_and_non_deletes(self):
        addresses = ['module.foundation_storage[0].helm_release.nfs',
                     'module.foundation_storage[0].kubernetes_storage_class_v1.nfs["nfs-csi"]',
                     'module.foundation_storage[0].kubernetes_storage_class_v1.nfs["nfs-csi-activemq"]']
        plan = {'resource_changes': [{'mode': 'managed', 'address': address,
                                     'change': {'actions': ['delete']}} for address in addresses]}
        self.assertEqual(len(runner.disposable_platform_changes(plan)), 3)
        self.assertEqual(runner.disposable_platform_changes({}), [])
        for address, actions in [('module.unrelated.aws_instance.host', ['delete']),
                                 (addresses[0], ['delete', 'create']), (addresses[0], ['update'])]:
            changed = copy.deepcopy(plan)
            changed['resource_changes'][0].update(address=address, change={'actions': actions})
            with self.assertRaises(ValueError):
                runner.disposable_platform_changes(changed)

    def test_bundle_hash_and_path_escape_denied_before_extract(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            archive = folder / 'bad.tar'
            with tarfile.open(archive, 'w') as output:
                info = tarfile.TarInfo('../escaped')
                info.size = 1
                output.addfile(info, io.BytesIO(b'x'))
            with self.assertRaises(ValueError):
                unpack(archive, '0' * 64, folder / 'out', {'review.json': None})
            with self.assertRaises(ValueError):
                unpack(archive, runner.sha(archive), folder / 'out', {'review.json': None})
            self.assertFalse((folder / 'escaped').exists())

    def test_nfs_global_clients_and_shared_pg_disk_denied(self):
        config = {'account': '999900001111', 'region': 'ap-south-1', 'instance_id': 'i-' + '1' * 17,
                  'domain': 'sandboxkit.sandbox.fixture.invalid',
                  'volumes': {name: 'vol-' + str(i) * 17 for i, name in enumerate(['nfs', 'postgres', 'activemq'], 1)},
                  'initialize_volume_ids': [], 'client_cidrs': ['10.0.3.0/24'], 'node_private_ip': '10.0.3.11',
                  'nfs_uid': 1001, 'nfs_gid': 1001, 'nfs_mode': '0777'}
        support.validate(config)
        changed = copy.deepcopy(config)
        changed['client_cidrs'] = ['0.0.0.0/0']
        with self.assertRaises(ValueError):
            support.validate(changed)
        changed = copy.deepcopy(config)
        changed['volumes']['postgres'] = changed['volumes']['nfs']
        with self.assertRaises(ValueError):
            support.validate(changed)
        selected = copy.deepcopy(config)
        selected['domain'] = 'hackathon-small.sandbox.fixture.invalid'
        del selected['volumes']['activemq']
        support.validate(selected)
        # The host cannot read the config; the runner enforces the registered layout (see test_foundation_config).
        selected['volumes']['extra'] = 'vol-' + '3' * 17
        with self.assertRaises(ValueError):
            support.validate(selected)
        only_nfs = copy.deepcopy(config)
        only_nfs['volumes'] = {'nfs': config['volumes']['nfs']}
        with self.assertRaises(ValueError):
            support.validate(only_nfs)

    def run_probe(self, missing=False, false_result=False):
        calls = []
        def fake(command, **kwargs):
            calls.append((command, kwargs.get('input')))
            if 'get' in command and 'pvc' in command:
                name = command[command.index('pvc') + 1]
                return subprocess.CompletedProcess(command, 1 if missing else 0, json.dumps({'status': {'phase': 'Bound'}, 'spec': {'volumeName': name}}))
            if 'get' in command and 'pv' in command:
                name = command[command.index('pv') + 1]
                return subprocess.CompletedProcess(command, 0, json.dumps({'spec': {'persistentVolumeReclaimPolicy': 'Retain', 'csi': {'driver': 'nfs.csi.k8s.io', 'volumeHandle': name}}}))
            if 'logs' in command:
                result = {'nfs_file_hashes': not false_result, 'postgres_row': True, 'postgres_major': 15, 'postgres_data_directory': True}
                return subprocess.CompletedProcess(command, 0, json.dumps(result))
            return subprocess.CompletedProcess(command, 0, '')
        with tempfile.TemporaryDirectory() as folder:
            password = Path(folder) / 'fixture-password'
            password.write_text('a' * 64)
            password.chmod(0o600)
            argv = ['probe', '--lock', str(KIT / 'upstream-lock.json'), '--server', '10.0.3.10',
                    '--password-file', str(password), '--mode', 'assert', '--execute-reviewed-test']
            with patch.object(sys, 'argv', argv), patch.object(subprocess, 'run', side_effect=fake), contextlib.redirect_stdout(io.StringIO()) as output:
                if missing or false_result:
                    with self.assertRaises((ValueError, RuntimeError)):
                        probe.main()
                else:
                    probe.main()
                    self.assertTrue(json.loads(output.getvalue())['postgres_row'])
        return calls

    def test_restart_waits_through_api_connection_refusal(self):
        with patch.object(runner.time, 'sleep'), patch.object(runner.time, 'monotonic', side_effect=[0, 1]):
            from unittest.mock import Mock
            check = Mock(side_effect=[RuntimeError('connection refused'), 'ready'])
            self.assertEqual(runner.wait_for_service(check), 'ready')
            self.assertEqual(check.call_count, 2)

    def test_restart_readiness_timeout_stops_acceptance(self):
        with patch.object(runner.time, 'monotonic', side_effect=[0, 600]):
            with self.assertRaisesRegex(RuntimeError, 'did not become ready'):
                runner.wait_for_service(lambda: (_ for _ in ()).throw(RuntimeError('not ready')))

    def test_recovery_does_not_recreate_missing_claims(self):
        calls = self.run_probe(missing=True)
        self.assertTrue(calls)
        self.assertFalse(any('apply' in command or 'delete' in command for command, _ in calls))

    def test_recovery_uses_new_pod_without_recreating_claims(self):
        calls = self.run_probe()
        applied = [json.loads(data) for command, data in calls if 'apply' in command]
        self.assertEqual([obj['kind'] for obj in applied], ['Secret', 'Pod'])
        self.assertTrue(any('delete' in command and 'pod/probe' in command for command, _ in calls))
        env = applied[1]['spec']['containers'][0]['env']
        self.assertEqual(next(row['value'] for row in env if row['name'] == 'MODE'), 'assert')

    def test_partial_probe_success_is_not_acceptance(self):
        self.run_probe(false_result=True)

    def test_cleanup_stops_compute_even_when_private_fixture_is_unavailable(self):
        calls = []
        def unavailable():
            raise RuntimeError('fixture unavailable')
        result = runner.retained_cleanup(unavailable, lambda: calls.append('stop-owned-instances'))
        self.assertEqual(calls, ['stop-owned-instances'])
        self.assertFalse(result['fixtures_removed'])
        self.assertTrue(result['environment_instances_stopped'])
        self.assertTrue(result['disks_retained'])


    def test_cleanup_retains_both_failure_types_without_raw_error_messages(self):
        def fixture_failure(): raise OSError('private fixture detail must not escape')
        def stop_failure(): raise RuntimeError('private stop detail must not escape')
        result = runner.retained_cleanup(fixture_failure, stop_failure)
        self.assertFalse(result['environment_instances_stopped'])
        self.assertEqual(result['fixture_cleanup_error_type'], 'OSError')
        self.assertEqual(result['stop_error_type'], 'RuntimeError')
        self.assertNotIn('private fixture detail', json.dumps(result))
        self.assertNotIn('private stop detail', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
