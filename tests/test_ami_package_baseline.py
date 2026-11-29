"""Exercise the actual console capture format without booting a VM."""
import base64
import io
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zlib

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT/'scripts/implementation'))
from read_ami_package_baseline import decode_console


class AmiPackageBaseline(unittest.TestCase):
    def test_ec2_transport_timestamps_inside_payload(self):
        status = 'Package: sample\nStatus: install ok installed\n'
        raw = {'schema_version': 1, 'os': {'ID':'ubuntu','VERSION_ID':'24.04','VERSION_CODENAME':'noble'},
               'architecture':'amd64','status':status,'status_sha256':hashlib.sha256(status.encode()).hexdigest()}
        data = base64.b64encode(zlib.compress(json.dumps(raw).encode())).decode()
        framed = data[:31] + '[2026-10-18T09:54:45.706425]' + data[31:]
        console = 'KIT_AMI_BASELINE_BEGIN\n'+framed+'\nKIT_AMI_BASELINE_END'
        for text in [console, base64.b64encode(console.encode()).decode()]:
            self.assertEqual(decode_console(text)['status'], status)
        self.assertIsNone(decode_console(console.replace('[2026-10-18T09:54:45.706425]', '[unexpected]')))

    def test_actual_capture_preserves_dependency_fields_and_round_trips_console(self):
        script = (KIT/'terraform/checks/ami-package-baseline/capture-packages.sh').read_text()
        code = script.split("python3 - <<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
        status = 'Package: sample\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\nDepends: core (= 1),\n extra\nDescription: private-description-omitted\n\nPackage: core\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n'
        release = 'ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n'
        output = io.StringIO()
        class Console:
            def __enter__(self): return output
            def __exit__(self, *args): return False
        with patch.object(Path, 'read_text', autospec=True, side_effect=lambda path: status if str(path)=='/var/lib/dpkg/status' else release), patch('subprocess.check_output', return_value='amd64\n'), patch('builtins.open', return_value=Console()):
            exec(compile(code, '<capture-script>', 'exec'), {})
        for text in [output.getvalue(), base64.b64encode(output.getvalue().encode()).decode()]:
            payload = decode_console(text)
            self.assertEqual(payload['package_count'], 2)
            self.assertIn('Depends: core (= 1),\n extra', payload['status'])
            self.assertNotIn('Description:', payload['status'])

    def test_corrupt_baseline_does_not_pass(self):
        raw = {'schema_version': 1, 'os': {'ID':'ubuntu','VERSION_ID':'24.04','VERSION_CODENAME':'noble'},
               'architecture':'amd64','status':'Package: x\n','status_sha256':'0'*64}
        data=base64.b64encode(zlib.compress(json.dumps(raw).encode())).decode()
        with self.assertRaises(ValueError):
            decode_console('KIT_AMI_BASELINE_BEGIN\n'+data+'\nKIT_AMI_BASELINE_END')
