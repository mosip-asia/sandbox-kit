"""The platform apply may create the Istio gateways only once the API serves their resource types (run 45972162697 failed there: "no matches for kind Gateway"), and
the failure evidence survives a read that returned nothing (the same run lost its bundle to one empty file). The mesh release must not report success before that check
ends: the Helm provider does not pass wait_for_jobs on a first install, so the Job is a Helm hook. The ordering itself is proved on a real cluster by
tests/linux/istio_ordering_kind.py.

REAL: the generated readiness script, run by sh; the retention checks. SIMULATED: kubectl and sleep (stubs on PATH), the store."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import build_prerequisite_inputs as prerequisites

KUBECTL = '''#!/bin/sh
case "$*" in
  *"get --raw /apis/"*)
    n=$(cat "$STATE/reads" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$STATE/reads"
    round=$(( (n - 1) / %d + 1 ))
    case " $(cat "$STATE/served") " in
      *" $round "*) for r in envoyfilters gateways virtualservices authorizationpolicies; do printf '{"name":"%%s"}' "$r"; done ;;
      *) printf '{"name":"destinationrules"}' ;;
    esac ;;
esac
'''


def script():
    commands = ['set -eu'] + prerequisites.served_checks(prerequisites.ISTIO_TYPES)
    return '\n'.join(commands) + '\necho READY\n'


class Readiness(unittest.TestCase):
    def run_script(self, served_rounds):
        """`served_rounds`: the numbers of the discovery rounds in which the API lists the types."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, body in (('kubectl', KUBECTL % len(prerequisites.ISTIO_TYPES)), ('sleep', '#!/bin/sh\n'), ('timeout', '#!/bin/sh\nshift\nexec "$@"\n')):
                (root / name).write_text(body)
                (root / name).chmod(0o700)
            (root / 'served').write_text(' '.join(map(str, served_rounds)))
            done = subprocess.run(['sh', '-c', script()], env={'PATH': folder + os.pathsep + os.environ['PATH'], 'STATE': folder}, capture_output=True, text=True,
                                  timeout=60)
            return done.returncode, done.stdout

    def test_it_waits_until_the_types_are_served_three_times_in_a_row(self):
        code, output = self.run_script(range(4, 90))
        self.assertEqual((code, output.strip()), (0, 'READY'))

    def test_one_gap_between_control_nodes_starts_the_count_again(self):
        # served, served, not yet, then only twice more before the limit: never three in a row
        code, output = self.run_script([1, 2, 79, 80])
        self.assertEqual(code, 1)
        self.assertNotIn('READY', output)

    def test_it_fails_when_the_types_never_appear(self):
        code, output = self.run_script([])
        self.assertEqual(code, 1)
        self.assertIn('does not serve every required resource type', output)

    def test_the_mesh_job_waits_for_every_type_the_next_releases_create(self):
        needed = set()
        sources = list((KIT / 'terraform/modules/istio-gateway/chart/templates').glob('*.yaml'))
        sources += (KIT / 'terraform/upstream/infra-prerequisites/utils/httpbin').glob('*.yaml')
        for path in sources:
            for block in re.split(r'(?m)^---', path.read_text()):
                version = re.search(r'(?m)^apiVersion: *((?:networking|security)\.istio\.io/\S+)', block)
                kind = re.search(r'(?m)^kind: *(\S+)', block)
                if version and kind:
                    needed.add((version.group(1), re.sub('cy$', 'cie', kind.group(1).lower()) + 's'))
        self.assertTrue(needed)
        self.assertLessEqual(needed, set(prerequisites.ISTIO_TYPES))
        mesh = json.loads((KIT / 'terraform/modules/profile-platform/test-fixtures/mesh.json').read_text())
        job, = [r for r in mesh['resources'] if r['kind'] == 'Job']
        recipe = job['spec']['template']['spec']['containers'][0]['command'][2]
        self.assertIn('\n'.join(prerequisites.served_checks(prerequisites.ISTIO_TYPES)), recipe)
        self.assertLess(recipe.index('rollout status deployment/istio-ingressgateway-internal'), recipe.index('get --raw'))


    def test_the_mesh_check_is_a_hook_that_stays_and_nothing_else_became_one(self):
        import workload_contract
        mesh = json.loads((KIT / 'terraform/modules/profile-platform/test-fixtures/mesh.json').read_text())['resources']
        job, = [r for r in mesh if r['kind'] == 'Job']
        self.assertEqual(job['metadata']['annotations'], {'helm.sh/hook': 'post-install,post-upgrade', 'helm.sh/hook-delete-policy': 'before-hook-creation'})
        self.assertTrue(workload_contract.persists_after_install(job), 'verification still finds it after the install')
        # its account and permissions are ordinary resources, so they exist before the hook runs
        self.assertEqual([r['kind'] for r in mesh if 'helm.sh/hook' in r['metadata'].get('annotations', {})], ['Job'])


class Evidence(unittest.TestCase):
    def test_an_empty_read_does_not_lose_the_failure_bundle(self):
        import cluster_phase_diagnostics as diagnostics
        seen = {}

        def retain(environment, chain_id, stage, action, attempt, work, names, *, store):
            seen.update({name: (Path(work) / name).read_bytes() for name in names})
            return {}
        with patch.object(diagnostics.chain_stage_output, 'retain', retain):
            diagnostics.retain_diagnostics('sandboxkit', 'chain-1', 'platform', 1, {'routing/keycloak-status.txt': b'', 'stage.log': b'x'}, store=None)
        self.assertEqual(seen, {'routing/keycloak-status.txt': b'(no output)\n', 'stage.log': b'x'})


if __name__ == '__main__':
    unittest.main()
