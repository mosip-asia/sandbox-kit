"""The reference MOSIP releases that need an initializer Job's result wait for that Job. A first Helm install does not wait for Jobs (the provider ignores
wait_for_jobs there), so ordering between releases is not ordering between their Jobs. The behaviour of the gate itself is proved on a real cluster by
tests/linux/istio_ordering_kind.py."""
import json
from pathlib import Path
import re
import unittest

KIT = Path(__file__).resolve().parents[1]
MODULE = (KIT / 'terraform/modules/mosip-applications/main.tf').read_text()
BLOCKS = dict(re.findall(r'module "(\w+)" \{(.*?)^\}', MODULE, re.S | re.M))


def parents(name):
    found = re.search(r'depends_on\s*=\s*\[([^]]*)\]', BLOCKS[name])
    return re.findall(r'module\.(\w+)', found.group(1)) if found else []


def ancestors(name):
    found = set()
    for parent in parents(name):
        found |= {parent} | ancestors(parent)
    return found


class Gates(unittest.TestCase):
    def declared(self):
        """(consumer, initializer, Job, namespace) as the selection profile declares them for the same releases."""
        selection = json.loads((KIT / 'terraform/profiles/hackathon/selection.json').read_text())
        rows, components = [], {}

        def walk(node):
            if isinstance(node, dict):
                if 'name' in node and 'kind' in node:
                    components[node['name']] = node
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(selection)
        for name, component in components.items():
            for edge in component.get('after', []):
                if edge['wait'] == 'job_complete':
                    source = components[edge['component']]
                    rows.append((name.replace('-', '_'), edge['component'].replace('-', '_'), source['job'], source['namespace']))
        return rows

    def test_every_declared_job_dependency_passes_through_a_gate_on_that_job(self):
        rows = self.declared()
        self.assertGreaterEqual(len(rows), 7)
        for consumer, source, job, namespace in rows:
            with self.subTest(consumer=consumer, source=source):
                self.assertIn(consumer, BLOCKS)
                gate = 'wait_' + source
                self.assertIn(gate, ancestors(consumer))
                self.assertEqual(parents(gate), [source])
                self.assertIn('"../job-gate"', BLOCKS[gate])
                self.assertRegex(BLOCKS[gate], r'job\s*=\s*"%s"' % job)
                self.assertRegex(BLOCKS[gate], r'namespace\s*=\s*"%s"' % namespace)

    def test_every_wait_the_upstream_deployment_declares_is_gated(self):
        """The pinned upstream deployment file runs a wait-for-<job> hook before some releases. The Kit runs no upstream hook, so each needs a gate."""
        upstream = KIT / 'terraform/upstream/infra-mosip/Helmsman'
        declared = (upstream / 'dsf/mosip-platform-java21/mosip-dsf.yaml').read_text()
        rows, release = [], None
        for line in declared.splitlines():
            found = re.match(r'^  ([a-z0-9-]+):\s*$', line)
            release = found.group(1) if found else release
            hook = re.search(r'^\s*preInstall:.*?(wait-for-[a-z]+\.sh)', line)
            if hook:
                script = (upstream / 'hooks' / hook.group(1)).read_text()
                job, namespace = re.search(r'get job ([a-z0-9-]+) -n ([a-z0-9-]+)', script).groups()
                rows.append((release, job, namespace))
        self.assertEqual(sorted(rows), [('ida-auth', 'ida-keygen', 'ida'), ('keymanager', 'kernel-keygen', 'keymanager'), ('regproc-workflow', 'regproc-salt', 'regproc')])
        for consumer, job, namespace in rows:
            with self.subTest(consumer=consumer):
                gate = 'wait_' + job.replace('-', '_')
                self.assertIn(gate, ancestors(consumer.replace('-', '_')))
                self.assertRegex(BLOCKS[gate], r'job\s*=\s*"%s"' % job)
                self.assertRegex(BLOCKS[gate], r'namespace\s*=\s*"%s"' % namespace)

    def test_nothing_after_an_initializer_skips_its_gate(self):
        for gate in [n for n in BLOCKS if n.startswith('wait_')]:
            source = parents(gate)[0]
            followers = [n for n in BLOCKS if n != gate and source in parents(n)]
            self.assertEqual(followers, [], source)

    def test_passed_gates_leave_nothing_for_the_verification_census_to_reject(self):
        """The census rejects every workload in a contract namespace that the contract does not list. A gate that passed is deleted by Helm (hook-succeeded)."""
        import hashlib
        import sys
        import tempfile
        sys.path.insert(0, str(KIT / 'scripts/operations'))
        sys.path.insert(0, str(KIT / 'scripts/implementation'))
        import reference_collectors
        from kit_environments import reference
        gate = (KIT / 'terraform/modules/job-gate/main.tf').read_text()
        policy = re.search(r'"helm\.sh/hook-delete-policy" = "([^"]+)"', gate).group(1).split(',')
        self.assertIn('before-hook-creation', policy)
        self.assertNotIn('hook-failed', policy, 'a failed gate keeps its Job and log')
        gates = [(re.search(r'namespace\s*=\s*"([^"]+)"', BLOCKS[n]).group(1), re.search(r'job\s*=\s*"([^"]+)"', BLOCKS[n]).group(1))
                 for n in BLOCKS if n.startswith('wait_')]
        contract = json.dumps({'cluster': 'main', 'resources': [{'kind': 'Job', 'namespace': ns, 'name': job} for ns, job in gates]}).encode()
        live = [(ns, job) for ns, job in gates] + [(ns, 'kit-wait-' + job) for ns, job in gates if 'hook-succeeded' not in policy]

        class Cluster(reference_collectors.KubernetesCollector):
            def obj(self, cluster, argv):
                kind = {'deployments': 'Deployment', 'statefulsets': 'StatefulSet', 'daemonsets': 'DaemonSet', 'jobs': 'Job'}[argv[1]]
                return {'kind': 'List', 'items': [{'kind': 'Job', 'metadata': {'namespace': ns, 'name': name}} for ns, name in live] if argv[1] == 'jobs' else []}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve() / 'contract.json'
            path.write_bytes(contract)
            path.chmod(0o600)
            report = Cluster(None, '/unused', {'main': {}, 'observ': {}}).reject_unexpected_workloads(
                str(path), hashlib.sha256(contract).hexdigest(), 'main', reference_collectors.reference_kit_workloads(
                    reference()['id'], 'main'))
        self.assertEqual(report['owned_count'], 0, report['owned'])

    def test_a_gate_is_never_taken_for_a_destructive_initializer(self):
        import sys
        sys.path.insert(0, str(KIT / 'scripts/operations'))
        from reference_bootstrap import initializer_changes
        changes = [{'mode': 'managed', 'type': 'helm_release', 'address': 'module.applications[0].module.%s.helm_release.gate' % name,
                    'change': {'actions': ['create'], 'after': {'name': 'kit-wait-job'}, 'before': None}} for name in BLOCKS if name.startswith('wait_')]
        self.assertEqual(initializer_changes({'resource_changes': changes}), {})


if __name__ == '__main__':
    unittest.main()
