"""Every workflow_dispatch entry uses the shared actor verifier."""
from pathlib import Path
import re
import sys
import unittest


KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'tests'))
import operator_stub
import orchestrator_actor
import verify_authorized_actor
SHARED_CHECK = './.github/actions/verify-authorized-actor'
DIRECT_ENTRY_JOBS = {
    'sandbox-kit-orchestrator.yml': {'status', 'cancel', 'authorize_start', 'resume_checkpoint', 'destroy_check', 'op_check', 'chain_evidence'},
    # The development workflows are entered at their first job; later jobs such as mosip_final only select a pass the entry job's chain already authorized, as in the orchestrator.
    'sandbox-kit-orchestrator-dev-0-to-n.yml': {'authorize_start', 'dev_hold'},
    'sandbox-kit-orchestrator-dev-n1-to-end.yml': {'authorize', 'retained'},
    'sandbox-kit-orchestrator-dev-finish.yml': {'check'},
    'sandbox-kit-orchestrator-hackathon-hold.yml': {'authorize_start', 'hackathon_hold'},
}


def _job_blocks(source):
    lines = source.splitlines()
    jobs_index = next((index for index, line in enumerate(lines) if line == 'jobs:'), None)
    if jobs_index is None:
        return {}
    starts = []
    for index in range(jobs_index + 1, len(lines)):
        match = re.fullmatch(r'  ([A-Za-z0-9_-]+):\s*', lines[index])
        if match:
            starts.append((index, match.group(1)))
        elif lines[index] and not lines[index].startswith(' '):
            break
    result = {}
    for offset, (start, name) in enumerate(starts):
        end = starts[offset + 1][0] if offset + 1 < len(starts) else len(lines)
        result[name] = '\n'.join(lines[start:end])
    return result


class DispatchActorWorkflowCoverage(unittest.TestCase):
    def test_the_shared_entrypoint_decides_by_the_repository_permission(self):
        config = {'github': {'repository': 'mosip-asia/sandbox-kit', 'branch': 'main'}}
        actions = {'repository': 'mosip-asia/sandbox-kit', 'ref': 'refs/heads/main',
                   'event_name': 'workflow_dispatch', 'actor': 'kit-owner', 'actor_id': '12345',
                   'triggering_actor': 'kit-owner'}
        event = {'sender': {'login': 'kit-owner', 'id': 12345},
                 'repository': {'full_name': 'mosip-asia/sandbox-kit'}}
        repository = operator_stub.Repository(**{'kit-owner': 12345})
        with operator_stub.granting(repository):
            self.assertEqual(verify_authorized_actor.verify(actions=actions, event=event, config=config)['permission'], 'write')
            repository.grants['kit-owner'] = ('read', 'triage')
            with self.assertRaises(orchestrator_actor.ActorCheckFailure):
                verify_authorized_actor.verify(actions=actions, event=event, config=config)

    def test_every_dispatchable_workflow_uses_the_shared_check(self):
        workflows = sorted((KIT / '.github/workflows').glob('*.yml'))
        dispatchable = [path for path in workflows if re.search(r'^\s*workflow_dispatch\s*:', path.read_text(), re.M)]
        self.assertTrue(dispatchable)
        missing = [path.name for path in dispatchable if SHARED_CHECK not in path.read_text()]
        self.assertEqual(missing, [])

    def test_each_local_execution_entry_in_dispatchable_workflows_is_checked(self):
        for path in sorted((KIT / '.github/workflows').glob('*.yml')):
            source = path.read_text()
            if not re.search(r'^\s*workflow_dispatch\s*:', source, re.M):
                continue
            jobs = _job_blocks(source)
            if path.name in DIRECT_ENTRY_JOBS:
                selected = DIRECT_ENTRY_JOBS[path.name]
                self.assertTrue(selected <= jobs.keys(), path.name)
            elif path.name == 'sandbox-kit-reference-stages.yml':
                selected = {'rehearse', 'reviewed-stage'}
                self.assertTrue(selected <= jobs.keys(), path.name)
            else:
                selected = {name for name, block in jobs.items() if '\n    steps:' in block}
            for name in selected:
                with self.subTest(workflow=path.name, job=name):
                    block = jobs[name]
                    step_starts = [index for index, line in enumerate(block.splitlines())
                                   if line.startswith('      - ')]
                    steps = []
                    rows = block.splitlines()
                    for offset, start in enumerate(step_starts):
                        end = step_starts[offset + 1] if offset + 1 < len(step_starts) else len(rows)
                        steps.append('\n'.join(rows[start:end]))
                    checkout = next((index for index, step in enumerate(steps)
                                     if re.search(r'uses:\s*actions/checkout@', step)), None)
                    actor = next((index for index, step in enumerate(steps)
                                  if SHARED_CHECK in step), None)
                    self.assertIsNotNone(checkout)
                    self.assertEqual(actor, checkout + 1)


if __name__ == '__main__':
    unittest.main()
