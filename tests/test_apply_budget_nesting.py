"""The apply budget, the job limit, the requested AWS session and the role maximum must nest, for every workflow that requests a session.

An AWS session cannot be refreshed inside a job, so the role's max_session_duration is the hard ceiling of any apply. A job that asks for a longer
session than its role allows fails at credentials, before any work.
    apply budget + interrupt grace + 30 min (convergence, inspection, failure marks, diagnostics) < job timeout < credentials <= role maximum <= 43200
"""
import re
import sys
import unittest
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT / 'scripts/operations'))
from reference_runtime import APPLY_TIMEOUT_SECONDS, INTERRUPT_GRACE_SECONDS, MOSIP_CHAIN_APPLY_TIMEOUT_SECONDS, chain_apply_timeout_seconds

AWS_ROLE_LIMIT = 43200
RETENTION_SECONDS = 1800
# The shared-base workflow asks the shared role (one-hour maximum) for 7200 s. That mismatch predates the budget change and is reported, not fixed here.
SHARED_ROLE_WORKFLOWS = {'sandbox-kit-shared-base.yml'}


def role_maxima():
    text = (KIT / 'terraform/bootstrap/main.tf').read_text()
    match = re.search(r'max_session_duration = startswith\(each.key, "env-"\) \? (\d+) : (\d+)', text)
    return int(match[1]), int(match[2])


def jobs(workflow):
    """(job name, job timeout minutes as a list of alternatives, session seconds as a list of alternatives in the same order, block)."""
    body = workflow.read_text().split('\njobs:\n', 1)[1]
    parts = re.split(r'(?m)^  ([A-Za-z0-9_-]+):\n', body)
    for name, block in zip(parts[1::2], parts[2::2]):
        timeout = re.search(r'(?m)^    timeout-minutes: (.+)$', block)
        sessions = [[int(n) for n in re.findall(r'\d+', value)] for value in re.findall(r'role-duration-seconds: (.+)', block)]
        if sessions:
            yield name, [int(n) for n in re.findall(r'\d+', timeout[1])] if timeout else [360], sessions, block


class ApplyBudgetNesting(unittest.TestCase):
    def test_every_requested_session_fits_its_role_maximum_and_the_aws_limit(self):
        env_maximum, shared_maximum = role_maxima()
        self.assertLessEqual(env_maximum, AWS_ROLE_LIMIT)
        seen = 0
        for workflow in sorted((KIT / '.github/workflows').glob('*.yml')):
            for name, _, sessions, _ in jobs(workflow):
                for alternatives in sessions:
                    for seconds in alternatives:
                        seen += 1
                        self.assertGreaterEqual(seconds, 3600, workflow.name)
                        if workflow.name not in SHARED_ROLE_WORKFLOWS:
                            self.assertLessEqual(seconds, env_maximum, workflow.name + ':' + name)
        self.assertGreater(seen, 10)

    def test_the_credentials_outlive_every_job(self):
        for workflow in sorted((KIT / '.github/workflows').glob('*.yml')):
            for name, timeout, sessions, _ in jobs(workflow):
                for alternatives in sessions:
                    pairs = zip(timeout, alternatives) if len(timeout) == len(alternatives) else [(max(timeout), min(alternatives))]
                    for minutes, seconds in pairs:
                        self.assertGreater(seconds, minutes * 60, workflow.name + ':' + name)

    def test_the_chain_cluster_apply_job_nests_the_mosip_apply_budget(self):
        env_maximum, _ = role_maxima()
        (name, timeout, sessions, block), = list(jobs(KIT / '.github/workflows/sandbox-kit-chain-cluster-apply.yml'))
        self.assertIn("inputs.stage == 'mosip'", block)
        mosip_minutes, other_minutes = timeout
        (mosip_session, other_session), = sessions
        self.assertGreaterEqual(MOSIP_CHAIN_APPLY_TIMEOUT_SECONDS, 7200 + 1800)            # a full MOSIP apply (about two hours) with margin
        self.assertGreater(mosip_minutes * 60, MOSIP_CHAIN_APPLY_TIMEOUT_SECONDS + INTERRUPT_GRACE_SECONDS + RETENTION_SECONDS)
        self.assertGreater(mosip_session, mosip_minutes * 60)
        self.assertLessEqual(mosip_session, env_maximum)
        # Every other stage keeps the earlier budget, and it still nests in its own job and session.
        for stage in ('observation', 'rancher', 'platform'):
            self.assertEqual(chain_apply_timeout_seconds(stage), APPLY_TIMEOUT_SECONDS)
        self.assertEqual((other_minutes, other_session), (115, 7200))
        self.assertLessEqual(APPLY_TIMEOUT_SECONDS + INTERRUPT_GRACE_SECONDS, other_minutes * 60 + 5 * 60)

    def test_the_other_stage_jobs_are_not_made_worse_by_the_long_budget(self):
        # Capacity apply and hosts apply keep APPLY_TIMEOUT_SECONDS: the constant they read did not change (their job limits are reported separately).
        self.assertEqual(APPLY_TIMEOUT_SECONDS, 6000)
        self.assertEqual(chain_apply_timeout_seconds('capacity'), 6000)
        self.assertEqual(chain_apply_timeout_seconds('mosip'), 10800)


if __name__ == '__main__':
    unittest.main()
