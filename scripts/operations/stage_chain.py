#!/usr/bin/env python3
"""Run prepare-review -> plan -> execution review -> approval -> action in one workflow job.

Each step is the same guarded entry point a separate dispatch would run, with the
same review digests and plan checks; only the dispatch boundaries are removed. The
user authorization for the approval is supplied with the dispatch. Each step's
outputs are kept under runs/<run id><step>/commands, where later recipes read them.
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

KIT = Path(__file__).resolve().parents[2]
OPS = KIT/'scripts/operations'
sys.path.insert(0, str(KIT/'scripts/implementation'))
FINAL_ACTIONS = ('deploy', 'reapply', 'recover', 'verify', 'inspect', 'prepare-esignet', 'fresh', 'smoke-public-entry', 'cleanup-public-entry', 'publish-public-entry', 'unpublish-public-entry', 'destroy-public-entry', 'remove-public-entry')
AUTHORIZATION = re.compile(r'user-[0-9]{4}-[0-9]{2}-[0-9]{2}-[a-z0-9-]{1,60}')

# Fresh eSignet deployment: earlier reviews whose live contracts each phase reuses.
COMPILER_TEMPLATE = '6b7374fafba16c6d281f79fb8330f840c4ff1b54e4c54e15c75f8b4a8d0d7636'
PHASE_TEMPLATES = {
    'integration': '25e6d54f84c7a3af978de121f4b710a64744cb16a1fbdd0fbd3b6b6f82bc3706',
    'database': '6364bb312e9637b682de165198d4969ada823055c868888523d27ff0b1116c3e',
    'iam': 'de26172db0b7de900b3a99c3958884dc3334f948e0dbbac28715f05af7785b6d',
    'dependencies': '1b6deb995a7201bf7d3fb236a0ea7c2089617b51dfc33c6f1280348e6ada3b09',
    'bootstrap': '1b6deb995a7201bf7d3fb236a0ea7c2089617b51dfc33c6f1280348e6ada3b09',
    'partner': '1ccc41dda0b2f26706905a6df9dbee5a916d36506d5614417a76502527c115a8',
    'licensing': '42c7fd22a3f780cf60a6198d07e2ff470824fd5533e3ed9e0952b910d8864258',
    'services': 'e9273ef4f4a46ba78c9270ea4b18a3edeb0ac069bc547377668789287ec05d1c',
    'verify': '573086e743619830c31cec2a8183efe9dbfc4eec017147a25f388c0d0f6dc138',
}
# Each group fits one job. 'compile' recompiles with the handoff the previous phase collected.
FRESH_GROUPS = {
    'core': [('integration', 'deploy'), ('database', 'deploy'), ('iam', 'inspect'), ('iam', 'deploy'), ('dependencies', 'verify'), 'compile'],
    'bootstrap': [('bootstrap', 'deploy'), ('partner', 'deploy')],
    'services': [('licensing', 'verify'), 'compile', ('services', 'deploy')],
    'final': [('verify', 'verify'), 'journey'],
}


def templates(environment):
    """The compiler and phase template digests for an environment.

    The reference keeps its constants. A selection environment names its own in
    terraform/profiles/<profile>/esignet-templates.json, written when the templates are uploaded.
    """
    sys.path.insert(0, str(KIT/'scripts/implementation'))
    from kit_environments import operation_scope
    scope = operation_scope(environment)
    if scope['profile'] == 'rdi-reference':
        return COMPILER_TEMPLATE, PHASE_TEMPLATES
    path = KIT/'terraform/profiles'/scope['profile']/'esignet-templates.json'
    record = json.loads(path.read_bytes())
    digests = [record['compiler'], *record['phases'].values()]
    # A selection environment also refreshes the artifact copies and prepares eSignet's retained storage.
    if (record.get('environment') != environment or set(record['phases']) != set(PHASE_TEMPLATES) | {'storage', 'copies'} or
            any(not re.fullmatch(r'[0-9a-f]{64}', value) for value in digests)):
        raise ValueError('The environment\'s eSignet template record is incomplete')
    return record['compiler'], record['phases']


# Phase names that run from a template of their own with an explicit phase override.
OVERRIDES = {'dependencies': 'dependencies', 'storage': 'storage', 'copies': 'integration'}


def groups(environment):
    """The fresh-deployment groups. A selection environment prepares eSignet's retained storage explicitly, after
    the integration pass and before the database initializer, which only accepts a create-only plan."""
    sys.path.insert(0, str(KIT/'scripts/implementation'))
    from kit_environments import operation_scope
    if operation_scope(environment)['profile'] == 'rdi-reference':
        return FRESH_GROUPS
    core = list(FRESH_GROUPS['core'])
    integration = core.index(('integration', 'deploy'))
    core.insert(integration + 1, ('copies', 'deploy'))
    core.insert(integration + 2, ('storage', 'deploy'))
    return dict(FRESH_GROUPS, core=core)


FRESH = re.compile(r'esignet-fresh:(all|core|bootstrap|services|final)(?:_([a-z]+))?x([0-9]+)x([0-9]+)(?:x([0-9a-f]{64}))?')


def raw_exclusions():
    """`aws s3 sync` exclusions for raw command output, none where unmasked diagnosis is switched on."""
    import credential_redaction
    import redact_log
    if credential_redaction.sensitive_debug_enabled():
        return []
    return [word for pattern in redact_log.RAW_PATTERNS for word in ('--exclude', pattern)]


class Chain:
    def __init__(self, a, run=subprocess.run, *, plan_recorder=None, mutation_gate=None, marker=None):
        self.a, self.run = a, run
        self.plan_recorder, self.mutation_gate, self.marker = plan_recorder, mutation_gate, marker
        self.environment = a.environment
        self.temp = Path(a.runner_temp)
        self.bundle = self.temp/'reference'
        self.logs = self.temp/'reference-logs'
        self.results = []

    def call(self, name, argv, env=None):
        log = self.logs/(name+'.log')
        with open(log, 'w') as stream:
            result = self.run(argv, stdout=stream, stderr=subprocess.STDOUT, env=env)
        if result.returncode:
            raise RuntimeError('Chain step '+name+' failed; see '+log.name)

    def guarded(self, argv):
        return [sys.executable, str(OPS/'with_guard.py'), '--oidc-role-arn', self.a.role, '--account', self.a.account,
                '--region', self.a.region, '--bucket', self.a.bucket, '--scope', 'environment', '--identity', self.environment, '--', *argv]

    def restore(self, sha, tools=True):
        if self.bundle.exists():
            shutil.rmtree(self.bundle)
        self.bundle.mkdir(mode=0o700)
        self.call('restore-'+sha[:12], ['aws', '--region', self.a.region, '--no-cli-pager', 's3', 'sync',
                  's3://'+self.a.bucket+'/environments/'+self.environment+'/reviews/stages/'+sha+'/', str(self.bundle)+'/', '--only-show-errors'])
        raw = (self.bundle/'stage.json').read_bytes()
        if hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError('Restored review digest mismatch')
        review = json.loads(raw)
        if tools:
            sys.path.insert(0, str(OPS))
            from reference_stages import prepare_bundle_tools
            prepare_bundle_tools(review, self.bundle)
        return review

    def keep(self, step, work):
        """Publish one step's outputs where a later recipe's run fetch reads them. Raw command output is not published here: no recipe reads it, and the workflow's
        last step uploads it masked with the rest of the run's diagnostics. With unmasked diagnosis switched on it is published as it is."""
        run_id = self.a.run_id+'%02d' % step
        encryption = (['--sse', 'aws:kms', '--sse-kms-key-id', self.a.kms_key_arn]
                      if getattr(self.a, 'kms_key_arn', '') else ['--sse', 'AES256'])
        self.call('keep-%02d' % step, ['aws', '--region', self.a.region, '--no-cli-pager', 's3', 'sync', str(work)+'/',
                  's3://'+self.a.bucket+'/environments/'+self.environment+'/runs/'+run_id+'/commands/', *encryption, '--only-show-errors',
                  '--exclude', 'esignet-iam*.token', *raw_exclusions()])
        return run_id

    def review_step(self, step, action, sha, recipe):
        work = self.logs/('step%02d' % step)/'commands'
        candidate = self.temp/('candidate-%02d' % step)
        self.restore(sha, tools=False)
        self.call('step%02d-%s' % (step, action), self.guarded([sys.executable, str(OPS/'review_preparation.py'), '--action', action,
                  '--bundle', str(self.bundle), '--review-sha256', sha, '--recipe', recipe, '--candidate', str(candidate),
                  '--work', str(work), '--environment', self.environment,
                  *(['--chain-id', self.a.chain_id] if recipe.startswith('public-entry-publish') else [])]))
        result = json.loads((work/'review-result.json').read_text())
        shutil.rmtree(candidate, ignore_errors=True)
        self.results.append({'step': step, 'action': action, 'recipe': recipe, 'review_sha256': result['review_sha256'],
                             'phase': result.get('phase'), 'owners': result.get('owners'), 'approved': result['approved'],
                             'plan_sha256': result.get('plan_sha256')})
        return result['review_sha256']

    def stage_step(self, step, action, sha, env=None, chain_stage=None, chain_attempt=1, review_stage=None):
        work = self.logs/('step%02d' % step)/'commands'
        review = self.restore(sha)
        python = os.environ.get('KIT_PYTHON', sys.executable)
        try:
            self.call('step%02d-%s' % (step, action), self.guarded([python, str(OPS/'reference_stages.py'), '--action', action,
                      '--review', str(self.bundle/'stage.json'), '--review-sha256', sha, '--work', str(work)]), env=env)
            if action == 'plan' and chain_stage:
                if self.plan_recorder:
                    self.plan_recorder(chain_stage, work)
                else:
                    self.call('retain-plan-'+chain_stage, [sys.executable, str(OPS/'chain_plan_evidence.py'),
                              '--environment', self.environment, '--chain-id', self.a.chain_id,
                              '--stage', chain_stage, '--review-stage', review_stage or chain_stage,
                              '--attempt', str(chain_attempt), '--work', str(work)])
        finally:
            if work.exists():
                run_id = self.keep(step, work)
                self.results.append({'step': step, 'action': action, 'review_sha256': sha, 'outputs_run_id': run_id})
        return review

    def phase_chain(self, step, compiler, compile_run, phase, final, extra=''):
        """One phase: bind -> plan -> execution review -> approval -> action. Returns (approved review, action outputs run, next step)."""
        detail = compile_run+'x'+self.capacity+'x'+templates(self.environment)[1][phase]+extra
        if phase in OVERRIDES:
            detail += 'x'+OVERRIDES[phase]
        sha = self.review_step(step, 'prepare-review', compiler, 'esignet-phase:'+detail)
        chain_stage = 'esignet-'+phase
        if final == 'deploy' and self.a.chain_id:
            try:
                self.stage_step(step+1, 'plan', sha, chain_stage=chain_stage)
                sha = self.review_step(step+2, 'prepare-review', sha, 'plan-execution:'+self.results[-1]['outputs_run_id'])
                issued_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
                sha = self.review_step(step+3, 'approve-review', sha, self.authorization)
                plan_sha = self.results[-1].get('plan_sha256')
                if self.mutation_gate:
                    self.mutation_gate(chain_stage, 'deploy', sha, plan_sha, issued_at)
                else:
                    self.call('gate-'+chain_stage, [sys.executable, str(OPS/'chain_gate.py'),
                              '--environment', self.environment, '--chain-id', self.a.chain_id,
                              '--stage', chain_stage, '--action', 'deploy', '--review-sha256', sha,
                              '--plan-sha256', plan_sha, '--review-issued-at', issued_at])
                self.mark(chain_stage, 1, 'applying')
                self.stage_step(step+4, final, sha)
                self.mark(chain_stage, 1, 'applied')
                self.mark(chain_stage, 1, 'verified')
            except Exception:
                try:
                    self.mark(chain_stage, 1, 'failed')
                except Exception:
                    pass
                raise
        else:
            self.stage_step(step+1, 'plan', sha)
            sha = self.review_step(step+2, 'prepare-review', sha, 'plan-execution:'+self.results[-1]['outputs_run_id'])
            sha = self.review_step(step+3, 'approve-review', sha, self.authorization)
            self.stage_step(step+4, final, sha)
        return sha, self.results[-1]['outputs_run_id'], step+5

    def mark(self, stage, attempt, status):
        if self.marker:
            self.marker(stage, attempt, status)
        else:
            self.call('mark-'+stage+'-'+status, [sys.executable, str(OPS/'chain_mark.py'),
                      '--environment', self.environment, '--chain-id', self.a.chain_id,
                      '--stage', stage, '--attempt', str(attempt), '--status', status])

    def gate_journey(self, review_sha, issued_at):
        if self.a.chain_id:
            if self.mutation_gate:
                return self.mutation_gate('esignet-journey', 'journey', review_sha, self.journey_plan_sha, issued_at)
            self.call('gate-esignet-journey', [sys.executable, str(OPS/'chain_gate.py'),
                      '--environment', self.environment, '--chain-id', self.a.chain_id,
                      '--stage', 'esignet-journey', '--action', 'journey', '--review-sha256', review_sha,
                      '--plan-sha256', self.journey_plan_sha, '--review-issued-at', issued_at])
        return None

    def record_journey_plan(self, review_sha):
        if self.plan_recorder:
            self.journey_plan_sha = self.plan_recorder('esignet-journey', review_sha)
        else:
            self.call('retain-plan-esignet-journey', [sys.executable, str(OPS/'chain_journey_evidence.py'),
                      '--environment', self.environment, '--chain-id', self.a.chain_id,
                      '--review-sha256', review_sha, '--stage', 'esignet-journey', '--attempt', '1'])
            self.journey_plan_sha = json.loads((self.logs/'retain-plan-esignet-journey.log').read_text().strip())['plan_sha256']

    def approval_id(self):
        if AUTHORIZATION.fullmatch(self.a.authorization):
            return self.a.authorization
        if self.a.chain_id and self.a.authorization == self.a.chain_id:
            date = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')
            return 'user-'+date+'-chain-'+self.a.chain_id.removeprefix('chain-')
        return ''

    def gate_smoke(self, action, review_sha, plan_sha, issued_at, attempt):
        stage = 'public-entry'
        if self.mutation_gate:
            return self.mutation_gate(stage, action, review_sha, plan_sha, issued_at)
        self.call('gate-'+stage+'-'+action+'-'+str(attempt), [sys.executable, str(OPS/'chain_gate.py'),
                  '--environment', self.environment, '--chain-id', self.a.chain_id, '--stage', stage,
                  '--action', action, '--review-sha256', review_sha, '--plan-sha256', plan_sha,
                  '--review-issued-at', issued_at])

    def mark_smoke(self, status, attempt):
        if self.marker:
            return self.marker('public-entry', attempt, status)
        self.call('mark-public-entry-'+str(attempt)+'-'+status, [sys.executable, str(OPS/'chain_mark.py'),
                  '--environment', self.environment, '--chain-id', self.a.chain_id, '--stage', 'public-entry',
                  '--attempt', str(attempt), '--status', status])

    def cleanup_smoke(self, create_review_sha, *, first_step=6, attempt=2):
        """Plan, approve, gate and verify cleanup as a distinct attempt."""
        sha = self.review_step(first_step, 'prepare-review', create_review_sha, 'public-entry-smoke-cleanup')
        plan_step = first_step + 1
        self.stage_step(plan_step, 'plan', sha, chain_stage='public-entry', chain_attempt=attempt, review_stage='capacity')
        plan_run = self.results[-1]['outputs_run_id']
        sha = self.review_step(first_step + 2, 'prepare-review', sha, 'stage-execution:'+plan_run)
        sha = self.review_step(first_step + 3, 'approve-review', sha, self.authorization)
        plan_sha = self.results[-1].get('plan_sha256')
        if not plan_sha:
            raise ValueError('Reviewed smoke-cleanup plan digest is missing')
        issued_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
        self.gate_smoke('cleanup', sha, plan_sha, issued_at, attempt)
        try:
            self.mark_smoke('applying', attempt)
            self.stage_step(first_step + 4, 'cleanup', sha)
        except Exception:
            try:
                self.mark_smoke('failed', attempt)
            except Exception:
                pass
            raise RuntimeError('Reviewed smoke cleanup did not complete; the public-entry inventory may need a fresh reviewed cleanup') from None
        try:
            self.mark_smoke('applied', attempt)
            self.mark_smoke('verified', attempt)
        except Exception:
            raise RuntimeError('Smoke cleanup ran, but its final status checkpoint failed') from None

    def smoke_public_entry(self):
        """Create, verify and clean the short-lived restricted listener in one guarded hosted chain."""
        if (not self.a.chain_id or not self.authorization or self.a.recipe != 'public-entry-smoke' or
                os.environ.get('KIT_PUBLIC_ENTRY_SMOKE_SOURCE_CIDR', '') == ''):
            raise ValueError('Smoke requires a chain, explicit user authorization, source /32 and public-entry-smoke recipe')
        try:
            # Create: the recipe derives an exact /32-only plan from the ordinary capacity review.
            sha = self.review_step(1, 'prepare-review', self.a.review, 'public-entry-smoke-create')
            self.stage_step(2, 'plan', sha, chain_stage='public-entry', chain_attempt=1, review_stage='capacity')
            plan_run = self.results[-1]['outputs_run_id']
            sha = self.review_step(3, 'prepare-review', sha, 'stage-execution:'+plan_run)
            sha = self.review_step(4, 'approve-review', sha, self.authorization)
            plan_sha = self.results[-1].get('plan_sha256')
            if not plan_sha:
                raise ValueError('Reviewed smoke-create plan digest is missing')
            issued_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
            self.gate_smoke('deploy', sha, plan_sha, issued_at, 1)
            create_review_sha = sha
            create_failure = False
            try:
                self.mark_smoke('applying', 1)
                self.stage_step(5, 'deploy', sha)
                self.mark_smoke('applied', 1)
                self.mark_smoke('verified', 1)
            except Exception:
                create_failure = True
                try:
                    self.mark_smoke('failed', 1)
                except Exception:
                    pass
            finally:
                # Cleanup is a separate exact Terraform plan and approval. Always attempt
                # it after the create authorization has been issued, even if status writes fail.
                try:
                    self.cleanup_smoke(create_review_sha)
                except Exception:
                    raise RuntimeError('Smoke cleanup failed after the create attempt; use a fresh reviewed cleanup before continuing') from None
            if create_failure:
                raise RuntimeError('Smoke create or its status checkpoint failed; the reviewed cleanup attempt completed') from None
        except Exception:
            raise
        return self.results

    def next_public_entry_attempt(self):
        """The attempt number the chain state gives the next public-entry plan: one more than the attempts recorded so far.
        Read from the state each time, because a failed phase may or may not have recorded its attempt."""
        import chain_authorization_dispatch as dispatch
        from chain_state_store import ChainStateStore, ended
        import kit_environments as ke
        store = dispatch.authorization_store(self.environment, ke.load())
        state = ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, self.environment, self.a.chain_id,
                                storage_protection_verifier=store.storage_protection_verifier).read()[0]
        attempts = state['stages'].get('public-entry', [])
        if attempts and attempts[-1][-1] not in ended('public-entry'):
            raise ValueError('The previous public-entry attempt has not ended')
        return len(attempts) + 1

    def public_entry_phase(self, first_step, base_sha, recipe, action, attempt, preflight=False):
        """One reviewed production public-entry phase as its own attempt: review, plan, execution review, approval, gate,
        an optional read-only live preflight, then the apply. Returns the approved review and the next free step."""
        sha = self.review_step(first_step, 'prepare-review', base_sha, recipe)
        try:
            self.stage_step(first_step + 1, 'plan', sha, chain_stage='public-entry', chain_attempt=attempt, review_stage='capacity')
        except Exception:
            # Evidence retention may have recorded the plan before a later output upload failed. Close that attempt if present.
            try:
                self.mark_smoke('failed', attempt)
            except Exception:
                pass
            raise
        plan_run = self.results[-1]['outputs_run_id']
        try:
            sha = self.review_step(first_step + 2, 'prepare-review', sha, 'stage-execution:' + plan_run)
            sha = self.review_step(first_step + 3, 'approve-review', sha, self.authorization)
            if recipe.startswith('public-entry-publish:'):
                self.public_entry_publish_review = sha
            plan_sha = self.results[-1].get('plan_sha256')
            if not plan_sha:
                raise ValueError('Reviewed public-entry plan digest is missing')
            issued_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
            step = first_step + 4
            if preflight:
                self.stage_step(step, 'verify', sha)
                step += 1
            self.gate_smoke(action, sha, plan_sha, issued_at, attempt)
            self.mark_smoke('applying', attempt)
            self.public_entry_applying = True
            if recipe.startswith('public-entry-publish:'):
                self.public_entry_publication_started = True
            self.stage_step(step, action, sha)
            self.mark_smoke('applied', attempt)
            if not recipe.startswith('public-entry-publish:'):
                self.mark_smoke('verified', attempt)
        except Exception:
            try:
                self.mark_smoke('failed', attempt)
            except Exception:
                pass
            raise RuntimeError('Public-entry ' + recipe + ' did not complete') from None
        return sha, step + 1

    def unpublish_public_entry(self, approved_sha=None, *, first_step=1, attempt=None):
        """Remove public DNS and ingress as a distinct reviewed attempt. Needs the approved publish review."""
        self.public_entry_phase(first_step, approved_sha or self.a.review, 'public-entry-unpublish', 'cleanup',
                                attempt or self.next_public_entry_attempt())
        return self.results

    def destroy_public_entry(self, *, first_step=1, attempt=None):
        """Remove the whole production entry (prepared, published, partly applied or absent) as one reviewed attempt. It starts from
        the deployment's ordinary capacity review, so it does not depend on which phase last succeeded."""
        self.public_entry_phase(first_step, self.a.review, 'public-entry-destroy:' + self.a.run_id, 'cleanup',
                                attempt or self.next_public_entry_attempt())
        return self.results

    def remove_public_entry(self):
        """Close a published entry first, then remove its remaining owners under a separate review."""
        import kit_environments as ke
        import public_entry_status
        config = ke.load()
        domain = ke.environment(self.environment, config)['domain']
        balancer, records, ingress, orphans = public_entry_status.read(self.environment, domain, config['dns']['hosted_zone_id'], config['aws']['region'])
        state, _ = public_entry_status.classify(balancer, records, domain, ingress, orphans)
        if state == 'unknown':
            raise ValueError('Public-entry state could not be established')
        if state in ('published', 'partial'):
            try:
                self.public_entry_phase(1, self.a.review, 'public-entry-close:' + self.a.run_id, 'cleanup', self.next_public_entry_attempt())
            except Exception:
                if state == 'published':
                    raise
                # A partial publication may not match the exact close plan; the independent destroy guard validates each remaining owner.
                pass
        self.destroy_public_entry(first_step=10)
        return self.results

    def record_published_intent(self, intent='published'):
        """A verified publication: from now on `resume` brings it back after a `pause`. A failed one that was removed again records `withdrawn`."""
        self.call('record-public-intent', [sys.executable, str(OPS/'chain_public_intent.py'),
                  '--environment', self.environment, '--chain-id', self.a.chain_id, '--intent', intent])

    def publish_public_entry(self):
        """Prepare the closed entry, then publish it, as two reviewed attempts. If an apply was started and anything then
        fails, always attempt the reviewed removal of the whole entry before reporting the failure, so no public DNS, ingress or
        load balancer is left. The deployment itself is never touched."""
        if not self.a.chain_id or not self.authorization:
            raise ValueError('Publication requires a chain and explicit user authorization')
        self.public_entry_applying = False
        self.public_entry_publication_started = False
        self.public_entry_publish_review = None
        approved = self.a.review
        try:
            approved, step = self.public_entry_phase(1, self.a.review, 'public-entry-prepare:' + self.a.run_id, 'deploy',
                                                     self.next_public_entry_attempt())
            publish_attempt = self.next_public_entry_attempt()
            approved, step = self.public_entry_phase(step, approved, 'public-entry-publish:' + self.a.run_id, 'deploy',
                                                     publish_attempt, preflight=True)
            import kit_environments as ke
            import public_entry_probe
            result = public_entry_probe.verify_after_publication(ke.environment(self.environment, ke.load())['domain'])
            self.results.append({'step': step, 'action': 'public-route-probe', **result})
            self.mark_smoke('verified', publish_attempt)
        except Exception:
            if self.public_entry_applying:
                if self.public_entry_publication_started:
                    try:
                        self.unpublish_public_entry(self.public_entry_publish_review, first_step=30)
                    except Exception:
                        # A partially applied publish may not admit an unpublish plan. Still attempt removal from the ordinary review.
                        pass
                try:
                    self.destroy_public_entry(first_step=40)
                except Exception:
                    raise RuntimeError('Publication failed and the reviewed entry removal failed; run destroy-public-entry before continuing') from None
                try:
                    self.record_published_intent('withdrawn')
                except Exception:
                    print('WARNING: the withdrawal could not be recorded after the failed publication.', file=sys.stderr)
                raise RuntimeError('Publication failed; the reviewed entry removal completed') from None
            raise
        # The entry is verified and stays up. Recording the intent is bookkeeping for `resume`: if it fails, say so and keep the entry,
        # because a chain with no recorded intent still republishes after a verified publication (see public_entry_intended).
        try:
            self.record_published_intent()
        except Exception:
            print('WARNING: the publication intent could not be recorded; the entry stays published and a resume still brings it back.', file=sys.stderr)
        return self.results

    def fresh(self):
        """Run the reviewed eSignet phases, including compile handoffs, in order."""
        found = FRESH.fullmatch(self.a.recipe)
        if not found:
            raise ValueError('Fresh deployment requires esignet-fresh:<group>x<compile run>x<capacity run>[x<MOSIP review>]')
        group, resume, compile_run, self.capacity, mosip = found.groups()
        group_names = ('core', 'bootstrap', 'services', 'final') if group == 'all' else (group,)
        if ('core' in group_names or 'services' in group_names) and not mosip:
            raise ValueError('A fresh compile needs the deployed MOSIP review')
        if group in ('all', 'core') and not resume and self.a.review != mosip:
            raise ValueError('The core compiler must start from the exact MOSIP review digest')
        compiler, step, runs = self.a.review, 1 + getattr(self.a, 'step_offset', 0), {}
        for current_group in group_names:
            items = list(groups(self.environment)[current_group])
            current_resume = resume if current_group == group_names[0] else None
            if current_resume:
                names = [item[0] if isinstance(item, tuple) else item for item in items]
                if current_resume not in names:
                    raise ValueError('Unknown phase to resume from: ' + current_resume)
                items = items[names.index(current_resume):]
            if current_group == 'core' and not current_resume:
                # Bind the compiler to live MOSIP inputs before planning any eSignet phase.
                compiler = self.review_step(step, 'prepare-review', templates(self.environment)[0],
                                            'esignet-compile:'+mosip)
                self.stage_step(step+1, 'prepare-esignet', compiler)
                compile_run = self.results[-1]['outputs_run_id']
                step += 2
            approved = {}
            for item in items:
                if item == 'compile':
                    if not runs.get('handoff'):
                        raise ValueError('A dependency handoff is required before the next compiler pass')
                    sha = self.review_step(step, 'prepare-review', templates(self.environment)[0],
                                           'esignet-compile:'+mosip+'x'+runs['handoff']+'x'+compile_run)
                    self.stage_step(step+1, 'prepare-esignet', sha)
                    compiler, compile_run, step = sha, self.results[-1]['outputs_run_id'], step+2
                    self.handoff = {'compiler_review': compiler, 'compile_run': compile_run}
                elif item == 'journey':
                    sha = self.review_step(step, 'prepare-review', approved['verify'], 'journey')
                    issued_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
                    sha = self.review_step(step+1, 'approve-review', sha, self.authorization)
                    if self.a.chain_id:
                        try:
                            self.record_journey_plan(sha)
                            self.gate_journey(sha, issued_at)
                            self.mark('esignet-journey', 1, 'applying')
                            self.stage_step(step+2, 'journey', sha)
                            self.mark('esignet-journey', 1, 'applied')
                            self.mark('esignet-journey', 1, 'verified')
                        except Exception:
                            try:
                                self.mark('esignet-journey', 1, 'failed')
                            except Exception:
                                pass
                            raise
                    else:
                        self.stage_step(step+2, 'journey', sha)
                    step += 3
                else:
                    phase, final = item
                    extra = 'x'+runs['iam-inspect'] if (phase, final) == ('iam', 'deploy') else ''
                    approved[phase], run, step = self.phase_chain(step, compiler, compile_run, phase, final, extra)
                    runs[phase+'-'+final] = run
                    if phase in ('dependencies', 'licensing'):
                        runs['handoff'] = run
        self.handoff = dict(getattr(self, 'handoff', {}), group=group, compiler_review=compiler, compile_run=compile_run)
        return self.results

    def execute(self):
        a = self.a
        self.authorization = self.approval_id()
        if a.final == 'smoke-public-entry':
            return self.smoke_public_entry()
        if a.final == 'publish-public-entry':
            return self.publish_public_entry()
        if a.final == 'destroy-public-entry':
            if not a.chain_id or not self.authorization or a.recipe != 'public-entry-destroy':
                raise ValueError('Entry removal requires an existing chain and explicit authorization')
            return self.destroy_public_entry()
        if a.final == 'remove-public-entry':
            if not a.chain_id or not self.authorization or a.recipe != 'public-entry-remove':
                raise ValueError('Entry removal requires an existing chain and explicit authorization')
            return self.remove_public_entry()
        if a.final == 'unpublish-public-entry':
            if not a.chain_id or not self.authorization or a.recipe != 'public-entry-unpublish':
                raise ValueError('Unpublish requires an existing chain and explicit authorization')
            return self.unpublish_public_entry()
        if a.final == 'cleanup-public-entry':
            if not a.chain_id or not self.authorization or a.recipe != 'public-entry-smoke-cleanup':
                raise ValueError('Smoke recovery requires an existing chain and explicit cleanup authorization')
            import chain_authorization_dispatch as dispatch
            from chain_state_store import ChainStateStore, ended
            import kit_environments as ke
            store = dispatch.authorization_store(self.environment, ke.load())
            record, _, _ = store.read(a.chain_id)
            if record.get('stages') != {'public-entry': ['cleanup', 'deploy', 'plan']}:
                raise ValueError('Recovery requires a smoke-only chain')
            state, _, _ = ChainStateStore(
                store.client, store.bucket, store.account_id, store.kms_key_arn,
                self.environment, a.chain_id,
                storage_protection_verifier=store.storage_protection_verifier).read()
            attempts = state['stages'].get('public-entry', [])
            if (not attempts or attempts[-1][-1] not in ended('public-entry') or
                    not any('applying' in history for history in attempts)):
                raise ValueError('Recovery requires a finished smoke apply attempt')
            self.cleanup_smoke(a.review, first_step=1, attempt=len(attempts) + 1)
            return self.results

        if (a.final not in FINAL_ACTIONS or
                (a.final != 'prepare-esignet' and not self.authorization) or
                (a.final == 'fresh' and not a.chain_id)):
            raise ValueError('Chain requires a known final action and an explicit user authorization id')
        if a.final == 'fresh':
            return self.fresh()
        sha = self.review_step(1, 'prepare-review', a.review, a.recipe)
        if a.final == 'prepare-esignet':
            self.stage_step(2, 'prepare-esignet', sha)
            return self.results
        review = self.stage_step(2, 'plan', sha)
        capability = any(s.get('capability') is not None for s in review['stages'].values())
        plan_run = self.results[-1]['outputs_run_id']
        sha = self.review_step(3, 'prepare-review', sha, ('plan-execution:' if capability else 'stage-execution:')+plan_run)
        sha = self.review_step(4, 'approve-review', sha, self.authorization)
        self.stage_step(5, a.final, sha)
        return self.results


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--environment', required=True)
    for name in ('review', 'recipe', 'final', 'authorization', 'run-id', 'runner-temp', 'role', 'account', 'region', 'bucket', 'chain-id', 'kms-key-arn'):
        p.add_argument('--'+name, required=name not in ('authorization', 'chain-id', 'kms-key-arn'), default='')
    p.add_argument('--step-offset', type=int, default=0)
    a = p.parse_args()
    import credential_redaction
    credential_redaction.configure_or_protected()          # decides whether a step's raw output may be published as it is
    chain = Chain(a)
    try:
        chain.execute()
    finally:
        summary = json.dumps({'chain': chain.results, 'next': getattr(chain, 'handoff', None)})
        (chain.logs/'chain.json').write_text(summary)
        if a.final in ('publish-public-entry', 'unpublish-public-entry', 'destroy-public-entry', 'remove-public-entry'):
            try:
                import public_entry_status
                os.environ['KIT_ENVIRONMENT'] = a.environment
                public_entry_status.main()
            except Exception:
                print('Public-entry status could not be established', flush=True)
        output = os.environ.get('GITHUB_OUTPUT')
        if output and getattr(chain, 'handoff', None):
            with open(output, 'a', encoding='utf-8') as stream:
                stream.write('compiler_review=' + chain.handoff.get('compiler_review', '') + '\n')
                stream.write('compile_run=' + chain.handoff.get('compile_run', '') + '\n')
        print(summary, flush=True)


if __name__ == '__main__':
    raise SystemExit(main())
