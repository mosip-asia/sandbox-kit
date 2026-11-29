#!/usr/bin/env python3
"""Run the reference environment's stage chain from the config: fresh reviews, run ids handed from stage to stage.

    capacity -> hosts -> observation -> rancher -> platform -> mosip -> verify          (teardown: see `teardown`)

Each stage builds its review from sandbox-kit.config.json and the approved private inputs (never from a retained review),
uploads it, binds it to the live clusters with the preceding stages' run ids, plans it, and only after the operator's
explicit approval approves and deploys it. The chain state file records every run id, so a stage can be re-run, a stopped
chain resumed, and the order is enforced: a stage refuses to start until the stages before it have deployed.

The command talks to GitHub Actions (`gh`) and S3 (`aws`); both are injected so the rules are tested without either.
It never applies infrastructure on its own: every approve and deploy step needs `--approve` and an authorization id of the
form user-YYYY-MM-DD-slug, and the plan counts are printed first. Reviews are bound to one commit, so the chain refuses to
continue if the checkout moved since it started or the worktree is not clean.
"""
import argparse
import datetime
import json
import re
import subprocess
import sys
import time
from pathlib import Path

STAGES = ('capacity', 'hosts', 'observation', 'rancher', 'platform', 'mosip')
SELECTION_STAGES = ('capacity', 'hosts', 'platform', 'mosip')  # hackathon and the other selection profiles: no observation or Rancher
# Stages that are planned by Terraform before approval. Hosts and Rancher are bootstrap stages with no plan.
PLANNED = {'capacity': 'capacity', 'observation': 'observation', 'platform': 'platform', 'mosip': 'mosip'}
AUTHORIZATION = re.compile(r'user-[0-9]{4}-[0-9]{2}-[0-9]{2}-[a-z0-9-]{1,60}')
SEED_WINDOW_MINUTES = 10  # the MOSIP handoff needs the platform initialization to be this old
MAX_RECOVER_PASSES = 4
WORKFLOW = 'sandbox-kit-reference-stages.yml'


class ChainError(Exception):
    def __init__(self, message, run=None):
        super().__init__(message)
        self.run = run


def handoff_detail(stage, runs, stages=STAGES):
    """The `cluster-handoff` argument for a stage: the run ids of the stages it binds to, in the documented order.
    A selection profile has no Rancher or platform-initialization run to bind, so its stages bind hosts and capacity only."""
    order = {'observation': ('hosts', 'capacity'), 'rancher': ('hosts', 'capacity'),
             'platform': ('hosts', 'capacity', 'rancher'), 'mosip': ('hosts', 'capacity', 'rancher', 'platform')}
    if 'rancher' not in stages:
        order = {'platform': ('hosts', 'capacity'), 'mosip': ('hosts', 'capacity')}
    if stage not in order:
        raise ChainError('%s has no cluster handoff' % stage)
    missing = [name for name in order[stage] if not runs.get(name)]
    if missing:
        raise ChainError('%s needs the deploy run ids of: %s' % (stage, ', '.join(missing)))
    return 'x'.join(str(runs[name]) for name in order[stage])


def plan_problems(stage, summary):
    """Reasons a saved plan must not be approved. A deploying stage may create, read or leave things as they are; only
    capacity may name AWS resources; and nothing may be changed or removed on the way up."""
    problems = []
    if summary.get('update') or summary.get('delete') or summary.get('replace'):
        problems.append('the plan updates, replaces or deletes resources')
    if stage != 'capacity' and summary.get('aws'):
        problems.append('a non-capacity plan names %d AWS resources' % summary['aws'])
    if stage == 'capacity' and summary.get('no-op') and not summary.get('create'):
        problems.append('a first capacity plan must create the machines')
    return problems


class State:
    """The chain's record: commit, run ids per stage and what each stage's runs were. Written after every step."""

    def __init__(self, path, environment, revision):
        self.path = Path(path)
        if self.path.exists():
            self.data = json.loads(self.path.read_text())
            if self.data['environment'] != environment:
                raise ChainError('The state file belongs to environment %s' % self.data['environment'])
            if self.data['revision'] != revision:
                raise ChainError('The chain started on commit %s but the checkout is on %s; reviews are bound to one commit, '
                                 'so start a new chain (a new state file)' % (self.data['revision'][:8], revision[:8]))
        else:
            self.data = {'environment': environment, 'revision': revision, 'deployed': {}, 'steps': []}
            self.save()

    def save(self):
        raw = (json.dumps(self.data, indent=2) + '\n').encode()
        self.path.write_bytes(raw)

    def record(self, stage, step, run, review=None):
        self.data['steps'].append({'stage': stage, 'step': step, 'run': run, 'review': review})
        self.save()

    def deployed(self, stage, run):
        self.data['deployed'][stage] = run
        self.save()

    @property
    def runs(self):
        return dict(self.data['deployed'])


class Chain:
    """`operator` runs workflows (dispatch/wait/review/plan_summary/failure/ready_for_seed) and `builders[stage]` returns
    (directory, sha) of an uploaded fresh review for the stage. Both are injected."""

    def __init__(self, environment, state, operator, builders, confirm, stages=STAGES):
        self.stages = stages
        self.environment, self.state, self.operator, self.builders, self.confirm = environment, state, operator, builders, confirm

    # -- helpers
    def step(self, stage, action, review=None, recipe=None, stage_name=None):
        run = self.operator.dispatch(self.environment, action, stage_name or stage, review, recipe)
        outcome = self.operator.wait(run)
        produced = self.operator.review(run) if action in ('prepare-review', 'approve-review') else None
        self.state.record(stage, action + (':' + recipe.split(':')[0] if recipe else ''), run, produced)
        if outcome != 'success':
            raise ChainError('%s %s failed (run %s): %s' % (stage, action, run, self.operator.failure(run)), run)
        return run, produced

    def require_order(self, stage):
        earlier = self.stages[:self.stages.index(stage)]
        missing = [name for name in earlier if name not in self.state.runs]
        if missing:
            raise ChainError('%s must come after %s, which %s not deployed yet' % (stage, ', '.join(missing), 'has' if len(missing) == 1 else 'have'))

    def gate(self, stage, authorization, summary):
        if not AUTHORIZATION.fullmatch(authorization or ''):
            raise ChainError('An authorization id of the form user-YYYY-MM-DD-slug is required')
        problems = plan_problems(stage, summary) if summary is not None else []
        if problems:
            raise ChainError('%s plan refused: %s' % (stage, '; '.join(problems)))
        if not self.confirm(stage, summary):
            raise ChainError('%s was not approved' % stage)

    # -- stages
    def run_stage(self, stage, authorization):
        if stage not in self.stages:
            raise ChainError('%s is not a stage of this environment (%s)' % (stage, ', '.join(self.stages)))
        if stage in self.state.runs:
            raise ChainError('%s already deployed in this chain (run %s)' % (stage, self.state.runs[stage]))
        self.require_order(stage)
        directory, template = self.builders[stage]()
        runs = self.state.runs
        if stage == 'capacity':
            _, review = self.step(stage, 'prepare-review', template, 'stage-rebind')
        elif stage == 'hosts':
            _, review = self.step(stage, 'prepare-review', template, 'hosts-prepare:%s' % runs['capacity'])
        else:
            if stage == 'mosip' and 'rancher' in self.stages:
                self.wait_for_seed_window(runs['platform'])
            _, review = self.step(stage, 'prepare-review', template, 'cluster-handoff:%s' % handoff_detail(stage, runs, self.stages))
        handoff = review
        summary = None
        if stage in PLANNED:
            plan_run, _ = self.step(stage, 'plan', review)
            summary = self.operator.plan_summary(plan_run)
            _, review = self.step(stage, 'prepare-review', review, 'stage-execution:%s' % plan_run)
        self.gate(stage, authorization, summary)
        _, approved = self.step(stage, 'approve-review', review, authorization)
        deploy, _ = self.step(stage, 'deploy', approved)  if stage != 'mosip' else self.deploy_mosip(approved, handoff, authorization)
        self.state.deployed(stage, deploy)
        return deploy

    def wait_for_seed_window(self, platform_run):
        waited = 0
        while not self.operator.ready_for_seed(platform_run, SEED_WINDOW_MINUTES):
            self.operator.sleep(30)
            waited += 30
            if waited > 3600:
                raise ChainError('The platform initialization did not become old enough for the masterdata window')

    def deploy_mosip(self, approved, handoff_review, authorization):
        """MOSIP can need more than one apply: the one-hour limit, or an initializer Job that finished after the tier gate
        looked. A failed apply is resumed from a fresh plan, execution review and approval (the reference profile through
        `mosip-complete` and `recover`), at most MAX_RECOVER_PASSES times. The plan gate, not the error text, is the safety:
        a pass whose plan updates, replaces or deletes anything is refused, and a run that keeps failing stops the chain."""
        try:
            return self.step('mosip', 'deploy', approved)
        except ChainError as error:
            pass
        return self.recover_mosip(handoff_review, authorization)

    def recover_mosip(self, review, authorization):
        """Each pass is a fresh plan, execution review and approval. The reference profile resumes through `mosip-complete`
        and `recover` (its initialization record exists); a selection profile has none, so it re-plans the same handoff
        review, which only creates what is missing, and deploys it."""
        reference = 'rancher' in self.stages
        for _ in range(MAX_RECOVER_PASSES):
            if reference:
                _, review = self.step('mosip', 'prepare-review', review, 'mosip-complete')
            plan_run, _ = self.step('mosip', 'plan', review)
            summary = self.operator.plan_summary(plan_run)
            _, execution = self.step('mosip', 'prepare-review', review, 'stage-execution:%s' % plan_run)
            self.gate('mosip', authorization, summary)
            _, approved = self.step('mosip', 'approve-review', execution, authorization)
            try:
                return self.step('mosip', 'recover' if reference else 'deploy', approved)
            except ChainError:
                continue  # a failed apply is retried from a fresh plan; the gate refuses anything but creates
        raise ChainError('MOSIP did not finish within %d recovery passes' % MAX_RECOVER_PASSES)

    def resume_mosip(self, authorization):
        """Continue a MOSIP stage whose apply was interrupted in an earlier invocation (the state file records the handoff)."""
        if 'mosip' in self.state.runs:
            raise ChainError('mosip already deployed in this chain')
        handoffs = [s['review'] for s in self.state.data['steps'] if s['stage'] == 'mosip' and s['step'] == 'prepare-review:cluster-handoff']
        if not handoffs or not any(s['stage'] == 'mosip' and s['step'] == 'deploy' for s in self.state.data['steps']):
            raise ChainError('There is no interrupted MOSIP apply to resume in this chain')
        run, _ = self.recover_mosip(handoffs[-1], authorization)
        self.state.deployed('mosip', run)
        return run

    def verify(self, authorization):
        """The no-change gate and workload verification: a fresh plan on the deployed MOSIP stage must change nothing."""
        self.require_order('mosip')
        if 'mosip' not in self.state.runs:
            raise ChainError('MOSIP is not deployed in this chain')
        directory, template = self.builders['mosip']()
        runs = self.state.runs
        _, review = self.step('verify', 'prepare-review', template, 'cluster-handoff:%s' % handoff_detail('mosip', runs, self.stages), 'mosip')
        plan_run, _ = self.step('verify', 'plan', review, stage_name='mosip')
        summary = self.operator.plan_summary(plan_run)
        if summary.get('create') or summary.get('update') or summary.get('delete') or summary.get('replace'):
            raise ChainError('The no-change gate failed: %s' % json.dumps(summary, sort_keys=True))
        _, execution = self.step('verify', 'prepare-review', review, 'stage-execution:%s' % plan_run, 'mosip')
        self.gate('verify', authorization, None)
        _, approved = self.step('verify', 'approve-review', execution, authorization, 'mosip')
        run, _ = self.step('verify', 'verify', approved, stage_name='mosip')
        self.state.data['verified'] = {'run': run, 'plan_run': plan_run, 'summary': summary}
        self.state.save()
        return run


# -- the real operator: GitHub Actions through gh, the state bucket through aws -------------------------------------------


class GhOperator:
    def __init__(self, environment, bucket, profile, kit):
        self.environment, self.bucket, self.profile, self.kit = environment, bucket, profile, Path(kit)

    def key(self, run, name):
        return 'environments/%s/runs/%s/%s' % (self.environment, run, name)

    def run(self, argv, **options):
        return subprocess.run(argv, capture_output=True, text=True, check=False, cwd=self.kit, **options)

    def sleep(self, seconds):
        time.sleep(seconds)

    def dispatch(self, environment, action, stage, review, recipe):
        arguments = ['gh', 'workflow', 'run', WORKFLOW, '-f', 'environment=' + environment, '-f', 'action=' + action,
                     '-f', 'stage=' + stage, '-f', 'execute=true']
        if review:
            arguments += ['-f', 'review_sha256=' + review]
        if recipe:
            arguments += ['-f', 'recipe=' + recipe]
        before = self.latest()
        result = self.run(arguments)
        if result.returncode:
            raise ChainError('Dispatch failed: ' + result.stderr.strip()[:200])
        for _ in range(75):
            time.sleep(4)
            run = self.latest()
            if run != before:
                return run
        raise ChainError('The dispatched run did not appear')

    def latest(self):
        out = self.run(['gh', 'run', 'list', '--workflow', WORKFLOW, '--limit', '1', '--json', 'databaseId', '-q', '.[0].databaseId'])
        return int(out.stdout.strip() or 0)

    def wait(self, run):
        while True:
            out = self.run(['gh', 'run', 'view', str(run), '--json', 'status,conclusion', '-q', '.status+"/"+.conclusion'])
            status, _, conclusion = out.stdout.strip().partition('/')
            if status == 'completed':
                return conclusion
            time.sleep(20)

    def s3(self, key):
        out = self.run(['aws', '--profile', self.profile, 's3', 'cp', 's3://%s/%s' % (self.bucket, key), '-', '--only-show-errors'])
        return out.stdout if out.returncode == 0 else ''

    def review(self, run):
        log = self.s3(self.key(run, 'stage.log'))
        found = re.findall(r'"review_sha256": "([0-9a-f]{64})"', log)
        return found[0] if found else None

    def failure(self, run):
        log = self.s3(self.key(run, 'stage.log'))
        lines = [line for line in log.splitlines() if line.strip() and 'SyntaxWarning' not in line and 'fullmatch' not in line]
        return ' | '.join(lines[-3:])[:400]

    def plan_summary(self, run):
        raw = self.s3(self.key(run, 'commands/prepared-plan.json'))
        plan = json.loads(raw) if raw else {}
        counts = {}
        aws = 0
        for change in plan.get('resource_changes') or []:
            for action in change['change']['actions']:
                counts[action] = counts.get(action, 0) + 1
            aws += change['type'].startswith('aws_')
        counts['aws'] = aws
        return counts

    def ready_for_seed(self, run, minutes):
        out = self.run(['gh', 'run', 'view', str(run), '--json', 'updatedAt', '-q', '.updatedAt'])
        finished = datetime.datetime.fromisoformat(out.stdout.strip().replace('Z', '+00:00'))
        return datetime.datetime.now(datetime.timezone.utc) >= finished + datetime.timedelta(minutes=minutes)


def revision_of(kit):
    kit = Path(kit)
    head = subprocess.check_output(['git', '-C', str(kit), 'rev-parse', 'HEAD'], text=True).strip()
    dirty = subprocess.check_output(['git', '-C', str(kit), 'status', '--porcelain', '--untracked-files=no'], text=True).strip()
    if dirty:
        raise ChainError('The worktree is not clean; commit first, because reviews bind the commit')
    return head


def generate_machine_tfvars(environment, config, outputs, subnet_key, public_key, work):
    """Create the private machines input from the registered environment and shared-base outputs."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
    import runner_machine_tfvars
    try:
        subnet_index = int(subnet_key)
        availability_zone = config['network']['availability_zones'][subnet_index]
        document = runner_machine_tfvars.generate(environment, config, outputs, subnet_key, availability_zone, public_key)
        path = Path(work) / 'machines.tfvars.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        runner_machine_tfvars.write_new(path, document)
        return path
    except (ValueError, KeyError, IndexError, TypeError, OSError) as error:
        raise ChainError('could not generate machines.tfvars.json: %s' % error) from None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('status', 'stage', 'resume-mosip', 'verify'))
    parser.add_argument('--environment', required=True)
    parser.add_argument('--state', type=Path, required=True, help='the chain state file (created on first use)')
    parser.add_argument('--stage', choices=STAGES, help='for the stage command')
    parser.add_argument('--authorization', help='user-YYYY-MM-DD-slug, recorded on every approval')
    parser.add_argument('--approve', action='store_true', help='approve each plan after its counts are printed')
    parser.add_argument('--inputs', type=Path, help='the approved private inputs (see the setup guide)')
    parser.add_argument('--shared-base-outputs', type=Path, help='verified Terraform output -json from the shared-base layer')
    parser.add_argument('--subnet-key', required=False, help='configured private subnet index, such as 0')
    parser.add_argument('--ssh-public-key-file', type=Path, help='public key for the retained environment SSH key')
    parser.add_argument('--cache', type=Path, action='append', default=[], help='artifact directories searched by content; repeat')
    parser.add_argument('--work', type=Path, help='a new directory for the generated review trees')
    args = parser.parse_args()
    kit = Path(__file__).resolve().parents[2]
    try:
        state = State(args.state, args.environment, revision_of(kit))
        if args.command == 'status':
            print(json.dumps({'revision': state.data['revision'], 'deployed': state.runs, 'verified': state.data.get('verified')}, indent=2))
            return
        if not (args.inputs and args.work and args.shared_base_outputs and args.subnet_key is not None and args.ssh_public_key_file):
            raise ChainError('--inputs, --work, --shared-base-outputs, --subnet-key and --ssh-public-key-file are required to run stages')
        sys.path.insert(0, str(kit / 'scripts/implementation'))
        import kit_environments as ke
        config = ke.load()
        operator = GhOperator(args.environment, config['aws']['state_bucket'], ke.aws_profile(config), kit)
        import kit_machines
        profile = kit_machines.environment(args.environment, config)['profile']
        try:
            outputs = json.loads(args.shared_base_outputs.read_text())
            key = args.ssh_public_key_file.read_text()
            generated_tfvars = generate_machine_tfvars(args.environment, config, outputs, args.subnet_key, key, args.work)
        except (OSError, json.JSONDecodeError) as error:
            raise ChainError('could not read shared-base outputs or SSH public key: %s' % error) from None
        stages = STAGES if profile == 'rdi-reference' else SELECTION_STAGES
        from reference_chain_builders import Builders, SelectionBuilders
        builders = (Builders if profile == 'rdi-reference' else SelectionBuilders)(args.environment, kit, config, args.inputs, generated_tfvars, args.cache, args.work, operator, state)

        def confirm(stage, summary):
            print(json.dumps({'stage': stage, 'plan': summary}, sort_keys=True))
            return args.approve
        chain = Chain(args.environment, state, operator, {name: (lambda name=name: builders.build(name)) for name in stages}, confirm, stages)
        if args.command == 'stage':
            if not args.stage:
                raise ChainError('--stage is required')
            print(json.dumps({'stage': args.stage, 'deploy_run': chain.run_stage(args.stage, args.authorization)}))
        elif args.command == 'resume-mosip':
            print(json.dumps({'stage': 'mosip', 'deploy_run': chain.resume_mosip(args.authorization)}))
        else:
            print(json.dumps({'verify_run': chain.verify(args.authorization)}))
    except (ChainError, ValueError) as error:
        sys.exit('Chain stopped: %s' % error)


if __name__ == '__main__':
    raise SystemExit('This legacy driver is not a public entry point; use the Sandbox Kit lifecycle workflow.')
