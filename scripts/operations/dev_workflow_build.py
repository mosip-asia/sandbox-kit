#!/usr/bin/env python3
"""Build the opt-in RDI development workflows FROM the normal orchestrator, so they cannot silently diverge from it.

  sandbox-kit-orchestrator-dev-0-to-n.yml      setup: the orchestrator's own jobs up to the fixed checkpoint (after the Rancher apply), then a hold
  sandbox-kit-orchestrator-dev-n1-to-end.yml   continuation: the orchestrator's own platform, MOSIP (with its recovery passes), verification, pause and resume
                                                jobs, on the held chain, at a new commit, under a fresh bound authorization
  sandbox-kit-orchestrator-dev-finish.yml      finish: the orchestrator's own teardown, inventory and release jobs on the held chain
  sandbox-kit-orchestrator-dev-cleanup.yml     cleanup after the setup authorization expired: the same teardown, inventory and release jobs, under a fresh authorization
                                                bound to the held chain for the teardown only
  sandbox-kit-orchestrator-dev-repair.yml      recreate the FAILED one-shot Job keymanager/kernel-keygen from its own spec (one fixed target, nothing else)
  sandbox-kit-orchestrator-dev-inspect.yml     read-only look at one failed Job or pod of the held chain (state, termination, events, logs), under a fresh authorization
                                                bound to the held chain for that read only

Every job block is taken verbatim from `sandbox-kit-orchestrator.yml`; only the rewrites below are applied (named, small, and tested): which job a `needs.<job>.outputs.<x>`
now comes from (the retained attempts and the capacity bundle are resolved once by the bind step instead of by jobs that do not run again), the `needs:` lists, the
conditions that referred to jobs that are not in the workflow, the opt-in stage selection, and the continuation authorization passed to every reusable workflow.
`python3 scripts/operations/dev_workflow_build.py --write` regenerates the files; `--check` fails when a committed file differs from what the current orchestrator produces.
The public repository does not ship these dispatchable development workflows. `--check-public-graphs` generates them in memory and checks their dependency graphs
and selected deploy-only text patterns without writing workflows. Those patterns do not prove semantic isolation, and this is not a replacement for `--check` in a
repository that ships the generated files.

The normal orchestrator is read, never changed.
"""
import argparse
from pathlib import Path
import re
import sys

KIT = Path(__file__).resolve().parents[2]
WORKFLOWS = KIT / '.github/workflows'
ORCHESTRATOR = WORKFLOWS / 'sandbox-kit-orchestrator.yml'

CHECKPOINT = 'ranch_apply'          # FIXED: the setup always stops after the Rancher apply. It does not move.
SETUP_JOBS = ['authorize_start', 'start', 'artifact_prepare', 'capacity_review', 'capacity_plan', 'capacity_apply', 'hosts_review', 'hosts_deploy', 'hosts_inspect',
              'obs_review', 'obs_plan', 'obs_apply', 'ranch_review', 'ranch_plan', 'ranch_apply']
CLEANUP_JOBS = ['teardown_review', 'teardown_plan', 'teardown_apply', 'inventory', 'abandon']
MOSIP_PASSES = [''] + ['_r%d' % i for i in range(1, 5)]
CONTINUE_JOBS = (['platform_review', 'platform_plan', 'platform_apply'] +
                 ['mosip_%s%s' % (kind, suffix) for suffix in MOSIP_PASSES for kind in ('review', 'plan', 'apply')] +
                 ['mosip_final', 'verify', 'pause_review', 'pause_plan', 'pause_apply', 'resume_review', 'resume_plan', 'resume_apply', 'routing_diag'])
SETUP = 'sandbox-kit-orchestrator-dev-0-to-n.yml'
CONTINUE = 'sandbox-kit-orchestrator-dev-n1-to-end.yml'
FINISH = 'sandbox-kit-orchestrator-dev-finish.yml'
SETTLE = 'sandbox-kit-orchestrator-dev-settle.yml'
CLEANUP = 'sandbox-kit-orchestrator-dev-cleanup.yml'
INSPECT_WORKFLOW = 'sandbox-kit-orchestrator-dev-inspect.yml'
REPAIR_WORKFLOW = 'sandbox-kit-orchestrator-dev-repair.yml'
HACKATHON = 'sandbox-kit-orchestrator-hackathon-hold.yml'

# What each retained value of the held chain is called in the continuation: the bind step resolves them once, from the held chain's own state and retained outputs.
FROM_BIND = {'needs.ranch_review.outputs.attempt': 'needs.authorize.outputs.rancher_attempt',
             'needs.hosts_review.outputs.attempt': 'needs.authorize.outputs.hosts_attempt',
             'needs.capacity_review.outputs.attempt': 'needs.authorize.outputs.capacity_attempt',
             'needs.capacity_review.outputs.bundle_sha256': 'needs.authorize.outputs.bundle_sha256',
             'needs.start.outputs.chain_id': 'inputs.chain_id'}
# A MOSIP pass that starts at MOSIP (the platform is already complete) takes the platform's retained attempt and bundle from the bind step; one that follows a platform
# job of this run takes them from that job. A skipped job's outputs are empty, so one expression serves both.
PLATFORM_ATTEMPT = '${{ needs.platform_review.outputs.attempt || needs.authorize.outputs.platform_attempt }}'
PLATFORM_BUNDLE = '${{ needs.platform_review.outputs.bundle_sha256 || needs.authorize.outputs.platform_bundle_sha256 }}'


def split_jobs(text):
    body = text.split('\njobs:\n', 1)[1]
    parts = re.split(r'(?m)^  (?=[a-z_0-9]+:\n)', body)
    return {part.split(':', 1)[0]: '  ' + part.rstrip('\n') + '\n' for part in parts if part.strip()}


def needs_of(block):
    """The job's `needs`, in the list form (`[a, b]`) or the scalar form (`a`)."""
    match = re.search(r'(?m)^    needs: (?:\[(.*)\]|([a-z_0-9]+))$', block)
    if not match:
        return []
    return [n.strip() for n in match.group(1).split(',')] if match.group(1) is not None else [match.group(2)]


def set_needs(block, names):
    line = '    needs: [%s]' % ', '.join(names)
    if re.search(r'(?m)^    needs: (?:\[.*\]|[a-z_0-9]+)$', block):
        return re.sub(r'(?m)^    needs: (?:\[.*\]|[a-z_0-9]+)$', lambda m: line, block, count=1)
    return re.sub(r'(?m)^(    if: .*\n)', lambda m: m.group(1) + line + '\n', block, count=1) if re.search(r'(?m)^    if: ', block) else block.replace(':\n', ':\n' + line + '\n', 1)


def set_if(block, condition):
    line = '    if: ${{ %s }}' % condition
    if re.search(r'(?m)^    if: .*$', block):
        return re.sub(r'(?m)^    if: .*$', lambda m: line, block, count=1)
    return block.replace(':\n', ':\n' + line + '\n', 1)


def add_to_if(block, extra):
    """Append `&& extra` to the job's condition, whether it is written as `${{ ... }}` or as a bare expression."""
    match = re.search(r'(?m)^    if: (?:\$\{\{ (.*) \}\}|(.*))$', block)
    assert match, 'the job has no condition: ' + block.splitlines()[0]
    return set_if(block, '%s && %s' % (match.group(1) if match.group(1) is not None else match.group(2), extra))


def check_references(name, block, allowed):
    """Every `needs.<job>` the block mentions must be one of its own `needs`: nothing is read from a job that is not there."""
    mentioned = set(re.findall(r'needs\.([a-z_0-9]+)', block))
    missing = mentioned - set(needs_of(block))
    if missing:
        raise ValueError('%s reads from %s without needing it' % (name, sorted(missing)))
    stray = set(needs_of(block)) - set(allowed)
    if stray:
        raise ValueError('%s needs %s, which the workflow does not have' % (name, sorted(stray)))


# What the orchestrator's jobs say only for `deploy` (keep the environment). No generated workflow offers it, so it is removed before any job is copied.
DEPLOY_JOB = 'keep_deployment'
# The public entry is published only after a kept `deploy`, so no generated workflow carries its job or the lines that enable it.
DEPLOY_ONLY_JOBS = (DEPLOY_JOB, 'refuse_deploy_rerun', 'register_app', 'public_entry_publish', 'public_entry_public_probe', 'public_entry_private_probe', 'public_entry_probe_cleanup', 'node_alerts')
DEPLOY_CLAUSES = ((" && (inputs.operation != 'deploy' || github.run_attempt == '1')", ''), (" || inputs.operation == 'deploy'\n", '\n'), (" && inputs.operation != 'deploy'", ''),
                  ("(needs.resume_apply.result == 'success' || inputs.operation == 'deploy')", "needs.resume_apply.result == 'success'"),
                  (" && needs.keep_deployment.result != 'success'", ''),
                  ("      KIT_OPERATION: ${{ inputs.operation }}\n", ''),
                  ('      # "Re-run all jobs" of a deploy stops here, before the shared base, the gateway or the chain are touched. ("Re-run failed jobs" carries this job over; refuse_deploy_rerun and the guards in the chain cover that.)\n      - name: Refuse a re-run of a deploy\n        if: ${{ inputs.operation == \'deploy\' && github.run_attempt != \'1\' }}\n        run: |\n          echo "::error title=A deploy cannot be re-run::Run destroy first if the environment exists, then start a new deploy."\n          exit 1\n', ''),
                  ("      public_entry_enabled: ${{ steps.capability.outputs.public_entry_enabled }}\n", ''),
                  ("              # The two-application selection is the only one the public entry supports (registered config, checked again by the chain).\n"
                   "              public = env['profile'] in ('rdi-reference', 'hackathon') and set(ke.selected_public_applications(os.environ['KIT_ENVIRONMENT'], config)) == {'register-id', 'iam'}\n"
                   "              output.write('public_entry_enabled=' + str(public).lower() + '\\n')\n", ''),
                  ("          if enabled and os.environ.get('KIT_OPERATION') == 'deploy':\n"
                   "              sys.exit('deploy does not support eSignet yet: its final check needs pause and resume. Disable the eSignet group, or use start.')\n", ''))


def without_deploy(block):
    for old, new in DEPLOY_CLAUSES:
        block = block.replace(old, new)
    needs = needs_of(block)
    return set_needs(block, [n for n in needs if n != DEPLOY_JOB]) if DEPLOY_JOB in needs else block


def without_profile_resolution(block):
    """Legacy DEV workflows keep their existing environment input and need no public selector job."""
    block = block.replace('needs.resolve_profile.outputs.environment', 'inputs.environment')
    block = re.sub(r"(?m)^    if: needs\.resolve_profile\.result == 'success'\n", '', block)
    block = re.sub(r"(?m)^    if: \$\{\{ \((.*)\) && needs\.resolve_profile\.result == 'success' \}\}$", r'    if: ${{ \1 }}', block)
    block = re.sub(r"(?m)^    if: \((.*)\) && needs\.resolve_profile\.result == 'success'$", r'    if: \1', block)
    match = re.search(r'(?m)^    needs: \[([^\]]*)\]$', block)
    if match:
        names = [name.strip() for name in match.group(1).split(',') if name.strip() != 'resolve_profile']
        line = '    needs: [' + ', '.join(names) + ']' if names else ''
        block = block[:match.start()] + line + block[match.end():]
        if not line:
            block = block.replace('\n\n', '\n', 1)
    return block


def source_jobs(orchestrator_text=None):
    jobs = split_jobs(orchestrator_text if orchestrator_text is not None else ORCHESTRATOR.read_text())
    return {name: without_deploy(without_profile_resolution(block)) for name, block in jobs.items() if name not in DEPLOY_ONLY_JOBS + ('resolve_profile',)}


START_WITH = "      authorization_id: ${{ needs.authorize_start.outputs.authorization_id }}\n"


def pass_hold_days(block):
    """The orchestrator's `start` job hands the authorization to the unattended chain, whose preflight and start re-derive it. A hold's authorization lives longer than a normal
    one (hold days plus 36 hours), so they must be told the hold the dispatch asked for; without it they recompute 72 hours and refuse the stored record."""
    assert block.count(START_WITH) == 1
    return block.replace(START_WITH, START_WITH + "      hold_days: ${{ inputs.hold_days }}\n")


def setup_workflow(orchestrator_text=None):
    jobs = source_jobs(orchestrator_text)
    kept = set(SETUP_JOBS) | set(CLEANUP_JOBS) | {'dev_hold', 'start_release'}
    blocks = []
    for name in SETUP_JOBS + ['dev_hold'] + CLEANUP_JOBS + ['start_release']:
        block = HOLD_JOB if name == 'dev_hold' else jobs[name]
        block = re.sub(r"(?m)^    if: inputs\.operation == 'start'\n", '', block)
        if name == 'start':
            block = pass_hold_days(block)
        if name == 'start_release':       # a setup run has no `operation` input
            block = block.replace(" && (inputs.operation != 'deploy' || github.run_attempt == '1')", '')
        if name != 'dev_hold':
            block = set_needs(block, [n for n in needs_of(block) if n in kept]) if needs_of(block) else block
        if name in ('teardown_review', 'inventory', 'abandon'):
            # The teardown, inventory and release of THIS run are suspended only when the hold was recorded: any failure before it, or a failed hold, still tears down.
            block = add_to_if(block, "needs.dev_hold.result != 'success'")
            block = set_needs(block, needs_of(block) + ['dev_hold'])
        if name == 'authorize_start':
            block = block.rstrip('\n') + '\n' + REFUSE_NON_REFERENCE
            # The dispatch refuses a normal reference chain while the temporary handoff-lock compatibility entry exists; a development setup is not a normal proof and
            # writes its own handoff, so it says so. `4` is the normal recovery limit: only the continuation asks for more.
            marker = "      KIT_LIFECYCLE_SCOPE: ${{ inputs.lifecycle_scope }}\n"
            if marker not in block:
                marker = "      KIT_LIFECYCLE_SCOPE: ${{ 'rehearsal-and-teardown' }}\n"
            assert block.count(marker) == 1
            block = block.replace(marker, marker + "      KIT_DEV_RECOVERY_LIMIT: '4'\n      KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}\n")
        check_references(name, block, kept - {name})
        blocks.append(block)
    return SETUP_HEADER + '\n'.join(blocks)


def continue_workflow(orchestrator_text=None):
    jobs = source_jobs(orchestrator_text)
    kept = set(CONTINUE_JOBS) | {'authorize', 'retained'}
    blocks = [AUTHORIZE_JOB]
    for name in CONTINUE_JOBS:
        block = jobs[name]
        for old, new in FROM_BIND.items():
            block = block.replace(old, new)
        block = block.replace('${{ needs.platform_review.outputs.attempt }}', PLATFORM_ATTEMPT).replace('${{ needs.platform_review.outputs.bundle_sha256 }}', PLATFORM_BUNDLE)
        # needs: a job that is not in this workflow is replaced by the bind step that resolved what it provided; the ones that are, stay.
        names = []
        for n in needs_of(block):
            mapped = n if n in CONTINUE_JOBS else 'authorize'
            if mapped not in names:
                names.append(mapped)
        block = set_needs(block, names)
        block = block.replace("needs.start.result == 'success'", "needs.authorize.result == 'success'").replace(" && inputs.diagnostic != 'network'", '')
        if (name.startswith(('platform_', 'mosip_', 'verify', 'pause_', 'resume_')) or name == 'routing_diag') and 'uses:' in block:   # the read-only diagnostic has a chain gate too
            block = re.sub(r'(?m)^(      chain_id: .*\n)', lambda m: m.group(1) + '      continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}\n', block, count=1)
        if name == 'platform_review':
            block = set_if(block, "!cancelled() && needs.authorize.result == 'success' && inputs.start_at == 'platform'")
            # After a partial apply the operator's explicit choice becomes the review's recovery flag (the bind step decided it from actual state).
            block = block.replace('      stage: platform\n', "      stage: platform\n      recovery: ${{ needs.authorize.outputs.review_flag != '' && 'true' || 'false' }}\n", 1)
        elif name == 'mosip_review':
            # After an interrupted apply the operator's explicit choice becomes the review's recovery flag (the bind step decided it from the MOSIP layer's actual state).
            block = block.replace('      stage: mosip\n', "      stage: mosip\n      recovery: ${{ needs.authorize.outputs.mosip_review_flag != '' && 'true' || 'false' }}\n", 1)
            block = set_if(block, "!cancelled() && needs.authorize.result == 'success' && inputs.run_through != 'platform' && "
                                  "(needs.platform_apply.result == 'success' || inputs.start_at == 'mosip')")
        elif name == 'verify':
            block = add_to_if(block, "inputs.run_through != 'platform' && inputs.run_through != 'mosip'")
        elif name == 'pause_review':
            block = add_to_if(block, "inputs.run_through == 'full'")
        check_references(name, block, kept - {name})
        blocks.append(block)
    blocks.append(RETAINED_JOB)
    return CONTINUE_HEADER + '\n'.join(blocks)


def finish_workflow(orchestrator_text=None):
    jobs = source_jobs(orchestrator_text)
    kept = set(CLEANUP_JOBS) | {'check'}
    blocks = [CHECK_JOB]
    for name in CLEANUP_JOBS:
        block = jobs[name].replace('needs.start.outputs.chain_id', 'inputs.chain_id').replace('needs.capacity_review.outputs.bundle_sha256', 'needs.check.outputs.bundle_sha256')
        names = ['check'] + [n for n in needs_of(block) if n in CLEANUP_JOBS]
        block = set_needs(block, names)
        block = block.replace("needs.start.result == 'success'", "needs.check.result == 'success'")
        if name == 'teardown_review':
            block = set_if(block, "always() && needs.check.result == 'success'")
        if name == 'teardown_apply':
            # The apply restores and validates the review whose digest it is given, source files included. The normal chain tears down at the commit that deployed, so the
            # capacity review's own digest is right there; a finish runs at a newer commit, where that old review's bound sources no longer match (24 of 232 differed at
            # c5b8778) and the apply would die before its claim, leaving the teardown attempt planned. It restores the review the teardown plan just validated instead.
            old = 'bundle_sha256: ${{ needs.check.outputs.bundle_sha256 }}'
            assert block.count(old) == 1
            block = block.replace(old, 'bundle_sha256: ${{ needs.teardown_review.outputs.review_sha256 }}')
        if name == 'abandon':
            # Without the setup run's capacity jobs the "capacity never applied" alternative of the normal condition does not exist: the held chain applied capacity.
            block = set_if(block, "always() && needs.inventory.result == 'success' && needs.teardown_apply.result == 'success'")
        check_references(name, block, kept - {name})
        blocks.append(block)
    return FINISH_HEADER + '\n'.join(blocks)


def cleanup_workflow(orchestrator_text=None):
    """The finish's own jobs, under a fresh authorization bound to the held chain for the teardown only (the setup authorization has expired)."""
    jobs = source_jobs(orchestrator_text)
    kept = set(CLEANUP_JOBS) | {'check', 'authorize'}
    blocks = [CLEANUP_CHECK_JOB, CLEANUP_AUTHORIZE_JOB]
    for name in CLEANUP_JOBS:
        block = jobs[name].replace('needs.start.outputs.chain_id', 'inputs.chain_id').replace('needs.capacity_review.outputs.bundle_sha256', 'needs.check.outputs.bundle_sha256')
        names = ['check', 'authorize'] + [n for n in needs_of(block) if n in CLEANUP_JOBS]
        block = set_needs(block, names)
        block = block.replace("needs.start.result == 'success'", "needs.authorize.result == 'success'")
        if name == 'teardown_review':
            block = set_if(block, "always() && needs.authorize.result == 'success'")
        if name in ('teardown_review', 'teardown_plan', 'teardown_apply'):
            block = re.sub(r'(?m)^(      chain_id: .*\n)', lambda m: m.group(1) + '      continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}\n', block, count=1)
            assert 'continuation_authorization_id' in block
        if name == 'teardown_apply':
            old = 'bundle_sha256: ${{ needs.check.outputs.bundle_sha256 }}'
            assert block.count(old) == 1
            block = block.replace(old, 'bundle_sha256: ${{ needs.teardown_review.outputs.review_sha256 }}')
        if name == 'inventory':
            block = set_if(block, "always() && needs.check.result == 'success'")
        if name == 'abandon':
            block = set_if(block, "always() && needs.inventory.result == 'success' && needs.teardown_apply.result == 'success'")
        check_references(name, block, kept - {name})
        blocks.append(block)
    return CLEANUP_HEADER + '\n'.join(blocks)


# The Selection-profile hold: the orchestrator's OWN jobs, all of them through the resume (obs and ranch skip themselves for a selection profile, exactly as in the normal chain),
# then a COMPLETE hold instead of the teardown. The status, cancel, lock-drill and resume operations, the eSignet jobs (a hackathon-small hold does not enable eSignet) and the chain
# evidence job are not part of it.
HACKATHON_DROP = ('status', 'cancel', 'resume_checkpoint', 'resume_verify', 'chain_evidence', 'tls_prepare')
HACKATHON_SUSPENDED = ('teardown_review', 'inventory', 'abandon')


def hackathon_workflow(orchestrator_text=None):
    jobs = source_jobs(orchestrator_text)
    names = [n for n in jobs if n not in HACKATHON_DROP and not n.startswith(('drill_', 'esignet_', 'destroy_', 'end_', 'op_'))]
    kept = set(names) | {'hackathon_hold'}
    blocks = []
    for name in names:
        block = re.sub(r"(?m)^    if: inputs\.operation == 'start'\n", '', jobs[name])
        if name == 'start':
            block = pass_hold_days(block)
        needs = needs_of(block)
        if needs:
            block = set_needs(block, [n for n in needs if n in kept])
        if name in HACKATHON_SUSPENDED:
            # Suspended only when the hold was recorded: a failure before it, or a failed hold, still tears down, takes the inventory and releases.
            block = add_to_if(block, "needs.hackathon_hold.result != 'success'")
            block = set_needs(block, needs_of(block) + ['hackathon_hold'])
        if name == 'authorize_start':
            block = block.rstrip('\n') + '\n' + REFUSE_REFERENCE
            marker = "      KIT_LIFECYCLE_SCOPE: ${{ inputs.lifecycle_scope }}\n"
            if marker not in block:
                marker = "      KIT_LIFECYCLE_SCOPE: ${{ 'rehearsal-and-teardown' }}\n"
            assert block.count(marker) == 1
            block = block.replace(marker, marker + "      KIT_DEV_RECOVERY_LIMIT: '4'\n      KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}\n")
        check_references(name, block, kept - {name})
        blocks.append(block)
        if name == 'routing_diag':
            blocks.append(HACKATHON_HOLD_JOB)
    return HACKATHON_HEADER + '\n'.join(blocks)

def build_all(orchestrator_text=None):
    return {SETUP: setup_workflow(orchestrator_text), CONTINUE: continue_workflow(orchestrator_text), FINISH: finish_workflow(orchestrator_text), CLEANUP: cleanup_workflow(orchestrator_text), INSPECT_WORKFLOW: INSPECT_TEXT, HACKATHON: hackathon_workflow(orchestrator_text), REPAIR_WORKFLOW: REPAIR_TEXT, SETTLE: settle_workflow()}


REFUSE_NON_REFERENCE = '''      - name: Refuse a development setup outside the reference profile
        shell: bash
        run: |
          set -euo pipefail
          [[ "${{ steps.capability.outputs.reference }}" == true ]] || { echo "The development path is for the rdi-reference profile." >&2; exit 1; }
'''

IDENTITY_STEPS = '''      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
      - uses: ./.github/actions/verify-authorized-actor
      - name: Resolve registered AWS identity
        id: scope
        shell: bash
        run: |
          set -euo pipefail
          python3 - <<'PYCODE'
          import os, sys
          sys.path.insert(0, 'scripts/implementation')
          import kit_environments as ke
          config = ke.load()
          environment = os.environ['KIT_ENVIRONMENT']
          if (ke.check(config, only_environment=environment) or environment not in config['environments'] or
              os.environ.get('GITHUB_REPOSITORY') != config['github']['repository'] or
              os.environ.get('GITHUB_REF') != 'refs/heads/' + config['github']['branch']):
              raise ValueError('Invalid registered scope')
          with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
              output.write('role=' + ke.identifiers(environment, config)['role_arn'] + '\\n')
              output.write('region=' + config['aws']['region'] + '\\n')
          PYCODE
      - uses: aws-actions/configure-aws-credentials@e1253824e5c10ff9df46874f81ed3ec929e19cfd
        with:
          role-to-assume: ${{ steps.scope.outputs.role }}
          aws-region: ${{ steps.scope.outputs.region }}
          role-session-name: %s
'''

HOLD_JOB = '''  dev_hold:
    # The fixed checkpoint: after the Rancher apply (capacity, hosts, Observation and Rancher applied and retained), before any platform review. Its success is what
    # suspends this run's teardown, inventory and release; if it does not run or fails, the normal automatic teardown proceeds.
    if: ${{ !cancelled() && needs.authorize_start.outputs.reference == 'true' && needs.ranch_apply.result == 'success' }}
    needs: [authorize_start, start, ranch_apply]
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ needs.start.outputs.chain_id }}
      KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}
    steps:
''' + (IDENTITY_STEPS % 'dev-hold') + '''      - name: Record the hold
        run: python3 scripts/operations/dev_path.py hold --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID"
      - name: State what succeeded, what is still running, the manual deadline and how to finish
        run: python3 scripts/operations/dev_path.py hold-summary --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID" >> "$GITHUB_STEP_SUMMARY"
'''

SETUP_HEADER = '''name: Sandbox Kit orchestrator DEV 0 to N (setup and hold)
run-name: Dev setup | ${{ inputs.environment }}

# GENERATED by scripts/operations/dev_workflow_build.py from sandbox-kit-orchestrator.yml; do not edit by hand. OPT-IN development path, never part of the acceptance run.
# It runs the orchestrator's own jobs through the FIXED checkpoint (after the Rancher apply), records a hold, and leaves everything RUNNING (about 82 vCPUs, cost
# accruing). Continue with sandbox-kit-orchestrator-dev-n1-to-end.yml; end with sandbox-kit-orchestrator-dev-finish.yml. If anything fails before the hold is
# recorded, the normal automatic teardown, inventory and release run exactly as in the normal orchestrator.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json (the rdi-reference profile)
        required: true
        type: string
      lifecycle_scope:
        description: The setup always tears down and verifies zero owned resources if it does not reach the hold
        required: false
        type: choice
        default: rehearsal-and-teardown
        options:
          - rehearsal-and-teardown
      hold_days:
        description: "How many days the environment may stay held (everything keeps RUNNING and costing money; nothing stops it). 2 is the default; up to 7. The setup authorization lives this long plus 36 hours; the finish workflow works until it expires and the DEV cleanup workflow after that"
        required: false
        type: choice
        default: '2'
        options:
          - '2'
          - '3'
          - '4'
          - '5'
          - '6'
          - '7'

permissions:
  actions: read
  contents: read
  id-token: write

jobs:
'''

AUTHORIZE_JOB = '''  authorize:
    runs-on: ubuntu-24.04
    # Allow time for repeated validation of the chain-state history.
    timeout-minutes: 45
    permissions:
      actions: read
      contents: read
      id-token: write
    outputs:
      authorization_id: ${{ steps.bind.outputs.authorization_id }}
      hosts_attempt: ${{ steps.bind.outputs.hosts_attempt }}
      capacity_attempt: ${{ steps.bind.outputs.capacity_attempt }}
      rancher_attempt: ${{ steps.bind.outputs.rancher_attempt }}
      bundle_sha256: ${{ steps.bind.outputs.bundle_sha256 }}
      platform_attempt: ${{ steps.bind.outputs.platform_attempt }}
      platform_bundle_sha256: ${{ steps.bind.outputs.platform_bundle_sha256 }}
      review_flag: ${{ steps.bind.outputs.review_flag }}
      apply_action: ${{ steps.bind.outputs.apply_action }}
      mosip_review_flag: ${{ steps.bind.outputs.mosip_review_flag }}
      session_expires_at: ${{ steps.bind.outputs.session_expires_at }}
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ inputs.chain_id }}
      KIT_LIFECYCLE_SCOPE: rehearsal-and-teardown
      KIT_DEV_RECOVERY_LIMIT: '15'
      GITHUB_TOKEN: ${{ github.token }}
      GH_TOKEN: ${{ github.token }}
    steps:
''' + (IDENTITY_STEPS % 'dev-continue-authorize') + '''      - name: Persist this run's own authorization
        id: authorize
        run: python3 scripts/operations/chain_authorization_dispatch.py --environment "$KIT_ENVIRONMENT" --lifecycle-scope "$KIT_LIFECYCLE_SCOPE"
      - name: Bind it to the held chain (refuses a live owner, a live run, a held guard, changed inputs, an expired session)
        id: bind
        run: python3 scripts/operations/dev_path.py bind --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID" --platform-recovery "${{ inputs.platform_recovery }}" --mosip-recovery "${{ inputs.mosip_recovery }}" --start-at "${{ inputs.start_at }}" > "$RUNNER_TEMP/bind.json"
'''

RETAINED_JOB = '''  retained:
    # Never tears anything down. States what is still running and how to end it, whatever happened above.
    if: always()
    needs: [authorize, platform_apply, mosip_final, verify, resume_apply]
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
      - uses: ./.github/actions/verify-authorized-actor
      - name: State the retained environment
        run: |
          {
            echo "### Development continuation: ${{ inputs.chain_id }}"
            echo "- authorize and bind: ${{ needs.authorize.result }}; platform apply: ${{ needs.platform_apply.result }}; MOSIP: ${{ needs.mosip_final.result }}; verification: ${{ needs.verify.result }}; resume: ${{ needs.resume_apply.result }}"
            echo "- The environment is STILL RUNNING. Nothing in this workflow tears it down."
            echo "- Manual deadline: continuations are refused after ${{ needs.authorize.outputs.session_expires_at || 'the session end recorded at the hold' }}; nothing stops the cost automatically."
            echo "- Continue again at a new commit, or dispatch **Sandbox Kit orchestrator DEV finish** with chain_id \\`${{ inputs.chain_id }}\\`."
            echo "- Finish no later than the session end above. The finish workflow can tear down only until the setup authorization expires (the hold record names the time). After that, dispatch **Sandbox Kit orchestrator DEV cleanup (teardown after the setup authorization expired)** with the same chain: it makes its own fresh authorization and runs the reviewed teardown only. Neither starts by itself."
          } >> "$GITHUB_STEP_SUMMARY"
'''

CONTINUE_HEADER = '''name: Sandbox Kit orchestrator DEV N+1 to end (continue)
run-name: Dev continue | ${{ inputs.environment }} | ${{ inputs.chain_id }} | ${{ inputs.start_at }} to ${{ inputs.run_through }}

# GENERATED by scripts/operations/dev_workflow_build.py from sandbox-kit-orchestrator.yml; do not edit by hand. OPT-IN development path, never part of the acceptance run.
# Continues the chain held by sandbox-kit-orchestrator-dev-0-to-n.yml at the FIXED checkpoint, at THIS commit, with a fresh authorization bound to the held chain, and
# the orchestrator's own review, plan, apply, recovery, verification, pause and resume jobs. It never builds capacity, hosts, Observation or Rancher, never takes
# ownership, and never tears down: finish with sandbox-kit-orchestrator-dev-finish.yml.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json
        required: true
        type: string
      chain_id:
        description: The held chain (chain-<run id of the setup run>)
        required: true
        type: string
      start_at:
        description: platform runs from the platform stage; mosip skips the platform (it must already be complete) and starts at MOSIP
        required: true
        type: choice
        default: platform
        options:
          - platform
          - mosip
      run_through:
        description: How far to go. platform stops after the platform apply; mosip after MOSIP; verify after the workload verification; full also runs pause and resume
        required: true
        type: choice
        default: full
        options:
          - platform
          - mosip
          - verify
          - full
      platform_recovery:
        description: none for a platform that never started. completion after a partial apply (applies only the ordinary creates the fresh plan shows; the initializers are never repeated)
        required: true
        type: choice
        default: none
        options:
          - none
          - completion
      mosip_recovery:
        description: none for a MOSIP layer that holds no resources. completion after an interrupted MOSIP apply (start_at mosip only; the review needs the started initialization record and applies only the creates the fresh plan shows)
        required: true
        type: choice
        default: none
        options:
          - none
          - completion

permissions:
  actions: read
  contents: read
  id-token: write

# One continuation at a time per environment; a second dispatch waits and is then refused by the liveness and binding checks if anything else is live.
concurrency:
  group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}
  cancel-in-progress: false

jobs:
'''

CHECK_JOB = '''  check:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    outputs:
      bundle_sha256: ${{ steps.resolve.outputs.bundle_sha256 }}
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ inputs.chain_id }}
    steps:
''' + (IDENTITY_STEPS % 'dev-finish-check') + '''      - name: Check teardown is available (held chain, owner, not already torn down, setup authorization unexpired)
        run: python3 scripts/operations/dev_path.py finish-check --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID" --expect-path reviewed_teardown
      - name: Resolve the capacity bundle digest
        id: resolve
        run: python3 scripts/operations/dev_path.py resolve --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID"
'''

INSPECT_TEXT = '''name: Sandbox Kit orchestrator DEV inspect (read-only look at one failed Job or pod)
run-name: Dev inspect | ${{ inputs.environment }} | ${{ inputs.chain_id }} | ${{ inputs.namespace }} ${{ inputs.job }}${{ inputs.pod }}${{ inputs.instance }}${{ inputs.key_aliases && ' key-aliases' || '' }}

# GENERATED by scripts/operations/dev_workflow_build.py; do not edit by hand. OPT-IN development path, never part of the acceptance run.
# READ ONLY. For a held chain: makes this run's own fresh authorization, binds it to the held chain for the read-only `verify`/`inspect` call only, then runs the existing
# read-only network diagnostic at its `workload` checkpoint (over the private network, on the control node): the Job's status and description, the pod's state,
# termination details, events and description, and the END of the current and previous container logs. It never changes a pod, Job, release or host, never takes the
# environment guard, never claims or plans anything and writes no chain state. It refuses while ANY other workflow run of the repository is `in_progress` (a queued
# diagnostic could cancel a pending job of a live run), and it shares the DEV concurrency group `sandbox-kit-dev-<repo>-<env>` with the continuation, finish, cleanup
# and settle workflows, so a run dispatched after it waits for it. Dispatch it between runs. Nothing here is automatic.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json
        required: true
        type: string
      chain_id:
        description: The held chain (chain-<run id of the setup run>)
        required: true
        type: string
      namespace:
        description: Namespace of the failed Job or pod (for example keymanager)
        required: true
        type: string
      job:
        description: The Job to read (for example kernel-keygen); leave empty if you name a pod
        required: false
        type: string
        default: ''
      pod:
        description: The pod to read (default the first pod of the Job)
        required: false
        type: string
        default: ''
      instance:
        description: A Helm release (app.kubernetes.io/instance), for example softhsm-kernel; its newest pod is read (use this when you do not know a generated pod name)
        required: false
        type: string
        default: ''
      hsm_label:
        description: With namespace softhsm and an instance only. A key label (UUID); counts the token files that mention it and the token's object files (numbers only, no key value)
        required: false
        type: string
        default: ''
      key_aliases:
        description: Also read the keymanager key aliases (ids, times and thumbprints, no key material) from the Main support host
        required: false
        type: boolean
        default: false

permissions:
  actions: read
  contents: read
  id-token: write

concurrency:
  group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}
  cancel-in-progress: false

jobs:
  authorize:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      actions: read
      contents: read
      id-token: write
    outputs:
      authorization_id: ${{ steps.bind.outputs.authorization_id }}
      hosts_attempt: ${{ steps.bind.outputs.hosts_attempt }}
      capacity_attempt: ${{ steps.bind.outputs.capacity_attempt }}
      platform_attempt: ${{ steps.bind.outputs.platform_attempt }}
      mosip_attempt: ${{ steps.bind.outputs.mosip_attempt }}
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ inputs.chain_id }}
      KIT_LIFECYCLE_SCOPE: rehearsal-and-teardown
      KIT_DEV_RECOVERY_LIMIT: '15'
      GITHUB_TOKEN: ${{ github.token }}
      GH_TOKEN: ${{ github.token }}
    steps:
''' + (IDENTITY_STEPS % 'dev-inspect-authorize') + '''      - name: Persist this run's own authorization
        id: authorize
        run: python3 scripts/operations/chain_authorization_dispatch.py --environment "$KIT_ENVIRONMENT" --lifecycle-scope "$KIT_LIFECYCLE_SCOPE"
      - name: Bind it to the held chain for the read-only look only (refuses a released or foreign owner, another actor or commit, and any other live run)
        id: bind
        run: python3 scripts/operations/dev_path.py bind-inspect --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID"

  diagnose:
    needs: [authorize]
    if: ${{ needs.authorize.result == 'success' }}
    uses: ./.github/workflows/sandbox-kit-chain-net-diagnostic.yml
    with:
      environment: ${{ inputs.environment }}
      chain_id: ${{ inputs.chain_id }}
      continuation_authorization_id: ${{ needs.authorize.outputs.authorization_id }}
      checkpoint: workload
      hosts_attempt: ${{ needs.authorize.outputs.hosts_attempt }}
      capacity_attempt: ${{ needs.authorize.outputs.capacity_attempt }}
      platform_attempt: ${{ needs.authorize.outputs.platform_attempt }}
      mosip_attempt: ${{ needs.authorize.outputs.mosip_attempt }}
      target_namespace: ${{ inputs.namespace }}
      target_job: ${{ inputs.job }}
      target_pod: ${{ inputs.pod }}
      target_instance: ${{ inputs.instance }}
      include_key_aliases: ${{ inputs.key_aliases }}
      target_hsm_label: ${{ inputs.hsm_label }}
    secrets: inherit
'''


REPAIR_TEXT = '''name: Sandbox Kit orchestrator DEV repair (recreate the failed kernel-keygen Job)
run-name: Dev repair | ${{ inputs.environment }} | ${{ inputs.chain_id }} | restart keymanager ${{ inputs.restart_keymanager }}

# GENERATED by scripts/operations/dev_workflow_build.py; do not edit by hand. OPT-IN development path, never part of the acceptance run.
# NARROW REPAIR for a held chain whose MOSIP stage failed because the one-shot Job keymanager/kernel-keygen failed: it recreates THAT Job from its own spec and nothing else.
# The target is fixed in scripts/operations/job_rerun.py (not an input). It refuses unless the Job is the expected failed one (identity, Helm ownership, Kit labels, the pinned
# image digest of the lock, one container, backoffLimit 0, failed, not running, at most one pod), saves the Job and the manifest as retained evidence before changing
# anything, deletes the Job, recreates it, checks the recreated pod template equals the original, waits for completion and keeps the pod log. It restarts the keymanager
# Deployment only when asked here AND the keymanager started before the Job completed. It takes the environment guard, refuses while any other run is in progress or a guard
# is held, and writes no chain state, plan, claim or Terraform state. Afterwards run the existing DEV continuation at start_at=mosip with mosip_recovery=completion.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json
        required: true
        type: string
      chain_id:
        description: The held chain (chain-<run id of the setup run>)
        required: true
        type: string
      restart_keymanager:
        description: Restart the keymanager Deployment after the Job completes, only if it started before the Job completed (it reads the HSM keystore at start). Default no
        required: false
        type: choice
        default: 'false'
        options:
          - 'false'
          - 'true'
      secret_key_label:
        description: Optional. The label (uuid) of the one orphan AES secret key to remove from the kernel SoftHSM token through PKCS#11 before the Job is recreated; refused unless the token holds exactly six key pairs and that one secret key. Empty = do not touch the token
        required: false
        type: string
        default: ''

permissions:
  actions: read
  contents: read
  id-token: write

concurrency:
  group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}
  cancel-in-progress: false

jobs:
  authorize:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      actions: read
      contents: read
      id-token: write
    outputs:
      authorization_id: ${{ steps.bind.outputs.authorization_id }}
      hosts_attempt: ${{ steps.bind.outputs.hosts_attempt }}
      capacity_attempt: ${{ steps.bind.outputs.capacity_attempt }}
      mosip_attempt: ${{ steps.bind.outputs.mosip_attempt }}
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ inputs.chain_id }}
      KIT_LIFECYCLE_SCOPE: rehearsal-and-teardown
      KIT_DEV_RECOVERY_LIMIT: '15'
      GITHUB_TOKEN: ${{ github.token }}
      GH_TOKEN: ${{ github.token }}
    steps:
''' + (IDENTITY_STEPS % 'dev-repair-authorize') + '''      - name: Persist this run's own authorization
        id: authorize
        run: python3 scripts/operations/chain_authorization_dispatch.py --environment "$KIT_ENVIRONMENT" --lifecycle-scope "$KIT_LIFECYCLE_SCOPE"
      - name: Bind it to the held chain for the repair only (refuses another live run, a held guard, a MOSIP stage whose newest attempt has not failed, a started teardown)
        id: bind
        run: python3 scripts/operations/dev_path.py bind-repair --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID"

  repair:
    needs: [authorize]
    if: ${{ needs.authorize.result == 'success' }}
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    concurrency:
      group: sandbox-kit-wireguard-${{ github.repository }}
      cancel-in-progress: false
    env:
      ENVIRONMENT: ${{ inputs.environment }}
      CHAIN_ID: ${{ inputs.chain_id }}
      HOSTS_ATTEMPT: ${{ needs.authorize.outputs.hosts_attempt }}
      CAPACITY_ATTEMPT: ${{ needs.authorize.outputs.capacity_attempt }}
      MOSIP_ATTEMPT: ${{ needs.authorize.outputs.mosip_attempt }}
      RESTART_KEYMANAGER: ${{ inputs.restart_keymanager }}
      SECRET_KEY_LABEL: ${{ inputs.secret_key_label }}
      KIT_CONTINUATION_AUTHORIZATION_ID: ${{ needs.authorize.outputs.authorization_id }}
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          ref: ${{ github.sha }}
          persist-credentials: false
      - uses: ./.github/actions/verify-authorized-actor
      - name: Validate registered scope before AWS authentication
        shell: bash
        run: |
          set -euo pipefail
          [[ "$CHAIN_ID" =~ ^chain-[0-9]{6,20}$ && "$RESTART_KEYMANAGER" =~ ^(true|false)$ ]]
          [[ -z "$SECRET_KEY_LABEL" || "$SECRET_KEY_LABEL" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
          [[ "$HOSTS_ATTEMPT" =~ ^[1-9][0-9]{0,2}$ && "$CAPACITY_ATTEMPT" =~ ^[1-9][0-9]{0,2}$ && "$MOSIP_ATTEMPT" =~ ^[1-9][0-9]{0,2}$ ]]
          python3 scripts/operations/export_kit_scope.py --environment "$ENVIRONMENT" --prefix ''
      - uses: aws-actions/configure-aws-credentials@e1253824e5c10ff9df46874f81ed3ec929e19cfd
        with:
          role-to-assume: ${{ env.ROLE }}
          aws-region: ${{ env.REGION }}
          role-duration-seconds: 7200
      - name: Install the transport dependencies
        shell: bash
        run: |
          set -euo pipefail
          sudo apt-get update -qq > /dev/null 2>&1
          sudo apt-get install -y wireguard-tools openssh-client > /dev/null 2>&1
          mkdir -p "$RUNNER_TEMP/repair"
      - name: Connect the private cluster network
        env:
          KIT_WIREGUARD_CONFIG: ${{ secrets.KIT_WIREGUARD_CONFIG }}
        shell: bash
        run: |
          set -euo pipefail
          umask 077
          printf '%s\\n' "$KIT_WIREGUARD_CONFIG" > "$RUNNER_TEMP/kit-reference.conf"
          sudo wg-quick up "$RUNNER_TEMP/kit-reference.conf" > "$RUNNER_TEMP/repair/network.log" 2>&1
      - name: Recreate the failed Job under the environment guard and retain the evidence
        shell: bash
        run: |
          set -euo pipefail
          python3 scripts/operations/with_guard.py --oidc-role-arn "$ROLE" --account "$ACCOUNT" --region "$REGION" --bucket "$BUCKET" --scope environment --identity "$ENVIRONMENT" -- \\
            python3 scripts/operations/job_rerun.py --environment "$ENVIRONMENT" --chain-id "$CHAIN_ID" --hosts-attempt "$HOSTS_ATTEMPT" --capacity-attempt "$CAPACITY_ATTEMPT" \\
              --mosip-attempt "$MOSIP_ATTEMPT" --restart-keymanager "$RESTART_KEYMANAGER" --secret-key-label "$SECRET_KEY_LABEL" --work "$RUNNER_TEMP/repair/output"
      - name: Disconnect and remove temporary secrets
        if: always()
        shell: bash
        run: |
          if sudo test -f "$RUNNER_TEMP/kit-reference.conf"; then
            sudo wg-quick down "$RUNNER_TEMP/kit-reference.conf" >/dev/null 2>&1 || true
          fi
          rm -rf "$RUNNER_TEMP/kit-reference.conf" "$RUNNER_TEMP/repair"
'''


CLEANUP_CHECK_JOB = CHECK_JOB.replace('--expect-path reviewed_teardown', '--expect-path fresh_cleanup_authorization').replace(
    'Check teardown is available (held chain, owner, not already torn down, setup authorization unexpired)',
    'Check the cleanup path applies (held chain, owner, not already torn down, setup authorization EXPIRED)').replace('dev-finish-check', 'dev-cleanup-check')
assert '--expect-path fresh_cleanup_authorization' in CLEANUP_CHECK_JOB

CLEANUP_AUTHORIZE_JOB = '''  authorize:
    needs: [check]
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    permissions:
      actions: read
      contents: read
      id-token: write
    outputs:
      authorization_id: ${{ steps.bind.outputs.authorization_id }}
      cleanup_expires_at: ${{ steps.bind.outputs.cleanup_expires_at }}
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ inputs.chain_id }}
      KIT_LIFECYCLE_SCOPE: rehearsal-and-teardown
      KIT_DEV_RECOVERY_LIMIT: '15'
      GITHUB_TOKEN: ${{ github.token }}
      GH_TOKEN: ${{ github.token }}
    steps:
''' + (IDENTITY_STEPS % 'dev-cleanup-authorize') + '''      - name: Persist this run's own authorization
        id: authorize
        run: python3 scripts/operations/chain_authorization_dispatch.py --environment "$KIT_ENVIRONMENT" --lifecycle-scope "$KIT_LIFECYCLE_SCOPE"
      - name: Bind it to the held chain for the teardown only (refuses a released or foreign owner, a torn-down chain, another live run, another actor or commit)
        id: bind
        run: python3 scripts/operations/dev_path.py bind-cleanup --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID"
'''

CLEANUP_HEADER = '''name: Sandbox Kit orchestrator DEV cleanup (teardown after the setup authorization expired)
run-name: Dev cleanup | ${{ inputs.environment }} | ${{ inputs.chain_id }}

# GENERATED by scripts/operations/dev_workflow_build.py from sandbox-kit-orchestrator.yml; do not edit by hand. OPT-IN development path, never part of the acceptance run.
# For a held chain whose 72 hour (or longer, see hold_days) setup authorization has EXPIRED, so the finish workflow is refused. It makes this run's own fresh authorization,
# binds it to the held chain for the TELDOWN ONLY (never a deploy, platform, MOSIP, pause or resume), and then runs the orchestrator's own reviewed teardown, the
# independent inventory and the ownership release. Same actor, the current head of the registered branch, nothing else live. Nothing here is automatic: someone must
# dispatch it, and it cannot be used while the setup authorization is still valid (use the finish workflow then).

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json
        required: true
        type: string
      chain_id:
        description: The held chain (chain-<run id of the setup run>)
        required: true
        type: string

permissions:
  actions: read
  contents: read
  id-token: write

concurrency:
  group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}
  cancel-in-progress: false

jobs:
'''.replace('TELDOWN', 'TEARDOWN')


FINISH_HEADER = '''name: Sandbox Kit orchestrator DEV finish (teardown, inventory, release)
run-name: Dev finish | ${{ inputs.environment }} | ${{ inputs.chain_id }}

# GENERATED by scripts/operations/dev_workflow_build.py from sandbox-kit-orchestrator.yml; do not edit by hand. Ends a held chain with the orchestrator's own reviewed
# teardown, independent inventory and ownership release. It needs only the held chain and its own (setup) authorization, never a continuation, so it works after any
# failed continuation and from a newer commit. If the setup authorization has expired the normal gate refuses teardown and `check` fails saying so: dispatch
# sandbox-kit-orchestrator-dev-cleanup.yml instead. Nothing here is automatic: someone must dispatch it.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json
        required: true
        type: string
      chain_id:
        description: The held chain (chain-<run id of the setup run>)
        required: true
        type: string

permissions:
  actions: read
  contents: read
  id-token: write

concurrency:
  group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}
  cancel-in-progress: false

jobs:
'''


SETTLE_TEXT = '''name: Sandbox Kit orchestrator DEV settle (record an interrupted teardown attempt as failed)
run-name: Dev settle | ${{ inputs.environment }} | ${{ inputs.chain_id }} | ${{ inputs.stage }} attempt ${{ inputs.attempt }}

# GENERATED by scripts/operations/dev_workflow_build.py; do not edit by hand. OPT-IN development path, never part of the acceptance run.
# For ONE case only: a DEV finish run was cancelled or lost during the teardown apply, so the attempt is still `applying` and the gate refuses a second teardown plan.
# It records that attempt `failed` (one conditional write) and nothing else. It does NOT say the resources are gone: afterwards dispatch the DEV finish workflow, which
# makes a fresh reviewed plan against the actual environment and takes a new claim, and run the inventory. Refused while any other run is in progress or a guard is
# held (a retained guard needs the existing guard reconciliation first), unless the chain is the held one, still owned by it, and the attempt is the newest and applying.
# Only the actor who authorized the setup may dispatch it. Nothing here is automatic.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json
        required: true
        type: string
      chain_id:
        description: The held chain (chain-<run id of the setup run>)
        required: true
        type: string
      stage:
        description: The stage whose attempt was left applying (only teardown can be settled here)
        required: true
        type: choice
        default: teardown
        options:
          - teardown
      attempt:
        description: The attempt number left applying (the newest teardown attempt; see the chain state or the cancelled run)
        required: true
        type: string

permissions:
  actions: read
  contents: read
  id-token: write

concurrency:
  group: sandbox-kit-dev-${{ github.repository }}-${{ inputs.environment }}
  cancel-in-progress: false

jobs:
  settle:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      actions: read
      contents: read
      id-token: write
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ inputs.chain_id }}
      KIT_STAGE: ${{ inputs.stage }}
      KIT_ATTEMPT: ${{ inputs.attempt }}
      GITHUB_TOKEN: ${{ github.token }}
      GH_TOKEN: ${{ github.token }}
    steps:
''' + (IDENTITY_STEPS % 'dev-settle') + '''      - name: Record the interrupted attempt as failed (refuses a live run, a held guard, another owner, another actor or an attempt that is not the newest and applying)
        run: |
          set -euo pipefail
          [[ "$KIT_ATTEMPT" =~ ^[0-9]{1,3}$ ]] || { echo "The attempt must be a number." >&2; exit 1; }
          python3 scripts/operations/dev_path.py settle --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID" --stage "$KIT_STAGE" --attempt "$KIT_ATTEMPT" | tee "$RUNNER_TEMP/settle.json"
          {
            echo "### Development settle: ${KIT_CHAIN_ID}"
            echo "- The ${KIT_STAGE} attempt ${KIT_ATTEMPT} was recorded failed. Nothing was destroyed or verified: the resources may be partly or wholly present."
            echo "- Next: dispatch **Sandbox Kit orchestrator DEV finish (teardown, inventory, release)** with chain_id \\`${KIT_CHAIN_ID}\\` (a fresh review, plan and claim), and read the inventory."
          } >> "$GITHUB_STEP_SUMMARY"
'''


REFUSE_REFERENCE = '''      - name: Refuse the Selection-profile hold for the reference profile
        shell: bash
        run: |
          set -euo pipefail
          [[ "${{ steps.capability.outputs.reference }}" != true ]] || { echo "This hold is for the selection profiles. The reference profile uses the DEV setup." >&2; exit 1; }
'''

HACKATHON_HOLD_JOB = '''  hackathon_hold:
    # The whole deployment applied: capacity, hosts, platform, MOSIP, verification, pause and resume. Success suspends this run's teardown, inventory and release;
    # if the hold does not run or fails, the normal automatic teardown proceeds.
    if: ${{ !cancelled() && needs.verify.result == 'success' && needs.resume_apply.result == 'success' }}
    needs: [authorize_start, start, verify, resume_apply, routing_diag]
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    permissions:
      contents: read
      id-token: write
    env:
      KIT_ENVIRONMENT: ${{ inputs.environment }}
      KIT_CHAIN_ID: ${{ needs.start.outputs.chain_id }}
      KIT_DEV_HOLD_DAYS: ${{ inputs.hold_days }}
    steps:
''' + (IDENTITY_STEPS % 'hackathon-hold') + '''      - name: Record the complete hold
        run: python3 scripts/operations/dev_path.py hold-complete --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID"
      - name: State what is running, the manual deadline and how to finish
        run: python3 scripts/operations/dev_path.py hold-summary --environment "$KIT_ENVIRONMENT" --chain-id "$KIT_CHAIN_ID" >> "$GITHUB_STEP_SUMMARY"
'''

HACKATHON_HEADER = '''name: Sandbox Kit orchestrator Selection-profile hold (deploy and leave running)
run-name: Selection-profile hold | ${{ inputs.environment }}

# GENERATED by scripts/operations/dev_workflow_build.py from sandbox-kit-orchestrator.yml; do not edit by hand. OPT-IN, never part of the acceptance run.
# It runs the orchestrator's own jobs for a selection (selection profile) profile through verification, pause and resume, then records a COMPLETE hold and leaves
# everything RUNNING (cost accruing). End with sandbox-kit-orchestrator-dev-finish.yml (or the DEV cleanup workflow after the setup authorization expires). If anything fails
# before the hold is recorded, the normal automatic teardown, inventory and release run exactly as in the normal orchestrator.

'on':
  workflow_dispatch:
    inputs:
      environment:
        description: Registered environment ID from sandbox-kit.config.json (a selection profile; the reference profile uses the DEV setup)
        required: true
        type: string
      lifecycle_scope:
        description: The run always tears down and verifies zero owned resources if it does not reach the hold
        required: false
        type: choice
        default: rehearsal-and-teardown
        options:
          - rehearsal-and-teardown
      hold_days:
        description: "How many days the environment may stay held (everything keeps RUNNING and costing money; nothing stops it). 2 is the default; up to 7"
        required: false
        type: choice
        default: '2'
        options:
          - '2'
          - '3'
          - '4'
          - '5'
          - '6'
          - '7'
      diagnostic:
        description: none runs the normal chain; mosip-failure takes one read-only diagnostic if the first MOSIP apply fails, before recovery
        required: false
        type: choice
        default: none
        options:
          - none
          - mosip-failure

permissions:
  actions: read
  contents: read
  id-token: write

jobs:
'''


def settle_workflow():
    return SETTLE_TEXT


def check_public_graphs(built):
    """Validate generated dependency graphs and selected deploy-only text patterns without installing workflows."""
    expected = {SETUP, CONTINUE, FINISH, CLEANUP, INSPECT_WORKFLOW, HACKATHON, REPAIR_WORKFLOW, SETTLE}
    if set(built) != expected:
        raise ValueError('generated workflow set differs from the expected development workflows')
    for filename, text in built.items():
        jobs = split_jobs(text)
        declared = re.findall(r'(?m)^  ([a-z_0-9]+):\n', text.split('\njobs:\n', 1)[1])
        if len(declared) != len(jobs):
            raise ValueError('%s has duplicate job names' % filename)
        if not jobs:
            raise ValueError('%s has no jobs' % filename)
        for forbidden in ('keep_deployment', "operation == 'deploy'", "operation != 'deploy'"):
            if forbidden in text:
                raise ValueError('%s contains deploy-only behavior' % filename)
        for name, block in jobs.items():
            check_references(name, block, set(jobs) - {name})
        visiting, visited = set(), set()

        def visit(name):
            if name in visiting:
                raise ValueError('%s has a dependency cycle at %s' % (filename, name))
            if name not in visited:
                visiting.add(name)
                for dependency in needs_of(jobs[name]):
                    visit(dependency)
                visiting.remove(name)
                visited.add(name)

        for name in jobs:
            visit(name)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--write', action='store_true')
    group.add_argument('--check', action='store_true')
    group.add_argument('--check-public-graphs', action='store_true')
    args = parser.parse_args(argv)
    built = build_all()
    if args.check_public_graphs:
        try:
            check_public_graphs(built)
        except (IndexError, ValueError) as error:
            print('Invalid generated workflow graph: ' + str(error), file=sys.stderr)
            return 1
        print('Validated generated workflow graphs in memory; no workflow files were checked or written.')
        return 0
    stale = [name for name, text in built.items() if not (WORKFLOWS / name).is_file() or (WORKFLOWS / name).read_text() != text]
    if args.write:
        for name, text in built.items():
            (WORKFLOWS / name).write_text(text)
        print('wrote', ', '.join(built))
        return 0
    if stale:
        print('Out of date with the orchestrator: ' + ', '.join(stale) + '. Run dev_workflow_build.py --write.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
