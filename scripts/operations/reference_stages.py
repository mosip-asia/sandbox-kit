#!/usr/bin/env python3
"""Explicit platform/application stages using existing Terraform plan guards.

Capacity runs as a separate reviewed stage; other stages exclude AWS owners. First initialization uses concrete freshness
collectors and simple durable records; interrupted runs recover without reapplying.
No custom immutable journal, Object Lock bucket or controller engine is required.
"""
import argparse
import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

from reference_bootstrap import assert_bootstrap_reapply, initializer_changes
from reference_first_run import FirstRun, InitializationRecord, initialize_stage, initialization_inputs
from reference_runtime import APPLY_TIMEOUT_SECONDS, Commands, SavedPlan, decode_json, read_bound

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import aws_profile, operation_scope
ORDER = ('capacity', 'hosts', 'observation', 'rancher', 'platform', 'mosip')


def validate_stage_review_selection(review, stage, action, recipe=''):
    """Bind a restored stage review to the requested workflow action."""
    if not isinstance(review, dict) or not isinstance(review.get('stages'), dict):
        raise ValueError('Stage review has no stage map')
    expected = ['mosip', 'platform', 'capacity'] if stage == 'environment' else [
        'capacity' if stage == 'public-entry' else stage]
    if list(review['stages']) != expected:
        raise ValueError('Stage selection mismatch')
    if stage != 'public-entry':
        return
    capacity = review['stages']['capacity']
    if action == 'chain':
        if recipe in ('public-entry-publish', 'public-entry-destroy', 'public-entry-remove'):
            if capacity.get('public_entry_action') is not None:
                raise ValueError('Public-entry chain requires an ordinary capacity review')
            return
        if recipe == 'public-entry-unpublish':
            if capacity.get('public_entry_action') != 'publish' or capacity.get('approved') is not True:
                raise ValueError('Unpublish requires the approved publish review')
            return
        if recipe == 'public-entry-smoke-cleanup':
            if capacity.get('public_entry_action') != 'smoke-create' or capacity.get('approved') is not True:
                raise ValueError('Smoke cleanup review requires the approved smoke-create review')
            return
        if recipe != 'public-entry-smoke':
            raise ValueError('Public-entry chain requires the smoke recipe')
        if capacity.get('public_entry_action') is not None:
            raise ValueError('Public-entry smoke chain must start from an ordinary capacity review')
    elif action == 'prepare-review' and recipe == 'public-entry-smoke-create':
        if capacity.get('public_entry_action') is not None:
            raise ValueError('Smoke create review must start from an ordinary capacity review')
    elif action == 'prepare-review' and recipe == 'public-entry-smoke-cleanup':
        if capacity.get('public_entry_action') != 'smoke-create' or capacity.get('approved') is not True:
            raise ValueError('Smoke cleanup review requires the approved smoke-create review')
    elif action == 'prepare-review' and any(recipe.startswith('public-entry-' + name + ':') for name in ('prepare', 'destroy', 'close')):
        if capacity.get('public_entry_action') is not None:
            raise ValueError('Production entry review requires an ordinary capacity review')
    elif action == 'prepare-review' and (recipe.startswith('public-entry-publish:') or recipe == 'public-entry-unpublish'):
        previous = 'prepare' if recipe.startswith('public-entry-publish:') else 'publish'
        if capacity.get('public_entry_action') != previous or capacity.get('approved') is not True:
            raise ValueError('Production entry review requires the approved previous phase')
    elif capacity.get('public_entry_action') not in ('smoke-create', 'smoke-cleanup', 'prepare', 'publish', 'unpublish', 'destroy'):
        raise ValueError('Dedicated public-entry review required')


def prepare_bundle_tools(review, bundle_root):
    """Verify every restored input, then restore reviewed tool executable modes."""
    root = Path(bundle_root).resolve(strict=True)
    for stage in review['stages'].values():
        for record in stage['bound_files']:
            try:
                read_bound(record['path'], record['sha256'], private=record['private'])
            except ValueError as error:
                raise ValueError('Reviewed bundle/source file failed validation: ' + record['path']) from error
    for stage in review['stages'].values():
        register = stage.get('public_entry_register')
        if register is not None:
            path = Path(register['kubectl']).absolute()
            bound = {str(Path(row['path']).absolute()): row for row in stage['bound_files']}
            record = bound.get(str(path))
            if record is None or record.get('private') is not False:
                raise ValueError('Publication tool must be a public reviewed bound file')
            read_bound(path, record['sha256'], private=False)
            path = path.resolve(strict=True)
            if not path.is_relative_to(root):
                raise ValueError('Publication tool must be inside the protected review bundle')
            path.chmod(0o700)
        # A capacity-only disposal review carries destroy_guard: null, so every section may be present but empty.
        tool = ((stage.get('destroy_guard') or {}).get('kubectl') or ((stage.get('capability') or {}).get('guard') or {}).get('kubectl') or
                ((stage.get('bootstrap') or {}).get('kubernetes') or {}).get('kubectl'))
        if tool is None:
            continue
        path = Path(tool['path']).absolute()
        bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in stage['bound_files']}
        if (str(path), tool['sha256']) not in bound:
            raise ValueError('Runner tool must be in the reviewed bound files')
        read_bound(path, tool['sha256'], private=False)
        path = path.resolve(strict=True)
        if path.is_relative_to(root):
            path.chmod(0o700)
        elif not os.access(path, os.X_OK):
            raise ValueError('External reviewed tool must already be executable')


def run_stages(action, stages, commands, plan_factory=SavedPlan, adapter_factory=FirstRun, record_factory=InitializationRecord,
               plan_document=None):
    if any('esignet_preparation' in review for review in stages.values()):
        raise ValueError('Input preparation requires the separate prepare-esignet action before plan review')
    if any(review.get('capability') is not None for review in stages.values()):
        if tuple(stages) != ('mosip',):
            raise ValueError('An optional capability requires one separately reviewed MOSIP phase')
        from esignet_operation import execute
        return execute(action, stages['mosip'], commands)
    if action == 'destroy' and tuple(stages) == ('capacity',):
        # A selection environment whose cluster layers hold nothing is disposed of through its machines layer alone.
        from profile_capacity import capacity_disposal
        return capacity_disposal(stages['capacity'], commands)
    if action == 'destroy':
        from kit_environments import operation_scope
        if operation_scope(commands.environment)['profile'] == 'rdi-reference':
            from reference_capacity import CapacityPlan
        else:
            from profile_capacity import CapacityPlan
        from destroy_guard import validate_disposal_policy
        if tuple(stages) != ('mosip', 'platform', 'capacity'):
            raise ValueError('Destroy requires exactly mosip, platform, capacity in dependency order')
        from destroy_guard import confirm_disposed, verify_disposed_plan
        plans = []
        for name, review in stages.items():
            if review.get('disposal') is not True:
                raise ValueError('Destroy requires reviewed disposal plans for every layer')
            cls = CapacityPlan if name == 'capacity' else plan_factory
            layer = 'machines' if name == 'capacity' else name
            plan = cls(commands, KIT / 'terraform/layers' / layer, review)
            if review.get('already_disposed') is True:
                if any(p.review.get('already_disposed') is not True for p in plans):
                    raise ValueError('Only leading layers can already be disposed')
                verify_disposed_plan(plan, name + '-destroy-preflight')
                validate_disposal_policy(plan)
                plans.append(plan)
                continue
            decoded = plan.verify_binary(name + '-destroy-preflight')
            if name != 'capacity' and any(r.get('type', '').startswith('aws_') for r in decoded['resource_changes']):
                raise ValueError('AWS owners are excluded from application/platform teardown')
            validate_disposal_policy(plan)
            plans.append(plan)
        if any(p.review.get('destroy_guard') != plans[0].review.get('destroy_guard') for p in plans):
            raise ValueError('All teardown layers must share the same live inspection contract')
        from destroy_guard import disposes_all_machines, dispose_with_machines, in_cluster_scope
        # Default for a full-environment teardown: the VMs go in this execution, so in-cluster owners go with them.
        with_machines = disposes_all_machines(plans[-1])
        if with_machines:
            for plan in plans[:-1]:
                if plan.review.get('already_disposed') is not True:
                    in_cluster_scope(plan)  # every layer is checked before any owner leaves state
        released = {}
        for name, plan in zip(stages, plans):
            if plan.review.get('already_disposed') is True:
                confirm_disposed(plan, name + '-destroy-confirm')
            elif with_machines and name != 'capacity':
                released[name] = dispose_with_machines(plan, name + '-destroy')
            else:
                if name == 'platform':
                    from destroy_guard import check_live, release_orphaned_rancher_finalizers
                    check_live(commands, plan.review)
                    release_orphaned_rancher_finalizers(commands, plan.review,
                        decode_json(read_bound(plan.review['plan_json_path'], plan.review['plan_json_sha256'])))
                try:
                    plan.apply(name + '-destroy')
                except Exception:
                    if name != 'capacity':
                        from destroy_guard import teardown_diagnostics
                        try: teardown_diagnostics(commands, plan.review)
                        except Exception: pass
                    raise
        from destroy_guard import survivor_audit
        survivors = survivor_audit(commands, {name: plan.root for name, plan in zip(stages, plans)})
        return {'action': action, 'stages': list(stages), 'runtime_accepted': False, 'survivors': survivors,
                'in_cluster_disposal': 'with-machines' if with_machines else 'uninstall',
                'released_with_machines': released,
                'rancher_finalizers_released': getattr(commands, '_rancher_finalizers_released', [])}
    if action not in ('verify', 'inspect', 'deploy', 'reapply', 'recover', 'cleanup', 'pause', 'resume'):
        raise ValueError('Unsupported stage action')
    if tuple(stages) == ('capacity',):
        from kit_environments import operation_scope
        if operation_scope(commands.environment)['profile'] == 'rdi-reference' or stages['capacity'].get('public_entry_action') is not None:
            from reference_capacity import capacity_stage, lifecycle
            handler = lifecycle if action in ('pause', 'resume') else capacity_stage
        else:
            from profile_capacity import capacity_stage, lifecycle
            handler = lifecycle if action in ('pause', 'resume') else capacity_stage
        return handler(action, stages['capacity'], commands)
    expected = tuple(reversed(ORDER)) if action == 'cleanup' else ORDER
    names = tuple(stages)
    if action == 'cleanup' and 'observation' in stages:
        raise ValueError('Cleanup uses the complete platform plan, including observation owners')
    if not names or names != tuple(name for name in expected if name in stages):
        raise ValueError('Stages must follow dependency order; cleanup reverses it')
    if 'capacity' in stages or action in ('pause', 'resume'):
        raise ValueError('Capacity/lifecycle requires its own single stage')
    plans = []
    from kit_environments import operation_scope
    selection = commands is not None and operation_scope(commands.environment)['profile'] != 'rdi-reference'
    if selection and action == 'recover':
        raise ValueError('Selection recovery is not implemented; use a separately reviewed repair path')
    if selection and action == 'verify' and tuple(stages) != ('mosip',):
        raise ValueError('Selection verification currently supports only the MOSIP workload stage')
    if action == 'inspect' and commands is not None and tuple(stages) in (('observation',), ('platform',), ('mosip',)):
        # Read-only for every profile: it reads the stage's own cluster and never reaches a plan, an initialization record or an apply.
        # The chain inspects in the directory its deploy just used, with the saved first-install plan: re-running the stage machinery
        # there collides with the deploy's receipts and record ("Use a fresh command directory") and the reapply guard refuses that plan.
        from profile_snapshot import snapshot
        if selection:
            return {'action': action, 'stages': list(names), 'capacity_applied': False, 'initialization_executed': False,
                    'runtime_accepted': False, 'cluster_snapshot': snapshot(stages[names[0]], commands, plan_document)}
        # A reference stage reads its own cluster (Observation for the observation stage, Main otherwise). The saved-plan comparison is a
        # selection-profile check and is not performed here: the result says so, and nothing in the summary claims a comparison was made.
        # The checks the skipped plan machinery used to make are kept: the stage must be the approved, authorized, non-capacity review, and
        # every bound file must still match its reviewed digest (the review file itself and its source revision are checked in `main`).
        review = stages[names[0]]
        if review.get('approved') is not True or not review.get('authorization_id') or review.get('capacity_apply_allowed') is not False:
            raise ValueError('Reviewed non-capacity stage required for inspection')
        for row in review['bound_files']:
            read_bound(row['path'], row['sha256'], private=row['private'])
        return {'action': action, 'stages': list(names), 'capacity_applied': False, 'initialization_executed': False,
                'runtime_accepted': False,
                'cluster_snapshot': snapshot(stages[names[0]], commands, None, cluster='observ' if names[0] == 'observation' else 'main'),
                'plan_comparison': 'not_performed_for_the_reference_profile'}
    # Check every supplied stage before the first mutation. Runtime-generated
    # plans can also be submitted one stage at a time after the prior handoff.
    for name, review in stages.items():
        if review.get('mosip_preinitialization_recovery') and (name != 'mosip' or action != 'recover'):
            raise ValueError('Unstarted MOSIP repair is only allowed as mosip/recover')
        if review.get('mosip_completion_recovery') and (name != 'mosip' or action != 'recover'):
            raise ValueError('MOSIP completion repair is only allowed as mosip/recover')
        if review.get('platform_preinitialization_recovery') and (name != 'platform' or action != 'recover'):
            raise ValueError('Unstarted Main repair is only allowed as platform/recover')
        if review.get('platform_completion_recovery') and (name != 'platform' or action != 'recover'):
            raise ValueError('Main platform completion is only allowed as platform/recover')
        if review.get('observation_install_recovery') and (name != 'observation' or action != 'recover'):
            raise ValueError('OBS installation repair is only allowed as observation/recover')
        if review.get('observation_preinitialization_recovery') and (name != 'observation' or action != 'recover'):
            raise ValueError('Unstarted OBS repair is only allowed as observation/recover')
        if name == 'hosts':
            if action not in ('verify', 'inspect', 'deploy'):
                raise ValueError('Host restart/failure requires its existing reviewed recovery or disposal path')
            argv = host_arguments(commands, review)
            commands.invoke('hosts-preflight', argv)
            plans.append((name, None, argv))
            continue
        if name == 'rancher':
            if action not in ('deploy', 'reapply', 'recover', 'verify', 'inspect') or review.get('approved') is not True or not review.get('authorization_id') or review.get('capacity_apply_allowed') is not False:
                raise ValueError('Reviewed non-capacity Rancher handoff required; cleanup follows platform ownership')
            plans.append((name, None, adapter_factory(commands, name, review)))
            continue
        if bool(review.get('disposal')) != (action == 'cleanup'):
            raise ValueError('Cleanup requires disposal plans; deployment forbids them')
        plan = plan_factory(commands, KIT / 'terraform/layers' / ('platform' if name == 'observation' else name), review)
        decoded = plan.verify_binary(name + '-preflight')
        if any(row.get('type', '').startswith('aws_') for row in decoded['resource_changes']):
            raise ValueError('AWS owners are excluded from every platform/application action')
        if name == 'observation' and decoded.get('variables', {}).get('reference', {}).get('value', {}).get('stage') != 'observation':
            raise ValueError('Observation dispatch requires an observation-only platform plan')
        changes = initializer_changes(decoded)
        plan.initialization_inputs_sha256 = initialization_inputs(decoded)
        bootstrap = review.get('bootstrap')
        if action != 'cleanup':
            if action == 'deploy' and (bootstrap or selection):
                if any(actions not in (['create'], ['no-op']) for actions in changes.values()):
                    raise ValueError('First initialization cannot update or replace an existing initializer')
            elif action != 'recover':
                assert_bootstrap_reapply(decoded)
            if action == 'recover' and not bootstrap:
                raise ValueError('Recovery requires concrete bootstrap handoffs')
            if action == 'recover':
                from review_without_recovery import FLAGS
                if not any(review.get(flag) for flag in FLAGS) and any(
                        row.get('mode') == 'managed' and row['change']['actions'] != ['no-op'] for row in decoded['resource_changes']):
                    # A recovery without a scoped repair flag only re-verifies the initialization outcome and applies nothing. With resources
                    # still to create or change it would record the initialization verified while part of the stage was never applied.
                    raise ValueError('Verification-only recovery applies nothing, so the plan must have nothing left to apply')
        adapter = adapter_factory(commands, name, review) if bootstrap and action != 'cleanup' and not selection else None
        plans.append((name, plan, adapter))
    initialized = False
    verification = None
    for name, plan, adapter in plans:
        if name == 'hosts':
            if action == 'deploy': commands.invoke('hosts-bootstrap', adapter + ['--execute-reviewed-bootstrap'], timeout=4800)
            elif action == 'inspect': commands.invoke('hosts-inspection', adapter + ['--inspect-reviewed-bootstrap'], timeout=1200)
        elif name == 'rancher':
            if action == 'recover' and stages[name].get('bootstrap',{}).get('restart_agent_uid'):
                adapter.reconnect_rancher_agent()
            elif action == 'inspect': adapter.inspect_rancher()
            elif action == 'verify': adapter.verify_rancher()
            else: adapter.rancher()  # Existing source API reconciliation is idempotent.
        elif adapter:
            with adapter.database_session() if hasattr(adapter, 'database_session') else contextlib.nullcontext():
                result = initialize_stage(action, plan, record_factory(commands, name, adapter.generation),
                    adapter.version, plan.initialization_inputs_sha256, adapter.prove_fresh, adapter.verify,
                    recovery_apply=(lambda: adapter.recover_observation_install(plan)) if plan.review.get('observation_install_recovery') else (lambda: adapter.recover_observation_before_initialization(plan)) if plan.review.get('observation_preinitialization_recovery') else (lambda: adapter.recover_platform_before_initialization(plan)) if plan.review.get('platform_preinitialization_recovery') else (lambda: adapter.complete_platform_after_initializer(plan)) if plan.review.get('platform_completion_recovery') else (lambda: adapter.recover_mosip_before_initialization(plan)) if plan.review.get('mosip_preinitialization_recovery') else (lambda: adapter.complete_mosip_after_initializer(plan)) if plan.review.get('mosip_completion_recovery') else None,
                    recovery_binding=adapter.obj(adapter.config['previous_initialization_record'])['binding'] if (plan.review.get('observation_install_recovery') or plan.review.get('observation_preinitialization_recovery') or plan.review.get('platform_preinitialization_recovery') or plan.review.get('platform_completion_recovery') or plan.review.get('mosip_preinitialization_recovery') or plan.review.get('mosip_completion_recovery')) else None)
            initialized |= result.get('initialized', False)
            if action == 'verify' and name == 'mosip' and hasattr(adapter, 'workload_verification'):
                verification = adapter.workload_verification
        elif selection and action == 'verify' and name == 'mosip':
            from profile_verify import verify
            verification = verify(stages[name], commands)
        elif action not in ('verify', 'recover'):
            plan.apply(name + '-' + action)
    result = {'action': action, 'stages': list(names), 'capacity_applied': False,
              'initialization_executed': initialized, 'runtime_accepted': False}
    if verification is not None:
        result['workload_verification'] = verification
    return result





def host_arguments(commands, review):
    """Call the existing SSH bootstrap CLI, preserving its own ownership checks."""
    if review.get('approved') is not True or not review.get('authorization_id') or review.get('capacity_apply_allowed') is not False:
        raise ValueError('Reviewed non-capacity host bootstrap required')
    for row in review['bound_files']: read_bound(row['path'], row['sha256'], private=row['private'])
    config = review['host_bootstrap']
    bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in review['bound_files']}
    for field in ('review', 'inventory', 'ssh_key'):
        record = config[field]
        if (str(Path(record['path']).absolute()), record['sha256']) not in bound:
            raise ValueError('Host handoff is absent from source/input review')
        read_bound(record['path'], record['sha256'])
    from kit_environments import operation_scope
    transport = ('reference_transport.py' if operation_scope(commands.environment)['profile'] == 'rdi-reference'
                 else 'profile_transport.py')
    return [sys.executable, str(KIT / 'scripts/operations' / transport),
        '--review', config['review']['path'], '--review-sha256', config['review']['sha256'],
        '--inventory', config['inventory']['path'], '--ssh-key', config['ssh_key']['path'],
        '--materials', config['materials'], '--artifacts', config['artifacts'],
        '--work', str(commands.work / 'hosts'), '--output', str(commands.work / 'host-handoff.json'),
        '--profile', aws_profile()]


def prepare_plan(stages, commands):
    """Plan on the same Linux runner paths used by later dispatches."""
    if any('esignet_preparation' in review for review in stages.values()):
        raise ValueError('Prepare and retain eSignet inputs, then review their exact snapshot before planning')
    if tuple(stages) == ('mosip', 'platform', 'capacity'):
        # Environment teardown: three saved disposal plans reviewed together.
        if any(r.get('disposal') is not True or r.get('capability') or r.get('bootstrap') for r in stages.values()):
            raise ValueError('Environment planning requires three plain disposal stages')
        result = {}
        for name, review in stages.items():
            result.update(plan_stage(name, review, commands, 'destroy-' + name))
        return result
    if len(stages) != 1: raise ValueError('Plan one runtime stage at a time')
    name, review = next(iter(stages.items()))
    if name == 'capacity' and review.get('action') in ('pause', 'resume'):
        return lifecycle_plan(review, commands)
    return plan_stage(name, review, commands, 'prepared')


def lifecycle_plan(review, commands):
    """Save a digest-bound stop/start intent without creating a Terraform plan."""
    action = review.get('action')
    if (action not in ('pause', 'resume') or review.get('capacity_apply_allowed') is not False or
            not isinstance(review.get('retained_volumes'), dict) or not review['retained_volumes']):
        raise ValueError('A complete, unapproved capacity lifecycle review is required')
    from reference_runtime import digest, read_bound
    inventory_record = review.get('inventory')
    if not isinstance(inventory_record, dict):
        raise ValueError('A reviewed capacity inventory is required')
    inventory = json.loads(read_bound(inventory_record['path'], inventory_record['sha256']))
    from kit_environments import operation_scope
    if operation_scope(commands.environment)['profile'] == 'rdi-reference':
        # The reference profile has the full eleven-host topology; the selection verifier refuses it by design. The review builder and the executor already use this one.
        # Found offline (24 Nov): the pause plan for sandboxkit raised 'Reference hosts use the full-reference topology' before any plan was written.
        from reference_cluster import verify_inventory as verify_reference_inventory
        hosts = verify_reference_inventory(inventory)
    else:
        from profile_cluster import verify_inventory
        hosts = verify_inventory(inventory, commands.environment)
    ids = sorted(host['id'] for host in hosts.values())
    if set(ids) != set(review['retained_volumes']):
        raise ValueError('Lifecycle inventory and retained-volume map differ')
    for instance_id, host in ((host['id'], host) for host in hosts.values()):
        volumes = sorted(disk['volume_id'] for disk in (host.get('data_disks') or {}).values())
        if not set(volumes) <= set(review['retained_volumes'][instance_id]):
            raise ValueError('Lifecycle data disks differ from the retained-volume map')
    plan = {'schema': 1, 'kind': 'sandbox-kit-capacity-lifecycle', 'environment': commands.environment,
            'action': action, 'expected_instance_state': 'running' if action == 'pause' else 'stopped',
            'instances': ids, 'retained_volumes': review['retained_volumes'],
            'aws_region': operation_scope(commands.environment)['region'], 'resource_changes': [],
            'runtime_accepted': False}
    raw = (json.dumps(plan, sort_keys=True, separators=(',', ':')) + '\n').encode()
    output = commands.work / 'prepared.tfplan'
    document = commands.work / 'prepared-plan.json'
    output.write_bytes(raw); output.chmod(0o600)
    document.write_bytes(raw); document.chmod(0o600)
    candidate = dict(review, approved=False, allowed_addresses=[],
                     plan_path=str(output),
                     plan_sha256=digest(raw),
                     plan_json_path=str(document),
                     plan_json_sha256=digest(raw))
    return {'capacity': candidate}


RECOVERY_FLAGS = ('mosip_completion_recovery', 'mosip_preinitialization_recovery')


def precheck_adapter(name, review, commands, plan, adapter_factory=None):
    """Make the apply job's file-bound refusals happen in the plan job, before any claim is consumed.

    The MOSIP adapter checks the Rancher handoff, the lock, the schema packet and masterdata contract bindings, the reviewed window and, for a recovery, that the planned
    initializer inputs are the ones the retained record was started with. All of that is decided from files the plan job already holds, yet it ran only in the apply job
    about 25 minutes later, after the single-use claim, and each refusal cost a full round (chain-45256486141, attempts 9 and 10). The adapter is the same class the apply
    constructs, so nothing is checked differently; only the moment changes. Reference MOSIP stages only: a selection profile has no adapter."""
    if name != 'mosip' or not review.get('bootstrap') or review.get('disposal') or review.get('capability'):
        return None
    if operation_scope(commands.environment)['profile'] != 'rdi-reference':
        return None
    adapter = (adapter_factory or FirstRun)(commands, name, review)
    if any(review.get(flag) for flag in RECOVERY_FLAGS):
        prior = adapter.obj(adapter.config['previous_initialization_record']).get('binding')
        if (not isinstance(prior, dict) or prior.get('environment') != commands.environment or
                prior.get('inputs_sha256') != initialization_inputs(plan)):
            raise ValueError('Repair must retain the original environment and initializer inputs')
    return adapter


def plan_stage(name, review, commands, prefix):
    public_entry = review.get('public_entry_action') is not None
    if review.get('capability'):
        if name != 'mosip': raise ValueError('Capabilities use the existing MOSIP state layer')
        from esignet_operation import Operation
        observation = Operation(commands, review).inspect()
        if not observation['execution_allowed']:
            raise ValueError('Capability plan blocked: ' + observation['next_action'])
    if name not in ('capacity', 'observation', 'platform', 'mosip') or review.get('capacity_apply_allowed') is not False:
        raise ValueError('Planning requires an unapproved Terraform stage with capacity execution held')
    if public_entry and (name != 'capacity' or review.get('public_entry_action') not in
                         ('smoke-create', 'smoke-cleanup', 'prepare', 'publish', 'unpublish', 'destroy')):
        raise ValueError('Dedicated public-entry plans require one supported capacity action')
    for row in review['bound_files']: read_bound(row['path'], row['sha256'], private=row['private'])
    tfvars_raw = read_bound(review['tfvars_path'], review['tfvars_sha256'])
    from credential_redaction import values_by_secret_name
    commands.diagnostic_values = values_by_secret_name(json.loads(tfvars_raw))
    layer = 'machines' if name == 'capacity' else 'platform' if name == 'observation' else name
    root = KIT / 'terraform/layers' / layer
    output = commands.work / (prefix + '.tfplan')
    args = ['terraform', '-chdir=' + str(root), 'plan', '-input=false', '-no-color',
            '-var-file=' + review['tfvars_path'], '-out=' + str(output)]
    from esignet_lifecycle import integration_targets
    targets = integration_targets(review, commands.environment)
    if targets and name != 'mosip':
        raise ValueError('Integration targets require the existing MOSIP layer')
    args.extend('-target=' + target for target in targets)
    if review.get('disposal'): args.append('-destroy')
    commands.invoke(name + '-plan', args)
    raw = commands.invoke(name + '-plan-show', ['terraform', '-chdir=' + str(root), 'show', '-json', str(output)])
    plan = decode_json(raw)
    # Terraform omits resource_changes entirely for an empty state.
    managed = [r for r in plan.get('resource_changes') or [] if r.get('mode') == 'managed']
    if name != 'capacity' and any(r['type'].startswith('aws_') for r in managed): raise ValueError('Capacity is excluded')
    from reference_runtime import assert_plan, digest
    addresses = [r['address'] for r in managed]
    retried = (name == 'capacity' and review.get('capacity_only') is True and plan.get('errored') is False and plan.get('complete') is True)
    disposed = bool(review.get('disposal')) and not managed and (prefix.startswith('destroy-') or retried)
    if public_entry:
        pass  # The dedicated validator below checks the plan and its bound inputs.
    elif disposed:
        pass  # A layer an earlier ordered or interrupted capacity-only teardown already emptied; confirmed again before anything else.
    elif name == 'capacity':
        from kit_environments import operation_scope
        if operation_scope(commands.environment)['profile'] == 'rdi-reference':
            from reference_capacity import validate_capacity
            validate_capacity(plan, addresses, bool(review.get('disposal')), bool(review.get('reapply')))
        else:
            from profile_capacity import validate_capacity
            validate_capacity(plan, addresses, commands.environment,
                              bool(review.get('disposal')), bool(review.get('reapply')))
    else:
        from esignet_operation import initializer_scope, assert_phase_plan, assert_phase_inputs
        phase = review.get('capability', {}).get('phase')
        with initializer_scope(phase):
            assert_plan(plan, addresses, bool(review.get('disposal')), commands.environment,
                        review.get('observation_install_recovery', False), targets)
            if phase:
                assert_phase_plan(plan, phase, commands.environment)
                assert_phase_inputs(plan, phase, commands.environment, review['capability']['lock'])
    document = commands.work / (prefix + '-plan.json')
    document.write_bytes(raw); document.chmod(0o600); output.chmod(0o600)
    precheck_adapter(name, review, commands, plan)
    if name == 'capacity' and not disposed and not public_entry:
        from kit_environments import operation_scope
        selection = operation_scope(commands.environment)['profile'] != 'rdi-reference'
        if selection and (review.get('disposal') or review.get('reapply')):
            # The selection availability check reads the offerings and quota for two new instances. A teardown or a
            # reapply on running machines creates none, so there is nothing to check; the destroy guard re-inspects
            # the live hosts, and the reapply plan may only add the environment's DNS records.
            pass
        else:
            commands.invoke('capacity-' + ('availability' if selection else 'permissions'),
                            [sys.executable, str(KIT / 'scripts/operations/aws_capacity_preflight.py'),
                             '--plan', str(document), '--profile', aws_profile(), '--region', operation_scope(commands.environment)['region']] +
                            (['--selection-read-only'] if selection else []))
    candidate = dict(review, approved=False, allowed_addresses=addresses,
        plan_path=str(output), plan_sha256=digest(output.read_bytes()),
        plan_json_path=str(document), plan_json_sha256=digest(raw),
        apply_timeout_seconds=APPLY_TIMEOUT_SECONDS)
    if public_entry:
        from reference_capacity import validate_public_entry_review
        validate_public_entry_review(candidate, plan, json.loads(tfvars_raw), require_approved=False)
    if targets:
        candidate['plan_targets'] = targets
    if disposed:
        candidate['already_disposed'] = True
    return {name: candidate}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action', choices=('prepare-esignet', 'plan', 'verify', 'inspect', 'deploy', 'reapply', 'recover', 'cleanup', 'pause', 'resume', 'destroy', 'journey'), required=True)
    parser.add_argument('--review', type=Path, required=True,
                        help='Private JSON with environment, expires_at and ordered stages reviews')
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--plan-json', type=Path, help='saved plan JSON for post-apply resource comparison during inspect')
    args = parser.parse_args()
    import credential_redaction
    if credential_redaction.configure():
        print(credential_redaction.NOTICE, file=sys.stderr, flush=True)
    review = decode_json(read_bound(args.review, args.review_sha256))
    from kit_environments import operation_scope
    operation_scope(review['environment'])
    revision = subprocess.check_output(['git', '-C', str(KIT), 'rev-parse', 'HEAD'], text=True).strip()
    if review.get('kit_revision') != revision:
        raise ValueError('Stage review belongs to a different source revision')
    commands = Commands(args.work, review['expires_at'], review['environment'])
    if args.action == 'prepare-esignet':
        from esignet_preparation import prepare_candidates
        print(json.dumps(prepare_candidates(review['stages'], commands, os.environ)))
    elif args.action == 'plan':
        review['stages'] = prepare_plan(review['stages'], commands)
        path = commands.work / 'proposed-stage.json'
        path.write_text(json.dumps(review, indent=2) + '\n'); path.chmod(0o600)
        print(json.dumps({'proposed_review': str(path), 'approved': False, 'capacity_applied': False}))
    elif args.action == 'journey':
        if tuple(review['stages']) != ('mosip',):
            raise ValueError('The eSignet journey requires one reviewed MOSIP stage')
        from esignet_journey import run
        print(json.dumps(run(review['stages']['mosip'], commands)))
    else:
        plan_document = json.loads(args.plan_json.read_bytes()) if args.plan_json else None
        print(json.dumps(run_stages(args.action, review['stages'], commands, plan_document=plan_document)))


if __name__ == '__main__':
    raise SystemExit(main())
