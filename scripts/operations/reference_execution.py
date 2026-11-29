"""Fail-closed coordinator for the larger reference deployment.

Callbacks are supplied by the protected Actions controller. This module does
not create capacity itself; it guarantees dependency order, validation gates,
and scoped disposal after success or any executed phase failure.
"""
from reference_acceptance import (
    assert_bootstrap_outcomes,
    assert_normal_reapply,
    assert_rancher_generated,
    assert_storage,
)
from reference_inputs import verify_tfvars_artifact


class ReferenceExecutionAndDisposalError(RuntimeError):
    """Retain both failures on supported Python 3.10 and later runtimes."""
    def __init__(self, primary, cleanup):
        super().__init__('Reference execution and scoped disposal both failed; inspect protected diagnostics')
        self.exceptions = (primary, cleanup)


PHASES = (
    'host_transport',
    'platform_inputs',
    'platform_apply',
    'storage_assertions',
    'bootstrap_assertions',
    'rancher_reconcile',
    'generated_workload_assertions',
    'platform_reapply',
    'reapply_assertions',
)


def execute_reference(callbacks, dispose, expected_storage, expected_generated, reviewed_tfvars_sha256, expected_bootstrap, expected_credential_names, expected_rancher_cluster_id):
    """Execute each prepared phase once, stopping and disposing on any failure.

    Platform apply is the first phase that installs the composed larger
    platform. The caller owns the live execution approval and the six-hour
    deadline. This coordinator never retries a phase. Callback assertions alone
    cannot establish live provenance, so runtime acceptance is always left to
    independent review of the protected controller receipts.
    """
    if not callable(dispose) or set(callbacks) != set(PHASES):
        raise ValueError('Every declared reference phase and scoped disposer is required')
    if any(not callable(callbacks[name]) for name in PHASES):
        raise ValueError('Every reference phase must have one callable owner')
    completed = []
    state = {}
    try:
        state['hosts'] = callbacks['host_transport']()
        completed.append('host_transport')
        state['platform_tfvars'] = verify_tfvars_artifact(
            callbacks['platform_inputs'](state['hosts']), reviewed_tfvars_sha256)
        completed.append('platform_inputs')
        state['initial_apply'] = callbacks['platform_apply'](state['platform_tfvars'])
        completed.append('platform_apply')
        state['storage'] = callbacks['storage_assertions'](state)
        assert_storage(state['storage'], expected_storage)
        completed.append('storage_assertions')
        state['bootstrap'] = callbacks['bootstrap_assertions'](state)
        assert_bootstrap_outcomes(state['bootstrap']['outcomes'], expected_bootstrap, state['bootstrap']['reports'])
        completed.append('bootstrap_assertions')
        state['rancher'] = callbacks['rancher_reconcile'](state)
        completed.append('rancher_reconcile')
        generated = callbacks['generated_workload_assertions'](state)
        state['generated'] = generated['releases']
        identity = generated['cluster_identity']
        assert_rancher_generated(state['generated'], expected_generated, identity, expected_rancher_cluster_id)
        completed.append('generated_workload_assertions')
        state['before_reapply'] = callbacks['platform_reapply'](state)
        completed.append('platform_reapply')
        state['after_reapply'] = callbacks['reapply_assertions'](state)
        assert_normal_reapply(state['before_reapply'], state['after_reapply'], expected_credential_names)
        completed.append('reapply_assertions')
    except BaseException as primary:
        # Disposal is unconditional and must be scoped by the controller to
        # resources created for this reviewed environment only.
        try:
            dispose()
        except BaseException as cleanup:
            raise ReferenceExecutionAndDisposalError(primary, cleanup) from primary
        raise
    dispose()
    return {'completed_phases': completed, 'scoped_disposal_invoked': True, 'scoped_disposal_passed': False, 'step_2_8_assertions_passed': True, 'step_2_8_runtime_accepted': False,
            'full_mosip_compatibility_accepted': False}
