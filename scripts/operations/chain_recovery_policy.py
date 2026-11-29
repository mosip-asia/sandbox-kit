"""Pure recovery stop rule for a future chain; this does not authorize execution."""

MAX_RECOVERY_PASSES = 4
MAX_CONSECUTIVE_NON_PROGRESS = 2


def recovery_decision(plans, markers, completed_passes):
    """Decide if another recovery pass is permitted from verified, consecutive evidence.

    Each plan count and marker snapshot is a caller-verified observation. The
    first entry describes the initial apply plan and each later entry describes
    one recovery plan. The corresponding marker snapshots are taken after each
    attempt. Callers must independently verify that these observations refer to
    the same stage and deployment generation and enforce every plan safety gate.
    """
    if (type(completed_passes) is not int or not 0 <= completed_passes <= MAX_RECOVERY_PASSES or
            not isinstance(plans, list) or not isinstance(markers, list) or
            len(plans) != completed_passes + 1 or len(markers) != len(plans)):
        raise ValueError('Complete ordered recovery evidence required')
    if any(type(count) is not int or count < 0 for count in plans):
        raise ValueError('Invalid create counts')
    if any(not isinstance(m, dict) or set(m) != {'completed_initializer_jobs', 'ready_workloads'} or
           any(not isinstance(v, list) or any(not isinstance(x, str) or not x for x in v) or
               len(v) != len(set(v)) for v in m.values()) for m in markers):
        raise ValueError('Complete progress markers required')
    canonical = [{key: frozenset(value) for key, value in m.items()} for m in markers]
    nonprogress = 0
    for index in range(1, len(plans)):
        if plans[index] >= plans[index - 1] and canonical[index] == canonical[index - 1]:
            nonprogress += 1
        else:
            nonprogress = 0
    if nonprogress >= MAX_CONSECUTIVE_NON_PROGRESS:
        return {'allowed': False, 'reason': 'consecutive_non_progress', 'consecutive_non_progress': nonprogress}
    if completed_passes == MAX_RECOVERY_PASSES:
        return {'allowed': False, 'reason': 'recovery_limit', 'consecutive_non_progress': nonprogress}
    return {'allowed': True, 'reason': 'within_limit', 'consecutive_non_progress': nonprogress}
