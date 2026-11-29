"""Independent-environment and survivor assertions; fixtures are not live proof."""
import re

FIELDS = ('state_keys', 'host_ids', 'disk_ids', 'dns_names', 'cluster_ids', 'credential_fingerprints', 'data_paths')


def assert_isolation(first, second):
    names = {first.get('environment'), second.get('environment')}
    if len(names) != 2 or None in names or 'shared' in names:
        raise ValueError('Two distinct ordinary environment identities required')
    for snapshot in (first, second):
        for field in FIELDS:
            values = snapshot.get(field)
            if not isinstance(values, list) or not values or any(not isinstance(v, str) or not v for v in values) or len(set(values)) != len(values):
                raise ValueError('Complete distinct isolation inventories required: ' + field)
            if field == 'credential_fingerprints' and any(not re.fullmatch('[0-9a-f]{64}', value) for value in values):
                raise ValueError('Isolation requires fingerprints, never credential values')
        if any(not key.startswith('environments/' + snapshot['environment'] + '/') for key in snapshot['state_keys']):
            raise ValueError('State keys must bind each reviewed environment')
    for field in FIELDS:
        if set(first[field]) & set(second[field]):
            raise ValueError('Environment collision: ' + field)
    return {'environments': sorted(names), 'independent_dimensions': list(FIELDS)}


def assert_survivors(before, after, removed_environment, remaining_deleted_owners):
    if not before or before != after or removed_environment in before:
        raise ValueError('Survivor and shared snapshots must be unchanged after scoped removal')
    if 'shared' not in before or len(before) < 2 or remaining_deleted_owners != []:
        raise ValueError('Shared/survivor audit and zero disposable owners required')
    return {'survivors_unchanged': True, 'shared_unchanged': True, 'remaining_deleted_owners': 0}
