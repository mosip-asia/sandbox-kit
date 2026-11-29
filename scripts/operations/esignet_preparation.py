"""Prepare protected eSignet candidates through the existing workflow, before plan review.

No Terraform, Kubernetes or provider registration is called here. Every restored
dependency is hash bound. Generated snapshots must be retained and reviewed anew.
"""
import json
from pathlib import Path
import sys

from reference_runtime import read_bound

KIT = Path(__file__).resolve().parents[2]


def preparation_sources():
    paths = {KIT/'scripts/operations/esignet_preparation.py'}
    paths.update(KIT/'scripts/implementation'/name for name in (
        'prepare_esignet_environment.py', 'build_esignet_inputs.py', 'build_mosip_inputs.py',
        'build_kit_values.py', 'collect_upstream_charts.py', 'profile_esignet_inputs.py',
        'profile_mosip_inputs.py', 'profile_selection.py', 'profile_sizes.py',
        'kit_environments.py'))
    paths.update(p for p in (KIT/'terraform/upstream/infra-mosip').rglob('*') if p.is_file())
    return paths


def prepare_candidates(stages, commands, environment):
    if tuple(stages) != ('mosip',):
        raise ValueError('eSignet input preparation requires only the MOSIP stage')
    review = stages['mosip']
    if review.get('approved') is not False or review.get('capacity_apply_allowed') is not False:
        raise ValueError('Input preparation is unapproved and cannot authorize capacity execution')
    if review.get('capability') or any(k in review for k in ('plan_path', 'plan_sha256', 'plan_json_path', 'plan_json_sha256')):
        raise ValueError('Prepare inputs separately from a capability plan or apply review')
    spec = review['esignet_preparation']
    required = {'input_root', 'baseline_tfvars', 'cache'}
    if not required.issubset(spec) or set(spec) - required - {'retained_seed', 'supplied_properties', 'initialization_handoff', 'retained_lock'}:
        raise ValueError('Explicit eSignet preparation paths required')
    bound = {}
    for row in review['bound_files']:
        path = Path(row['path']).absolute()
        if path in bound:
            raise ValueError('Duplicate preparation dependency')
        read_bound(path, row['sha256'], private=row['private'])
        bound[path] = row

    def require(path, private=True):
        path = Path(path).absolute()
        row = bound.get(path)
        if row is None or (private and row['private'] is not True):
            raise ValueError('Preparation dependency absent from the protected input review')
        return read_bound(path, row['sha256'], private=private)

    from esignet_operation import source_records
    for row in source_records(commands.environment):
        require(row['path'], private=False)
    for path in preparation_sources():
        require(path, private=False)
    root = Path(spec['input_root']).absolute()
    for name in ('terraform-configuration.json', 'credentials/external.json', 'credentials/mosip.json', 'credentials/main.json'):
        require(root/name)
    baseline = json.loads(require(spec['baseline_tfvars']))
    if baseline['configuration']['environment_id'] != commands.environment:
        raise ValueError('Preparation environment differs from the workflow review')
    for key in ('retained_seed', 'supplied_properties', 'initialization_handoff', 'retained_lock'):
        if spec.get(key):
            require(spec[key])
    # The compiler reads content-addressed native packages only. Bind the exact
    # baseline/supplement set, including the packages used by MOSIP compilation.
    for lock_path in (KIT/'upstream-lock.json', KIT/'terraform/esignet-lock.json'):
        lock = json.loads(require(lock_path, private=False))
        for row in lock['charts']:
            require(Path(spec['cache'])/row['cache_filename'], private=False)
    sys.path.insert(0, str(KIT/'scripts/implementation'))
    from prepare_esignet_environment import prepare
    return prepare(root, spec['baseline_tfvars'], commands.work/'esignet-inputs', spec['cache'],
                   spec.get('retained_seed'), spec.get('supplied_properties'), spec.get('initialization_handoff'),
                   captcha_environment=environment, retained_lock=spec.get('retained_lock'))
