#!/usr/bin/env python3
"""Compile the reference stack inputs that need no secret, from the config and the locked chart cache.

    prerequisites/   the eleven prerequisite inputs (build_prerequisite_inputs.py)
    iam-contract.json the non-secret IAM contract (build_reference_iam_contract.py)
    observation/     ingress-nginx, keycloak and rancher inputs, only with --observation-credentials
                     (build_observation_inputs.py)
    external/        the seventeen external-service inputs, only with --external-credentials, the complete document
                     reference_credentials.py writes (build_external_inputs.py)
    mosip/           the sixty-eight MOSIP application inputs, only with --mosip-credentials (build_mosip_inputs.py)
    schema-contracts.json  the database schema contracts, only with --git-cache, the locked source Git cache
                     (build_reference_schema_contracts.py)

The merged credentials document holds the CAPTCHA fields, which come from the workflow's secrets, so the external
inputs are compiled inside the workflow job and not on a workstation. The MOSIP inputs follow. The Rancher cluster id exists
only after the Rancher stage: pass it with --cluster-id then; without it the compilers refuse inputs that name it.
No cloud call, no deployment, and nothing is printed but file names.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import kit_environments as ke

KIT = HERE.parents[1]
MOSIP_INPUTS = 68  # the retained reference MOSIP review binds exactly this many compiled inputs
PREREQUISITES = {'elasticsearch', 'global', 'httpbin', 'inputs', 'istio-addons-logging', 'logging-init', 'mesh',
                 'rancher-logging-crd', 'rancher-logging', 'rancher-monitoring-crd', 'rancher-monitoring'}
OBSERVATION = {'ingress-nginx', 'keycloak', 'rancher'}
EXTERNAL = {'activemq', 'bootstrap', 'clamav', 'istio-addons-iam', 'istio-addons-kafka', 'istio-addons-minio', 'istio-addons-psql',
            'kafka-ui', 'kafka', 'keycloak-init', 'keycloak', 'landing-page', 'minio', 'postgres-credential', 'postgres-init',
            'softhsm-ida', 'softhsm-kernel'}


def compile_inputs(environment, output, cache, lock, cluster_id=None, offline_fixture=False, observation_credentials=None, external_credentials=None, mosip_credentials=None, git_cache=None, config=None):
    output = Path(output)
    output.mkdir(mode=0o700, parents=True)
    configuration = output / 'kit-configuration.json'
    configuration.write_text(json.dumps(ke.reference_kit_configuration(environment, cluster_id, offline_fixture, config), indent=2) + '\n')
    configuration.chmod(0o600)
    steps = [('build_reference_iam_contract.py', ['--lock', str(lock), '--cache', str(cache), '--output', str(output / 'iam-contract.json')]),
             ('build_prerequisite_inputs.py', ['--configuration', str(configuration), '--cache', str(cache), '--lock', str(lock),
                                                '--output', str(output / 'prerequisites')])]
    if observation_credentials:
        steps.append(('build_observation_inputs.py', ['--credentials', str(observation_credentials), '--output', str(output / 'observation')]))
    if external_credentials:
        steps.append(('build_external_inputs.py', ['--configuration', str(configuration), '--credentials', str(external_credentials),
                                                   '--global-input', str(output / 'prerequisites/global.json'), '--cache', str(cache),
                                                   '--lock', str(lock), '--output', str(output / 'external')]))
    if mosip_credentials:
        steps.append(('build_mosip_inputs.py', ['--configuration', str(configuration), '--credentials', str(mosip_credentials),
                                                '--cache', str(cache), '--lock', str(lock), '--output', str(output / 'mosip')]))
    if git_cache:
        steps.append(('build_reference_schema_contracts.py', ['--lock', str(lock), '--git-cache', str(git_cache),
                                                              '--output', str(output / 'schema-contracts.json')]))
    for script, arguments in steps:
        result = subprocess.run([sys.executable, str(HERE / script)] + arguments, capture_output=True, text=True)
        if result.returncode:
            lines = [line for line in result.stderr.strip().splitlines() if line.strip()]
            raise ValueError('%s failed: %s' % (script, lines[-1] if lines else 'no message'))
    written = sorted(path.relative_to(output).as_posix() for path in output.rglob('*') if path.is_file())
    expected = {'kit-configuration.json', 'iam-contract.json'} | {'prerequisites/%s.json' % n for n in PREREQUISITES}
    if observation_credentials:
        expected |= {'observation/%s.json' % n for n in OBSERVATION}
    if external_credentials:
        expected |= {'external/%s.json' % n for n in EXTERNAL}
    if git_cache:
        expected.add('schema-contracts.json')
    mosip = {w for w in written if w.startswith('mosip/')}
    if mosip_credentials:
        if len(mosip) != MOSIP_INPUTS or 'mosip/conf-secrets.json' not in mosip:
            raise ValueError('The MOSIP compiler wrote %d inputs, expected %d including conf-secrets' % (len(mosip), MOSIP_INPUTS))
        expected |= mosip
    if set(written) != expected:
        raise ValueError('The compilers wrote an unexpected file set: ' + ', '.join(sorted(set(written) ^ expected)))
    return written


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--output', type=Path, required=True, help='new directory; refused if it exists')
    parser.add_argument('--cache', type=Path, default=KIT / 'private/upstream-artifacts')
    parser.add_argument('--lock', type=Path, default=KIT / 'upstream-lock.json')
    parser.add_argument('--cluster-id')
    parser.add_argument('--offline-fixture', action='store_true', help='compile with placeholder runtime values for a source-only check')
    parser.add_argument('--observation-credentials', type=Path)
    parser.add_argument('--external-credentials', type=Path, help='the complete document reference_credentials.py writes')
    parser.add_argument('--mosip-credentials', type=Path)
    parser.add_argument('--git-cache', type=Path, help='the locked source Git cache, for the schema contracts')
    args = parser.parse_args()
    print(json.dumps({'files': compile_inputs(args.environment, args.output, args.cache, args.lock, args.cluster_id, args.offline_fixture,
                                              args.observation_credentials, args.external_credentials,
                                              args.mosip_credentials, args.git_cache)}))


if __name__ == '__main__':
    main()
