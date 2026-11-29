"""Functional acceptance record: `runtime_accepted` is true only while passing journeys describe the live state.

Workload verification is a separate row and never sets this. A record binds the deployment generation, commit,
enabled capabilities, the journeys that ran (every step named) and the chain state sequence at completion.
Any later change to the chain (apply, recovery, resume, capability change) moves the sequence, so the record
stops describing the environment and reads as not accepted until the journeys run again.
"""
import re

TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z')
SHA = re.compile(r'[0-9a-f]{40}\Z')
FIELDS = {'schema', 'environment', 'deployment_generation', 'commit', 'capabilities', 'journeys',
          'chain_sequence', 'evidence_prefix', 'runtime_accepted'}


def required_journeys(profile, capabilities):
    """The acceptance matrix: OTP everywhere, plus the eSignet login where that capability is on."""
    if profile not in ('hackathon', 'rdi-reference'):
        raise ValueError('Unknown profile')
    journeys = {'otp'}
    if 'esignet' in capabilities:
        if profile != 'hackathon':
            raise ValueError('eSignet acceptance is defined for the hackathon profile only')
        journeys.add('esignet_login')
    return journeys


def _journey_passed(result):
    steps = result.get('steps') if isinstance(result, dict) else None
    return (isinstance(steps, list) and bool(steps) and all(
        isinstance(s, dict) and isinstance(s.get('name'), str) and s['name'] and s.get('passed') is True
        for s in steps))


def record(environment, profile, generation, commit, capabilities, journeys, chain_sequence, evidence_prefix):
    """Build the acceptance record. It is accepted only if every required journey ran and every step passed."""
    if not all(isinstance(v, str) and TOKEN.fullmatch(v) for v in (environment, generation)) or not SHA.fullmatch(commit or ''):
        raise ValueError('Invalid acceptance identity')
    if type(chain_sequence) is not int or chain_sequence < 0 or not isinstance(evidence_prefix, str) or not evidence_prefix:
        raise ValueError('Invalid acceptance binding')
    required = required_journeys(profile, capabilities)
    ran = journeys if isinstance(journeys, dict) else {}
    accepted = set(ran) >= required and all(_journey_passed(ran[name]) for name in required)
    return {'schema': 1, 'environment': environment, 'deployment_generation': generation, 'commit': commit,
            'capabilities': sorted(capabilities), 'journeys': {k: ran[k] for k in sorted(ran)},
            'chain_sequence': chain_sequence, 'evidence_prefix': evidence_prefix, 'runtime_accepted': accepted}


def is_accepted(rec, *, state, commit, capabilities, profile):
    """True only if the record is a passing one that still describes the current chain state."""
    if not isinstance(rec, dict) or set(rec) != FIELDS or rec['schema'] != 1:
        return False
    required = required_journeys(profile, capabilities)
    return (rec['runtime_accepted'] is True and set(rec['journeys']) >= required and
            all(_journey_passed(rec['journeys'][name]) for name in required) and
            rec['environment'] == state.get('environment') and
            rec['deployment_generation'] == state.get('deployment_generation') and
            rec['commit'] == commit == state.get('revision') and
            rec['capabilities'] == sorted(capabilities) and
            rec['chain_sequence'] == state.get('sequence'))
