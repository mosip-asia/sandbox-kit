"""Pure scoped-chain authorization checks, without identity or permission verification.

The caller must obtain and verify the dispatch identity, repository permission,
trusted ref, immutable digests, persisted authorization and current time from
trusted sources. This module performs comparisons only; it does not authenticate
any input, enforce guards, authorize a plan, or create/consume execution records.
Its schema is preliminary and is not wired to any workflow or mutation gate.
"""
import datetime as dt
import re


class AuthorizationError(ValueError):
    pass


STAGES = frozenset({'capacity', 'public-entry', 'hosts', 'observation', 'rancher', 'platform', 'mosip',
                    'verify', 'pause', 'resume', 'teardown', 'audit',
                    'esignet-integration', 'esignet-storage', 'esignet-database', 'esignet-iam',
                    'esignet-bootstrap', 'esignet-partner', 'esignet-services', 'esignet-copies',
                    'esignet-journey', 'vpn-journey'})
ACTIONS = frozenset({'plan', 'deploy', 'cleanup', 'recover', 'inspect', 'verify', 'pause', 'resume',
                     'teardown', 'delete-data', 'interrupted-resume-test', 'audit', 'journey'})
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z')
SHA256 = re.compile(r'[0-9a-f]{64}\Z')
COMMIT = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
NORMAL_RECOVERY_LIMIT = 4        # the normal chain: one initial apply and at most four recovery passes
MAX_RECOVERY_LIMIT = 15          # the ceiling an authorization may carry; only the diagnostic (development) path requests more than the normal four
AUTH_FIELDS = {'id', 'actor', 'repository', 'ref', 'commit', 'config_sha256', 'lock_sha256',
               'environments', 'stages', 'recovery_limit', 'completion_mode', 'issued_at', 'expires_at'}
REQUEST_FIELDS = {'id', 'actor', 'repository', 'ref', 'commit', 'config_sha256', 'lock_sha256',
                  'environments', 'stages', 'recovery_attempt', 'completion_mode'}
CONTEXT_FIELDS = {'actor', 'repository', 'ref', 'permitted'}


def _fail():
    raise AuthorizationError('Invalid or out-of-scope chain authorization')


def _token(value):
    return isinstance(value, str) and TOKEN.fullmatch(value) is not None


def _time(value):
    if not isinstance(value, str) or not value.endswith('Z'):
        _fail()
    try:
        result = dt.datetime.fromisoformat(value[:-1] + '+00:00')
    except ValueError:
        _fail()
    return result


def _strings(values, allowed=None, empty=False):
    if (not isinstance(values, list) or (not empty and not values) or
            any(not _token(v) for v in values) or len(values) != len(set(values)) or
            (allowed is not None and not set(values) <= allowed)):
        _fail()
    return set(values)


def _scope(doc, initial):
    environments = doc['environments']
    if not isinstance(environments, dict) or not environments:
        _fail()
    for name, details in environments.items():
        if (not _token(name) or not isinstance(details, dict) or
                set(details) != {'profile', 'capabilities'} or not _token(details['profile'])):
            _fail()
        _strings(details['capabilities'], empty=True)
    stages = doc['stages']
    if not isinstance(stages, dict) or not stages or not set(stages) <= STAGES:
        _fail()
    for actions in stages.values():
        _strings(actions, ACTIONS)
    # Teardown and data deletion are never generic stage operations. Deleting
    # data additionally requires explicit teardown authorization in that stage.
    for stage, actions in stages.items():
        if stage != 'teardown' and set(actions) & {'teardown', 'delete-data'}:
            _fail()
        if 'delete-data' in actions and 'teardown' not in actions:
            _fail()
    if doc['completion_mode'] not in ('retain', 'rehearsal'):
        _fail()
    actions = {action for values in stages.values() for action in values}
    if doc['completion_mode'] == 'retain' and actions & {'teardown', 'delete-data'}:
        _fail()
    if initial and doc['completion_mode'] == 'rehearsal' and 'teardown' not in actions:
        _fail()


def _common(doc, initial):
    if not _token(doc['id']) or not _token(doc['actor']):
        _fail()
    if (not isinstance(doc['repository'], str) or
            not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', doc['repository']) or
            not isinstance(doc['ref'], str) or not doc['ref'].startswith('refs/heads/') or
            not doc['ref'][11:] or any(c.isspace() for c in doc['ref'])):
        _fail()
    if (not isinstance(doc['commit'], str) or not COMMIT.fullmatch(doc['commit']) or
            not isinstance(doc['config_sha256'], str) or not SHA256.fullmatch(doc['config_sha256'])):
        _fail()
    locks = doc['lock_sha256']
    if (not isinstance(locks, dict) or not locks or any(not _token(k) or not isinstance(v, str) or
            not SHA256.fullmatch(v) for k, v in locks.items())):
        _fail()
    _scope(doc, initial)


def validate(authorization, requested, verified_context, now):
    """Raise AuthorizationError unless a request is within a live immutable scope.

    `verified_context` is supplied by an authenticated, permission-checking caller
    and has actor/repository/ref and permitted=True. `requested` supplies every
    immutable binding and the full requested environment and stage/action subset.
    `recovery_attempt` counts recovery passes already selected for this action:
    0 is the initial attempt and 1 through 4 are recovery passes. The caller
    must verify the count against persistent chain state; it cannot reset it.
    Returns None on success. A pass alone is never permission to mutate resources.
    """
    if (not isinstance(authorization, dict) or set(authorization) != AUTH_FIELDS or
            not isinstance(requested, dict) or set(requested) != REQUEST_FIELDS or
            not isinstance(verified_context, dict) or set(verified_context) != CONTEXT_FIELDS):
        _fail()
    _common(authorization, True)
    _common(requested, False)
    if (verified_context['permitted'] is not True or any(
            verified_context[k] != authorization[k] for k in ('actor', 'repository', 'ref'))):
        _fail()
    immutable = ('id', 'actor', 'repository', 'ref', 'commit', 'config_sha256', 'lock_sha256', 'completion_mode')
    if any(requested[k] != authorization[k] for k in immutable):
        _fail()
    issued, expires = _time(authorization['issued_at']), _time(authorization['expires_at'])
    if not isinstance(now, dt.datetime) or now.tzinfo is None or now.utcoffset() is None:
        _fail()
    if not issued <= now < expires:
        _fail()
    limit, attempt = authorization['recovery_limit'], requested['recovery_attempt']
    if type(limit) is not int or type(attempt) is not int or not 0 <= limit <= MAX_RECOVERY_LIMIT or not 0 <= attempt <= limit:
        _fail()
    for env, details in requested['environments'].items():
        allowed = authorization['environments'].get(env)
        if (not allowed or details['profile'] != allowed['profile'] or
                not set(details['capabilities']) <= set(allowed['capabilities'])):
            _fail()
    for stage, actions in requested['stages'].items():
        if stage not in authorization['stages'] or not set(actions) <= set(authorization['stages'][stage]):
            _fail()
