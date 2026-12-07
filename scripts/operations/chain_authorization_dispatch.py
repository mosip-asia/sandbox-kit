#!/usr/bin/env python3
"""Authenticate one browser start and persist its immutable chain scope."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))

import chain_authorization
import chain_authorization_store
import chain_store_aws_cli
import kit_environments as ke
import orchestrator_actor
from orchestrator_preflight import AwsCliClient, aws_read
import protected_store_verifier


SMOKE_SCOPE = 'public-entry-smoke'
SCOPE_NAMES = {'deploy-and-verify', 'rehearsal-and-teardown', SMOKE_SCOPE}
AUTH_LIFETIME = dt.timedelta(hours=72)
# Development holds only: the setup run asks for a longer hold through KIT_DEV_HOLD_DAYS (2 to 7). The authorization then lives the hold, plus time for the setup to
# reach the hold, plus the reviewed-teardown margin (dev_continuation.CLEANUP_MARGIN). The normal orchestrator never sets the variable and keeps 72 hours.
HOLD_DAYS_MIN, HOLD_DAYS_MAX = 2, 7
SETUP_ALLOWANCE = dt.timedelta(hours=12)
HOLD_CLEANUP_MARGIN = dt.timedelta(hours=24)


class DispatchFailure(ValueError):
    """An authorization dispatch failed without retaining sensitive details."""

    def __init__(self, phase):
        self.phase = phase
        super().__init__('Initial chain authorization failed closed at ' + phase)


def _lock_digests(kit):
    paths = [kit / 'upstream-lock.json', *sorted((kit / 'terraform').rglob('.terraform.lock.hcl'))]
    digests = {}
    for path in paths:
        if not path.is_file() or path.is_symlink():
            raise ValueError('A pinned source lock is unavailable')
        relative = path.relative_to(kit).as_posix()
        name = re.sub(r'[^A-Za-z0-9_-]', '_', relative).strip('_')
        raw = path.read_bytes()
        if not raw or name in digests:
            raise ValueError('Pinned source locks are invalid')
        digests[name] = hashlib.sha256(raw).hexdigest()
    return digests


def temporary_handoff_lineage(kit=None):
    """The temporary handoff-lock compatibility entries the lock carries (`reference_execution_preparation.handoff_lock_lineage`), or [].

    They exist only so a held development environment's stored Rancher handoff survives a fix to a source-pinned file. A normal chain writes its own handoff and must never
    run with them, so the dispatch of a normal reference chain is refused while any are present: removing them is a precondition of the normal proof, not a checklist item."""
    lock = json.loads((Path(kit or KIT) / 'upstream-lock.json').read_bytes())
    prep = lock.get('reference_execution_preparation') if isinstance(lock, dict) else None
    entries = prep.get('handoff_lock_lineage') if isinstance(prep, dict) else None
    if entries in (None, [], {}):
        return []
    return entries if isinstance(entries, list) else [entries]


def recovery_limit(environ=None):
    """The recovery passes an authorization allows: four, unless the diagnostic (development) path asks for more through KIT_DEV_RECOVERY_LIMIT (4 to 15).

    Only the generated development workflows set that variable; the normal orchestrator never does, so a normal chain keeps its four."""
    raw = (environ if environ is not None else os.environ).get('KIT_DEV_RECOVERY_LIMIT', '')
    if raw == '':
        return chain_authorization.NORMAL_RECOVERY_LIMIT
    if not raw.isdigit() or not chain_authorization.NORMAL_RECOVERY_LIMIT <= int(raw) <= chain_authorization.MAX_RECOVERY_LIMIT:
        raise ValueError('Invalid development recovery limit')
    return int(raw)


def hold_days(environ=None):
    """The requested development hold in days (2 to 7), or None when the variable is absent (every normal run)."""
    raw = (environ if environ is not None else os.environ).get('KIT_DEV_HOLD_DAYS', '')
    if raw == '':
        return None
    if not re.fullmatch('[0-9]', raw) or not HOLD_DAYS_MIN <= int(raw) <= HOLD_DAYS_MAX:
        raise ValueError('Invalid development hold days')
    return int(raw)


def authorization_lifetime(environ=None):
    days = hold_days(environ)
    if days is None:
        return AUTH_LIFETIME
    if not (environ if environ is not None else os.environ).get('KIT_DEV_RECOVERY_LIMIT'):
        raise ValueError('A development hold needs the development setup (KIT_DEV_RECOVERY_LIMIT is not set)')
    return dt.timedelta(days=days) + SETUP_ALLOWANCE + HOLD_CLEANUP_MARGIN


def _profile_stages(environment, profile, capabilities=()):
    # Keep the authorization vocabulary aligned with the implemented profile
    # sequence. A request can narrow this map later, but cannot add stages.
    if profile == 'rdi-reference':
        stages = ('capacity', 'hosts', 'observation', 'rancher', 'platform', 'mosip')
    else:
        stages = ('capacity', 'hosts', 'platform', 'mosip')
    # Rancher has no Terraform plan, but the gate still requires a planned attempt before any mutation. Its `plan` is the
    # non-mutating build and retention of the reviewed bundle, so the vocabulary names it and the deploy gate is unchanged.
    planned = {'capacity', 'hosts', 'observation', 'rancher', 'platform', 'mosip'}
    result = {stage: sorted(({'plan', 'deploy', 'recover'} if stage in planned else {'deploy', 'recover'}))
              for stage in stages}
    public_apps = environment.get('public_applications')
    if (profile in ('rdi-reference', 'hackathon') and isinstance(public_apps, list) and len(public_apps) == 2 and
            all(isinstance(app, str) for app in public_apps) and set(public_apps) == {'register-id', 'iam'}):
        result['public-entry'] = ['cleanup', 'deploy', 'plan']
    result['verify'] = ['inspect', 'journey', 'verify']
    result['vpn-journey'] = ['journey']
    if 'esignet' in capabilities:
        for phase in ('integration', 'storage', 'copies', 'database', 'iam', 'bootstrap',
                      'partner', 'services'):
            result['esignet-'+phase] = ['deploy']
        result['esignet-journey'] = ['journey']
    if environment['completion_mode'] == 'rehearsal':
        result.update({'pause': ['plan', 'interrupted-resume-test', 'pause'], 'resume': ['plan', 'resume'],
                       'teardown': ['delete-data', 'plan', 'teardown'], 'audit': ['audit']})
    return result


def _capabilities(env_id, config):
    env = ke.environment(env_id, config)
    enabled = set()
    if env['profile'] != 'rdi-reference':
        import profile_selection
        selection = profile_selection.for_environment(env, profile_selection.load(env['profile']))
        enabled.update(profile_selection.enabled_groups(selection))
        if 'esignet' in profile_selection.kept_names(selection):
            enabled.add('esignet')
    return sorted(enabled)


def build_authorization(*, environment, lifecycle_scope, actor, repository, ref, commit,
                       run_id, config_bytes, lock_digests, profile, capabilities, now,
                       public_applications=()):
    """Build the one-environment scope selected by the browser dispatch."""
    if (lifecycle_scope not in SCOPE_NAMES or not isinstance(run_id, str) or
            not re.fullmatch(r'[0-9]{1,20}', run_id) or not isinstance(now, dt.datetime) or
            now.tzinfo is None or now.utcoffset() is None):
        raise ValueError('Invalid chain dispatch scope')
    if not isinstance(config_bytes, bytes) or not config_bytes or not isinstance(lock_digests, dict):
        raise ValueError('Current configuration and lock digests are required')
    mode = 'rehearsal' if lifecycle_scope == 'rehearsal-and-teardown' else 'retain'
    scope = {'completion_mode': mode, 'public_applications': list(public_applications)}
    stages = _profile_stages(scope, profile, capabilities)
    if lifecycle_scope == SMOKE_SCOPE:
        if 'public-entry' not in stages:
            raise ValueError('Public-entry smoke requires an environment that selected public access')
        stages = {'public-entry': stages['public-entry']}
        capabilities = ()
    authorization = {
        'id': 'chain-' + run_id,
        'actor': actor,
        'repository': repository,
        'ref': ref,
        'commit': commit,
        'config_sha256': hashlib.sha256(config_bytes).hexdigest(),
        'lock_sha256': lock_digests,
        'environments': {environment: {'profile': profile, 'capabilities': sorted(capabilities)}},
        'stages': stages,
        'recovery_limit': recovery_limit(),
        'completion_mode': mode,
        'issued_at': now.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
        'expires_at': (now.astimezone(dt.timezone.utc) + authorization_lifetime()).isoformat(timespec='seconds').replace('+00:00', 'Z'),
    }
    return authorization


def validate_current_scope(authorization, *, environment, lifecycle_scope, actions,
                           run_id, config, config_path=None, now=None):
    """Bind a stored authorization to this exact workflow run and source tree."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if (not isinstance(authorization, dict) or actions.get('repository') != config['github']['repository'] or
            actions.get('ref') != 'refs/heads/' + config['github']['branch'] or
            authorization.get('actor') != actions.get('actor') or
            authorization.get('actor') != actions.get('triggering_actor') or
            authorization.get('id') != 'chain-' + str(run_id) or
            authorization.get('commit') != actions.get('sha')):
        raise ValueError('Stored authorization does not match this workflow run')
    registered = ke.environment(environment, config)
    expected = build_authorization(
        environment=environment, lifecycle_scope=lifecycle_scope,
        actor=authorization.get('actor'), repository=actions['repository'], ref=actions['ref'],
        commit=actions['sha'], run_id=str(run_id),
        config_bytes=Path(config_path or KIT / 'sandbox-kit.config.json').read_bytes(),
        lock_digests=_lock_digests(KIT), profile=registered['profile'],
        capabilities=_capabilities(environment, config), public_applications=registered['public_applications'], now=dt.datetime.fromisoformat(
            authorization['issued_at'].replace('Z', '+00:00')))
    for name in ('id', 'repository', 'ref', 'commit', 'config_sha256', 'lock_sha256',
                 'environments', 'stages', 'recovery_limit', 'completion_mode', 'issued_at', 'expires_at'):
        if authorization.get(name) != expected[name]:
            raise ValueError('Stored authorization scope differs from the dispatch')
    request = {name: authorization[name] for name in chain_authorization.REQUEST_FIELDS
               if name != 'recovery_attempt'}
    request['recovery_attempt'] = 0
    context = {'actor': authorization['actor'], 'repository': actions['repository'],
               'ref': actions['ref'], 'permitted': True}
    chain_authorization.validate(authorization, request, context, now)
    return True


def _context(config, actions, event):
    orchestrator_actor.verify_actor(config, actions, event)
    sender = event['sender']
    return {'actor': sender['login'], 'repository': actions['repository'],
            'ref': actions['ref'], 'permitted': True}


def authorization_store(environment, config, *, s3=None, cloud=None):
    """Return a store whose protection callback performs the independent live audit."""
    scope = ke.operation_scope(environment, config)
    bucket = ke.chain_store_bucket_name(environment, config)
    client = s3 or chain_store_aws_cli.ChainStoreAwsCli(scope['region'])
    encryption = client.get_bucket_encryption(Bucket=bucket, ExpectedBucketOwner=scope['account'])
    rules = encryption['ServerSideEncryptionConfiguration']['Rules']
    if len(rules) != 1:
        raise ValueError('Protected store encryption metadata is unavailable')
    kms_arn = rules[0]['ApplyServerSideEncryptionByDefault']['KMSMasterKeyID']
    names = ke.identifiers(environment, config)

    def regional(*args):
        # A supplied callable already has its region; the default needs it bound.
        return cloud(*args) if cloud else aws_read(*args, region=scope['region'])

    def verify_storage():
        return protected_store_verifier.verify(
            client, AwsCliClient('iam', regional), AwsCliClient('kms', regional), AwsCliClient('sts', regional),
            bucket=bucket, account=scope['account'], role=names['role_name'], environment=environment,
            state_bucket=config['aws']['state_bucket'], shared_base=config['shared_base']['id'],
            region=scope['region'], kms_key_arn=kms_arn)

    return chain_authorization_store.ChainAuthorizationStore(
        client, bucket, scope['account'], kms_arn, environment,
        storage_protection_verifier=verify_storage)


# A profile listed here is refused before any AWS call, because a start for it would apply capacity and then fail at a
# review stage the browser orchestrator cannot build. The reference profile was listed until its hosts, observation, Rancher,
# platform and MOSIP reviews, recovery passes, pause/resume and journeys were wired into the orchestrator (job graph, reference
# review runner and hosts review builder, exercised by the graph simulation). Add a profile here again if one is ever not wired.
BROWSER_FLOW_UNSUPPORTED = {}


def persist(environment, lifecycle_scope, *, config_path=None, environment_vars=None, now=None):
    """Authenticate the dispatch and persist a versioned authorization record."""
    env = os.environ if environment_vars is None else environment_vars
    config_path = Path(config_path or KIT / 'sandbox-kit.config.json')
    phase = 'configuration'
    try:
        config = ke.load(config_path)
        if ke.check(config, only_environment=environment) or environment not in config.get('environments', {}):
            raise ValueError('Invalid registered environment')
        if env.get('GITHUB_REPOSITORY') != config['github']['repository']:
            raise ValueError('Unregistered repository')
        phase = 'dispatch_event'
        event = json.loads(Path(env['GITHUB_EVENT_PATH']).read_text())
        actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'),
                   'event_name': env.get('GITHUB_EVENT_NAME'), 'actor': env.get('GITHUB_ACTOR'),
                   'actor_id': env.get('GITHUB_ACTOR_ID'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
        phase = 'dispatch_identity'
        context = _context(config, actions, event)
        phase = 'authorization_scope'
        registered = ke.environment(environment, config)
        if registered['profile'] in BROWSER_FLOW_UNSUPPORTED:
            phase = 'profile_not_supported_by_browser_flow'
            raise ValueError(BROWSER_FLOW_UNSUPPORTED[registered['profile']])
        if registered['profile'] == 'rdi-reference' and not env.get('KIT_DEV_RECOVERY_LIMIT') and temporary_handoff_lineage():
            phase = 'temporary_handoff_lineage_present'     # only the development continuation (it sets KIT_DEV_RECOVERY_LIMIT) may run with the compatibility entry
            raise ValueError(phase)
        authorization = build_authorization(
            environment=environment, lifecycle_scope=lifecycle_scope,
            actor=context['actor'], repository=context['repository'], ref=context['ref'],
            commit=env.get('GITHUB_SHA'), run_id=env.get('GITHUB_RUN_ID'),
            config_bytes=config_path.read_bytes(), lock_digests=_lock_digests(KIT),
            profile=registered['profile'], capabilities=_capabilities(environment, config),
            public_applications=registered['public_applications'],
            now=now or dt.datetime.now(dt.timezone.utc))
        request = {name: authorization[name] for name in chain_authorization.REQUEST_FIELDS
                   if name != 'recovery_attempt'}
        request['recovery_attempt'] = 0
        chain_authorization.validate(authorization, request, context, now or dt.datetime.now(dt.timezone.utc))
        phase = 'protected_store_setup'
        store = authorization_store(environment, config)
        phase = 'authorization_write'
        try:
            store.create(authorization, context, now or dt.datetime.now(dt.timezone.utc))
        except Exception:
            phase = getattr(store, 'phase', phase)
            code = getattr(sys.exc_info()[1], 'code', None)
            if isinstance(code, str) and re.fullmatch(r'[A-Za-z0-9]{1,40}', code):
                phase += '_' + code
            raise
        return {'authorization_id': authorization['id'], 'environment': environment,
                'profile': registered['profile'], 'completion_mode': authorization['completion_mode'],
                'capabilities': authorization['environments'][environment]['capabilities'],
                'stages': authorization['stages'], 'expires_at': authorization['expires_at']}
    except DispatchFailure:
        raise
    except Exception:
        raise DispatchFailure(phase) from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--lifecycle-scope', required=True, choices=sorted(SCOPE_NAMES))
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        result = persist(args.environment, args.lifecycle_scope)
        print(json.dumps(result, sort_keys=True))
        output = os.environ.get('GITHUB_OUTPUT')
        if output:
            with open(output, 'a', encoding='utf-8') as stream:
                stream.write('authorization_id=' + result['authorization_id'] + '\n')
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if summary:
            rows = ['| Stage | Allowed actions |', '| --- | --- |']
            rows.extend('| ' + stage + ' | ' + ', '.join(actions) + ' |'
                        for stage, actions in sorted(result['stages'].items()))
            with open(summary, 'a', encoding='utf-8') as stream:
                stream.write('## Initial chain authorization\n\n'
                             '| Field | Value |\n| --- | --- |\n'
                             '| Authorization | ' + result['authorization_id'] + ' |\n'
                             '| Environment | ' + result['environment'] + ' |\n'
                             '| Profile | ' + result['profile'] + ' |\n'
                             '| Capabilities | ' + (', '.join(result['capabilities']) or 'none') + ' |\n'
                             '| Completion mode | ' + result['completion_mode'] + ' |\n'
                             '| Expires | ' + result['expires_at'] + ' |\n\n'
                             + '\n'.join(rows) + '\n')
    except DispatchFailure as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
