#!/usr/bin/env python3
"""Build and retain a reference-profile stage review (observation, Rancher, platform or MOSIP) on a runner.

The unattended counterpart of `reference_chain_builders.Builders`. The operator-held "approved private inputs" tree is
rebuilt in a temporary 0700 directory from the stores instead: the generation's retained credentials and SAML pair, the
environment's SSH key and the two TLS pairs, the CAPTCHA pair from protected runner secrets, and the source-bound
masterdata contract from the cache. The existing builders then produce the review, so the reviewed shape cannot drift
from the one the reference stages already deploy. The review is bound to the live clusters with the same
`cluster_handoff` recipe, sealed as one archive and retained under SSE-KMS; only digests are printed.

This module is a library for the orchestrator's reference jobs. It does not start, plan or apply anything.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

import artifact_cache
import chain_authorization_dispatch as dispatch
import chain_gate
import chain_secret_store
import chain_stage_output
import hosts_review_runner
import kit_environments as ke

STAGES = ('observation', 'rancher', 'platform', 'mosip')
RUN_BASE = {'hosts': 1000, 'capacity': 2000, 'rancher': 3000, 'platform': 4000}   # the recipe names runs by number
WHICH = {'hosts': ('hosts', 'deploy'), 'capacity': ('capacity', 'deploy'),
         'rancher': ('rancher', 'deploy'), 'platform': ('platform', 'deploy')}
# What each stage's handoff binds, in the documented order (see reference_chain.handoff_detail).
BINDS = {'observation': ('hosts', 'capacity'), 'rancher': ('hosts', 'capacity'),
         'platform': ('hosts', 'capacity', 'rancher'), 'mosip': ('hosts', 'capacity', 'rancher', 'platform')}
CAPTCHA_ENV = ('MOSIP_CAPTCHA_SITE_KEY', 'MOSIP_CAPTCHA_SECRET_KEY')


class ReferenceReviewFailure(Exception):
    """Carries only a fixed phase label."""


def captcha_from_environment(env=None, enabled=True):
    """The MOSIP CAPTCHA pair for the environment's declared state. On: from protected runner secrets, and a missing value is refused by
    name, never invented. Off: ('', ''), a stated absence: a real key in the environment is never carried into an environment that
    declares CAPTCHA off, and nothing is substituted for it."""
    if not enabled:
        return '', ''
    env = os.environ if env is None else env
    missing = [name for name in CAPTCHA_ENV if not env.get(name)]
    if missing:
        raise ValueError('Missing protected runner secret: ' + ', '.join(missing))
    return env[CAPTCHA_ENV[0]], env[CAPTCHA_ENV[1]]


def admin_identity(domain):
    """The three non-secret fields of the Observation Keycloak admin identity the Rancher SAML integration binds.

    The generated credential bundle holds only the password (`main_generated`); the operator-era retained `credentials/main.json` also
    carried the user, an email and a first name. Run 45022491090 failed at `ranch_apply` with "Explicit retained admin identity required"
    because the chain wrote the one-field file. The user is the Keycloak admin the operator-era identity used; the email is an address in
    the environment's own domain (it only has to contain `@`: nothing is ever sent to it), so no person's address is needed in a fork."""
    return {'keycloak_admin_user': 'admin', 'admin_firstname': 'admin', 'admin_email': 'admin@' + domain}


def input_files(bundle, saml, captcha, ssh_key, tls, masterdata_contract, identity):
    """The approved-private-inputs tree (name -> bytes), exactly the names `reference_chain_builders.REQUIRED` lists."""
    import copy
    def encode(document):
        return (json.dumps(document, sort_keys=True, indent=2) + '\n').encode()
    files = {
        'credentials/observation.json': encode(bundle['observation']),
        'credentials/main.json': encode({**identity, 'keycloak_admin_password': bundle['main_generated']['keycloak_admin_password']}),
        'credentials/rancher-runtime.json': encode(bundle['rancher_runtime']),
        'credentials/mosip.json': encode(bundle['mosip']),
        'rancher/saml-signing.key': saml['private_key'].encode(),
        'rancher/saml-signing.crt': saml['certificate'].encode(),
        'ssh/id_ed25519': ssh_key,
        'masterdata-contract.json': masterdata_contract,
    }
    files.update(tls)
    if captcha is not None:   # only the platform and MOSIP stages read the external credentials
        external = copy.deepcopy(bundle['external_generated'])
        external['bootstrap']['s3_pretext_value'] = ''
        site, secret = captcha
        from build_external_bootstrap import CAPTCHA_KEYS
        external['bootstrap']['captcha'] = {key: (site if key.endswith('site-key') else secret) for key in CAPTCHA_KEYS}
        files['credentials/external.json'] = encode(external)
    return files


def materialize(root, files):
    """Write the tree with owner-only modes; never overwrites."""
    root = Path(root)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, raw in files.items():
        target = root / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(raw)
    return root


class _State:
    """The one field the existing builders read from a chain-state file."""

    def __init__(self, revision):
        self.data = {'revision': revision}


def _fetcher(environment, chain_id, store, attempts):
    """`fetch_for(run id)` for the recipe: run ids are RUN_BASE + the retained attempt of that stage."""
    def fetch_for(run_id):
        run_id = int(run_id)
        for name, base in RUN_BASE.items():
            if name in attempts and run_id == base + attempts[name]:
                stage, action = WHICH[name]

                def fetch(file_name, target, stage=stage, action=action, attempt=attempts[name]):
                    Path(target).write_bytes(chain_stage_output.read(environment, chain_id, stage, action, attempt,
                                                                      file_name, store=store))
                    Path(target).chmod(0o600)
                return fetch
        raise ValueError('The handoff names a run this chain did not retain')
    return fetch_for


def build(environment, chain_id, stage, attempts, bundle_sha256, *, actions, masterdata_contract=None,
          now=None, config=None, store=None, state_factory=None, ownership=None, secret_factory=None,
          captcha=None, tls_reader=None, saml_reader=None, cache_fn=None, git_fn=None, builders_factory=None,
          handoff_fn=None, retainer=None, workdir=None, lock=None, object_time=None, bundle_validator=None,
          recover=False, record_fetcher=None, continuation=None, record_timer=None):
    """Build one stage review. `attempts` maps hosts, capacity (and rancher, platform for the later stages) to the
    retained attempt numbers of their deploys. Returns the digests the plan job needs."""
    phase = 'gate'
    try:
        if stage not in STAGES:
            raise ValueError('Not a reference stage')
        missing = [name for name in BINDS[stage] if type(attempts.get(name)) is not int]
        if missing:
            raise ValueError('The stage needs the retained attempts of: ' + ', '.join(missing))
        if recover and stage not in ('mosip', 'platform'):
            raise ValueError('Only the MOSIP stage has recovery passes, and the platform stage its completion recovery')
        if stage == 'mosip' and not masterdata_contract:
            raise ValueError('The source-bound masterdata contract is required')
        now = now or dt.datetime.now(dt.timezone.utc)
        config = config or ke.load()
        if ke.environment(environment, config)['profile'] != 'rdi-reference':
            raise ValueError('The reference reviews are for the reference profile only')
        store = store or dispatch.authorization_store(environment, config)
        continuation = continuation or chain_gate.continuation_from_environment(store, environment)
        if recover and stage == 'platform' and continuation is None:
            raise ValueError('The platform completion recovery is for a development continuation only')
        gate = chain_gate.authorize(environment, chain_id, stage, 'plan', actions=actions, now=now, config=config,
                                    store=store, state_factory=state_factory, ownership=ownership, continuation=continuation)
        attempt = gate['attempt']
        phase = 'inputs'
        verifier = {'storage_protection_verifier': store.storage_protection_verifier}
        secrets = (secret_factory or chain_secret_store.ChainSecretStore)(
            store.client, store.bucket, store.account_id, store.kms_key_arn, environment,
            gate['deployment_generation'], **verifier)
        lock = lock or json.loads((KIT / 'upstream-lock.json').read_bytes())
        with tempfile.TemporaryDirectory(prefix='reference-review-', dir=workdir) as directory:
            os.chmod(directory, 0o700)
            root = Path(directory)
            cache = root / 'cache'
            (cache_fn or _fill_cache)(store, environment, lock, cache)
            import runner_credentials
            bundle = (bundle_validator or runner_credentials._validate_bundle)(
                json.loads(secrets.read('runner-inputs')[0]), lock, cache)
            saml = (saml_reader or (lambda: json.loads(secrets.read('saml-signing')[0])))()
            tls = (tls_reader or (lambda: hosts_review_runner.reference_tls(store, environment)))()
            ssh_key = secrets.read('ssh-private-key')[0]
            pair = (captcha if captcha is not None else captcha_from_environment(enabled=ke.environment(environment, config)['mosip_captcha'])) if stage in ('platform', 'mosip') else None
            files = input_files(bundle, saml, pair, ssh_key, tls, masterdata_contract or b'{}',
                                admin_identity(ke.environment(environment, config)['domain']))
            inputs = materialize(root / 'inputs', files)
            work = root / 'work'
            work.mkdir(mode=0o700)
            git = (git_fn or _stage_git)(root / 'git') if stage in ('platform', 'mosip') else None
            phase = 'review'
            import reference_chain_builders as rcb
            absent = [n for s in (('platform', 'observation') if stage == 'mosip' else ()) + (stage,)
                      for n in rcb.missing_inputs(s, inputs)]
            if absent:
                raise ValueError('Missing reference inputs: ' + ', '.join(sorted(set(absent))))
            builders = (builders_factory or _builders)(environment, config, inputs, cache, work, actions['sha'], now, git)
            if stage == 'mosip':
                builders.build_platform(work / 'platform-prerequisite')   # compiles the external inputs the workload contract needs
                builders.build_observation(work / 'observation-prerequisite')
            directory_for_review = work / stage
            getattr(builders, 'build_' + stage)(directory_for_review)
            phase = 'kubectl'
            builders.place_kubectl(directory_for_review)       # cluster_handoff verifies and runs the pinned kubectl from this directory
            phase = 'handoff'
            review = json.loads((directory_for_review / 'stage.json').read_bytes())
            import review_preparation
            detail = 'x'.join(str(RUN_BASE[name] + attempts[name]) for name in BINDS[stage])
            rebound = (handoff_fn or review_preparation.cluster_handoff)(
                review, directory_for_review, detail, _fetcher(environment, chain_id, store, attempts),
                review_preparation.live_cluster_uid,
                object_time=object_time or (lambda run, name: chain_stage_output.modified(
                    environment, chain_id, 'platform', 'deploy', attempts['platform'], name, store=store)),
                now=now)
            if recover:
                # A recovery pass resumes the interrupted first initialization: it binds that record (it must still be
                # `started`) and sets the completion flag, exactly as the operator chain's `mosip-complete` recipe does.
                phase = 'recovery_binding'
                fetch = record_fetcher or _state_record_fetcher(config['aws']['state_bucket'])
                rebound = review_preparation.started_recover(rebound, directory_for_review, fetch, name=stage,
                                                             record_time=record_timer or _state_record_timer(config['aws']['state_bucket']))
                rebound['kit_revision'] = actions['sha']
                phase = 'handoff'
            raw = (json.dumps(rebound, indent=2) + '\n').encode()
            (directory_for_review / 'stage.json').write_bytes(raw)
            sealed = hosts_review_runner.archive(directory_for_review)
            phase = 'retain'
            out = root / 'out'
            out.mkdir(mode=0o700)
            (out / 'bundle.tar').write_bytes(sealed)
            (out / 'stage.json').write_bytes(raw)
            (retainer or chain_stage_output.retain)(environment, chain_id, stage, 'plan', attempt, out,
                                                     ['bundle.tar', 'stage.json'], store=store)
        return {'chain_id': chain_id, 'stage': stage, 'attempt': attempt, 'review_sha256': hashlib.sha256(raw).hexdigest(),
                'bundle_sha256': hashlib.sha256(sealed).hexdigest(),
                'review_issued_at': now.astimezone(dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}
    except chain_gate.GateRefused:
        raise ReferenceReviewFailure('gate') from None
    except Exception as exc:
        failure = ReferenceReviewFailure(phase)
        failure.detail = type(exc).__name__ + ': ' + str(exc)[:200].replace(chr(10), ' ')
        raise failure from None


def _fill_cache(store, environment, lock, cache):
    """Charts, the NFS CSI storage chart, the reference-only wheels and observation charts, and the locked Helm archive, each digest re-verified."""
    artifact_cache.materialize_charts(store.client, store.bucket, store.account_id, environment, lock, cache)
    artifact_cache.materialize_reference_extras(store.client, store.bucket, store.account_id, environment, cache)
    artifact_cache.materialize_foundation_charts(store.client, store.bucket, store.account_id, environment, lock, cache)
    args = {'Bucket': store.bucket, 'ExpectedBucketOwner': store.account_id}
    helm = next((row for row in lock['foundation_artifacts']
                 if row.get('name') == 'helm' and row.get('platform') == 'linux-amd64'), None)
    if helm is None:
        raise ValueError('The lock has no Linux Helm binary')
    raw = artifact_cache._read(store.client, args, artifact_cache.object_key(environment, helm['sha256']))
    if hashlib.sha256(raw).hexdigest() != helm['sha256']:
        raise ValueError('The cached Helm archive differs from its locked digest')
    (Path(cache) / helm['cache_filename']).write_bytes(raw)


def _state_record_timer(bucket):
    """When one object of the state bucket was last written (its LastModified, UTC), with the runner's own role (read-only)."""
    import subprocess

    def timer(key):
        result = subprocess.run(['aws', 's3api', 'head-object', '--bucket', bucket, '--key', key, '--output', 'json'], capture_output=True, timeout=300)
        if result.returncode:
            raise ValueError('The interrupted initialization record time could not be read')
        return chain_stage_output.object_time(json.loads(result.stdout)['LastModified'])
    return timer


def _state_record_fetcher(bucket):
    """Read one object of the state bucket to a private file with the runner's own role (read-only)."""
    import subprocess

    def fetch(key, target):
        result = subprocess.run(['aws', 's3', 'cp', 's3://%s/%s' % (bucket, key), str(target), '--only-show-errors'],
                                capture_output=True, timeout=900)
        if result.returncode:
            raise ValueError('The interrupted initialization record could not be read')
        Path(target).chmod(0o600)
    return fetch


def _stage_git(destination):
    """The locked source Git cache the schema contracts are derived from, fetched on the runner by its pinned revisions."""
    from prepare_reference_masterdata_sources import prepare
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    cache = (destination / 'git-cache').absolute()
    prepare(KIT / 'upstream-lock.json', cache, destination / 'source', acquire=True)
    # The platform compile derives the schema contracts of every locked database; `prepare` fetched only the two the masterdata loader needs.
    import reference_schema_sources
    reference_schema_sources.acquire(json.loads((KIT / 'upstream-lock.json').read_bytes()), cache)
    return destination / 'git-cache'


def _builders(environment, config, inputs, cache, work, revision, now, git_cache):
    import reference_chain_builders as rcb

    class Retaining(rcb.Builders):
        allow_download = False          # the pinned kubectl comes from the prepared cache; never from the network

        def git_cache(self):
            if git_cache is None:
                raise ValueError('The locked source Git cache is required for the schema contracts')
            return Path(git_cache)

    builders = Retaining(environment, KIT, config, inputs, Path(os.devnull), [cache], work, None, _State(revision),
                         upload=lambda directory, sha: None)
    builders.now = now
    return builders


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--stage', required=True, choices=STAGES)
    parser.add_argument('--bundle-sha256', required=True, help='the capacity review bundle the chain deployed from')
    for name in ('hosts', 'capacity', 'rancher', 'platform'):
        parser.add_argument('--%s-attempt' % name, type=int)
    parser.add_argument('--recover', action='store_true', help='a MOSIP recovery pass: bind the interrupted initialization record')
    parser.add_argument('--masterdata-cache-key')
    parser.add_argument('--masterdata-contract-sha256')
    args = parser.parse_args(argv)
    os.umask(0o077)
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    attempts = {name: getattr(args, name + '_attempt') for name in ('hosts', 'capacity', 'rancher', 'platform')
                if getattr(args, name + '_attempt') is not None}
    contract = None
    try:
        if args.stage == 'mosip':
            contract = _read_masterdata_contract(args.environment, args.masterdata_cache_key, args.masterdata_contract_sha256)
        result = build(args.environment, args.chain_id, args.stage, attempts, args.bundle_sha256, actions=actions,
                       masterdata_contract=contract, recover=args.recover)
    except ReferenceReviewFailure as failure:
        parser.error('Reference %s review failed closed at %s (%s)' % (args.stage, failure, getattr(failure, 'detail', '')))
    except ValueError as error:
        parser.error('Reference %s review failed closed at inputs (%s)' % (args.stage, str(error)[:200]))
    print(json.dumps(result, sort_keys=True))
    if env.get('GITHUB_OUTPUT'):
        with open(env['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
            for key in ('review_sha256', 'bundle_sha256', 'review_issued_at', 'attempt'):
                stream.write('%s=%s\n' % (key, result[key]))


def _read_masterdata_contract(environment, cache_key, contract_sha256, store=None):
    """The source-bound masterdata contract from the cache, exactly as the selection MOSIP review reads it."""
    import re
    if not (isinstance(cache_key, str) and re.fullmatch(r'[0-9a-f]{64}', cache_key) and
            isinstance(contract_sha256, str) and re.fullmatch(r'[0-9a-f]{64}', contract_sha256)):
        raise ValueError('The source-bound masterdata contract identity is required')
    store = store or dispatch.authorization_store(environment, ke.load())
    prefix = 'environments/%s/cache/masterdata-contract/v1/%s/' % (environment, cache_key)

    def read(name):
        body = store.client.get_object(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Key=prefix + name)['Body']
        try:
            return body.read()
        finally:
            if hasattr(body, 'close'):
                body.close()
    record, contract = json.loads(read('binding.json')), read('contract.json')
    if (record.get('schema_version') != 1 or record.get('cache_key') != cache_key or
            record.get('contract_sha256') != contract_sha256 or hashlib.sha256(contract).hexdigest() != contract_sha256):
        raise ValueError('The source-bound masterdata cache record differs')
    return contract


if __name__ == '__main__':
    main()
