"""Guarded saved-plan controller with a runner-independent immutable journal.

This is an execution engine for independently prepared owners, not permission to
create infrastructure. Unsupported/destructive owners require their own concrete
freshness and semantic adapters. No callback can mark a step accepted. Importing
this module performs no commands, and runtime acceptance always remains false.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re

from reference_bootstrap import ReceiptPublisher, initializer_changes, run_schema_bootstrap, run_semantic_bootstrap
from reference_checkpoint_store import CheckpointStore
from reference_checkpoints import _guard, _private_directory, _sync_directory
from reference_initialization import _verify
from reference_postgres import SchemaSetCollector
from reference_masterdata import MasterdataCollector
from reference_identity import IdentityCollector
from reference_runtime import Commands, SavedPlan, read_bound, decode_json

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

KIT = Path(__file__).resolve().parents[2]
SOURCE_FILES = {
    'scripts/operations/' + name + '.py' for name in (
        'reference_controller', 'reference_runtime', 'destroy_guard', 'reference_bootstrap',
        'reference_checkpoints', 'reference_checkpoint_store', 'reference_initialization',
        'reference_postgres', 'reference_release', 'reference_collectors', 'reference_inputs',
        'reference_masterdata', 'reference_identity', 'reference_iam', 'rancher_http')
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def validate_source_review(review):
    """Validate approval/source bindings before loading third-party consumers."""
    fields = {'schema_version', 'approved', 'authorization_id', 'capacity_apply_allowed', 'binding',
              'expires_at', 'cleanup_reserve_seconds', 'source_files', 'lock', 'owners', 'disposal_sha256', 'checkpoint_store_sha256'}
    if not isinstance(review, dict) or set(review) != fields or review['schema_version'] != 1 or review['approved'] is not True or not isinstance(review['authorization_id'], str) or not review['authorization_id'].strip() or review['capacity_apply_allowed'] is not False:
        raise ValueError('Explicit independent controller review with the capacity hold required')
    _guard(review['binding'])
    files = review['source_files']
    if not isinstance(files, dict) or not SOURCE_FILES.issubset(files) or sha(canonical(files)) != review['binding']['source_sha256']:
        raise ValueError('Complete reviewed controller implementation binding required')
    for name, digest in files.items():
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('Source inventory escaped the Kit root')
        read_bound(KIT / name, digest, private=False)
    lock = review['lock']
    if set(lock) != {'path', 'sha256'} or lock['sha256'] != review['binding']['lock_sha256']:
        raise ValueError('Controller lock differs from source/run binding')
    read_bound(lock['path'], lock['sha256'], private=False)


class ReconciliationRequired(RuntimeError):
    """An interrupted or already disposed run must never be replayed implicitly."""


class ControllerAndCleanupError(RuntimeError):
    def __init__(self, primary, cleanup):
        super().__init__('Controller and cleanup failed; inspect protected diagnostics')
        self.exceptions = (primary, cleanup)


class OperationJournal:
    """Restore complete versioned history, not a runner-local latest pointer."""
    def __init__(self, store, work, binding, review_sha256, owner_names):
        if type(store) is not CheckpointStore:
            raise ValueError('Concrete encrypted immutable checkpoint transport required')
        _guard(binding)
        if (store.review['environment'], store.review['operation_id']) != (binding['environment'], binding['operation_id']):
            raise ValueError('Journal storage differs from reviewed operation')
        self.store, self.work = store, _private_directory(work)
        self.binding, self.review_sha = dict(binding), review_sha256
        if not re.fullmatch('[0-9a-f]{64}', review_sha256) or not owner_names or len(set(owner_names)) != len(owner_names):
            raise ValueError('Independent complete owner/run review required')
        self.owner_names = set(owner_names)
        self.records, self.state = [], None

    def _validate(self, state):
        if not isinstance(state, dict) or set(state) != {'owners', 'cleanup'} or not isinstance(state['owners'], dict) or set(state['owners']) != self.owner_names:
            raise ValueError('Journal owner inventory differs from independent review')
        if state['cleanup'] not in ('pending', 'started', 'applied', 'failed'):
            raise ValueError('Unknown cleanup state')
        for row in state['owners'].values():
            if not isinstance(row, dict) or row.get('status') not in ('pending', 'started', 'verified'):
                raise ValueError('Unknown owner checkpoint state')
            keys = {'status', 'report_sha256', 'report_reference', 'checkpoint'} if row['status'] == 'verified' else {'status'}
            if set(row) != keys or (row['status'] == 'verified' and not re.fullmatch('[0-9a-f]{64}', row['report_sha256'])):
                raise ValueError('Incomplete or unexpected owner checkpoint')
            if row['status'] == 'verified':
                reference = row['report_reference']
                if not isinstance(reference, dict) or set(reference) != {'sha256', 'reference'} or reference['sha256'] != row['report_sha256'] or not isinstance(reference['reference'], str):
                    raise ValueError('Verified owner requires its exact retained report version')
        if sum(row['status'] == 'started' for row in state['owners'].values()) > 1:
            raise ValueError('Only one owner may have an unresolved mutation')
        if self.state is None and (any(row['status'] == 'verified' for row in state['owners'].values()) or state['cleanup'] not in ('pending', 'started')):
            raise ValueError('Journal cannot begin with already-completed operations')
        if self.state is not None:
            ranks = {'pending': 0, 'started': 1, 'verified': 2}
            for name, before in self.state['owners'].items():
                after = state['owners'][name]
                if ranks[after['status']] not in (ranks[before['status']], ranks[before['status']] + 1) or (before['status'] == 'verified' and before != after):
                    raise ValueError('Journal regresses or changes a verified receipt')
            allowed = {'pending': {'pending', 'started'}, 'started': {'started', 'applied', 'failed'},
                       'applied': {'applied'}, 'failed': {'failed'}}
            if state['cleanup'] not in allowed[self.state['cleanup']]:
                raise ValueError('Cleanup checkpoint regresses or is replayed')
            if self.state['cleanup'] != 'pending' and self.state['owners'] != state['owners']:
                raise ValueError('Deployment cannot advance after disposal has started')

    def load(self):
        if self.records or self.state is not None:
            raise ValueError('Load a journal only into a fresh controller instance')
        records = self.store.journal_records()
        for number, reference in enumerate(records, 1):
            destination = self.work / ('restore-' + str(number) + '.json')
            self.store.download(reference, destination, _journal_key=reference['key'])
            value = decode_json(read_bound(destination, reference['sha256']))
            fields = {'schema_version', 'binding', 'review_sha256', 'sequence', 'previous_sha256', 'state'}
            previous = records[number - 2]['sha256'] if number > 1 else None
            if not isinstance(value, dict) or set(value) != fields or value['schema_version'] != 1 or value['binding'] != self.binding or value['review_sha256'] != self.review_sha or value['sequence'] != number or value['previous_sha256'] != previous:
                raise ValueError('Journal history differs from reviewed source/run chain')
            self._validate(value['state'])
            self.state = value['state']
        self.records = records
        return json.loads(canonical(self.state)) if self.state is not None else None

    def append(self, state):
        _guard(self.binding)
        self._validate(state)
        value = {'schema_version': 1, 'binding': self.binding, 'review_sha256': self.review_sha,
                 'sequence': len(self.records) + 1,
                 'previous_sha256': self.records[-1]['sha256'] if self.records else None, 'state': state}
        raw = canonical(value)
        path = self.work / ('write-' + str(value['sequence']) + '.json')
        with open(path, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        _sync_directory(self.work)
        reference = self.store.append_journal(path, sha(raw), self.records)
        self.records.append(reference)
        self.state = json.loads(raw)['state']
        return reference


class PlanOwner:
    """Actual saved Terraform plan followed by an independently bound collector."""
    kind = 'saved-plan'

    def __init__(self, saved_plan, collector):
        from reference_release import ReleaseCollector
        if type(saved_plan) is not SavedPlan or type(collector) not in (SchemaSetCollector, ReleaseCollector, MasterdataCollector, IdentityCollector):
            raise ValueError('Concrete saved plan and supported semantic collector required')
        self.plan, self.collector = saved_plan, collector

    @property
    def version(self):
        return self.collector.version

    @property
    def identity(self):
        return {'kind': self.kind, 'terraform_root': str(self.plan.root.absolute()),
                'plan_review': self.plan.review, 'collector': self.collector.controller_binding()}

    def preflight(self):
        self.plan.verify()
        if self.plan.review.get('disposal', False):
            raise ValueError('A deployment owner cannot be a disposal plan')
        self.collector.preflight()
        bound = {(str(Path(row['path']).absolute()), row['sha256']) for row in self.plan.review['bound_files']}
        if not set(self.collector.controller_binding()['bound_files']).issubset(bound):
            raise ValueError('Saved plan does not bind its independent collector inputs')
        plan = json.loads(read_bound(self.plan.review['plan_json_path'], self.plan.review['plan_json_sha256']))
        if any(actions != ['no-op'] for actions in initializer_changes(plan).values()):
            raise ValueError('Destructive bootstrap requires its concrete freshness owner')

    def execute(self, phase):
        self.preflight()
        self.plan.apply(phase)
        return self.collector.verify(), None

    def recheck(self):
        self.collector.preflight()
        return self.collector.verify()


class SchemaOwner(PlanOwner):
    kind = 'schema-bootstrap'
    collector_type = SchemaSetCollector
    release_name = 'postgres-init'

    def __init__(self, saved_plan, collector, publisher, receipt, initializer_addresses):
        super().__init__(saved_plan, collector)
        if type(collector) is not self.collector_type or type(publisher) is not ReceiptPublisher:
            raise ValueError('Concrete full-schema freshness and checkpoint adapters required')
        self.publisher, self.receipt = publisher, Path(receipt).absolute()
        self.addresses = list(initializer_addresses)

    @property
    def identity(self):
        return {**super().identity, 'receipt_name': self.receipt.name,
                'initializer_addresses': self.addresses, 'receipt_inventory': self.publisher.expected,
                'checkpoint_binding': self.publisher.binding}

    def preflight(self):
        # run_schema_bootstrap performs the actual freshness check immediately
        # before apply. Preflight must not query a database or execute a plan.
        self.plan.verify(); self.collector.preflight()
        if self.plan.review.get('disposal', False) or self.receipt.parent != self.publisher.receipts:
            raise ValueError('Schema owner must match its private receipt publisher')
        bound = {(str(Path(row['path']).absolute()), row['sha256']) for row in self.plan.review['bound_files']}
        if not set(self.collector.controller_binding()['bound_files']).issubset(bound):
            raise ValueError('Schema plan does not bind its collector inputs')
        review = {'version': self.version, 'inputs_sha256': self.plan.review['tfvars_sha256']}
        if self.publisher.expected.get(self.receipt.name) != review:
            raise ValueError('Schema receipt inventory differs from its independently bound owner')
        plan = json.loads(read_bound(self.plan.review['plan_json_path'], self.plan.review['plan_json_sha256']))
        actual = initializer_changes(plan)
        if not self.addresses or len(set(self.addresses)) != len(self.addresses) or set(actual) != set(self.addresses):
            raise ValueError('Schema initializer owner inventory differs')
        if any(row.get('mode') == 'managed' and row['address'] not in actual and row['change']['actions'] != ['no-op'] for row in plan['resource_changes']):
            raise ValueError('Initialization owner cannot also mutate another deployment group')
        for row in plan['resource_changes']:
            if row['address'] in actual:
                names = {(row['change'].get(side) or {}).get('name') for side in ('before', 'after')}
                if names - {None, self.release_name} and row['change']['actions'] != ['no-op']:
                    raise ValueError('Schema freshness cannot authorize IAM or masterdata owners')

    def execute(self, phase):
        if type(self) is SchemaOwner:
            result = run_schema_bootstrap(self.plan, phase, self.receipt, self.plan.commands.environment,
                                          self.addresses, self.collector, self.publisher)
        else:
            result = run_semantic_bootstrap(self.plan, phase, self.receipt, self.addresses, self.collector, self.publisher)
        return read_bound(result['report_path'], result['report_sha256']), result['checkpoint']


class MasterdataOwner(SchemaOwner):
    kind = 'masterdata-bootstrap'
    collector_type = MasterdataCollector
    release_name = 'masterdata-loader'


class IdentityOwner(SchemaOwner):
    kind = 'identity-bootstrap'
    collector_type = IdentityCollector
    release_name = 'keycloak-init'


class ProductionController:
    """Dependency order, durable mutation boundary, no retries, scoped disposal.

    Prepared owners may run only after exact source/input/owner review. This
    class does not generate approval records, capacity, plans or credentials.
    Unsupported initialization groups remain blocked, never silently omitted.
    """
    def __init__(self, review_path, review_sha256, owners, disposal, journal, resume_review=None):
        self.review_path, self.review_sha = Path(review_path).absolute(), review_sha256
        self.review = decode_json(read_bound(self.review_path, review_sha256))
        self.owners, self.disposal, self.journal = dict(owners), disposal, journal
        self.resume_review = resume_review
        self.started = False
        self.preflight()

    def preflight(self):
        review = decode_json(read_bound(self.review_path, self.review_sha))
        if review != self.review:
            raise ValueError('Controller review changed')
        validate_source_review(review)
        files = review['source_files']
        lock = review['lock']
        if type(self.journal) is not OperationJournal or self.journal.binding != review['binding'] or self.journal.review_sha != self.review_sha or self.journal.owner_names != set(self.owners):
            raise ValueError('Concrete journal must bind the exact controller review')
        if sha(canonical(self.journal.store.review)) != review['checkpoint_store_sha256']:
            raise ValueError('Checkpoint storage differs from the independent controller review')
        rows = review['owners']
        if not isinstance(rows, list) or not rows or len(rows) > 128 or len(rows) != len(self.owners):
            raise ValueError('Complete bounded dependency-ordered owner inventory required')
        seen = set()
        overall = datetime.datetime.fromisoformat(review['expires_at'].replace('Z', '+00:00'))
        reserve = review['cleanup_reserve_seconds']
        if overall.tzinfo is None or type(reserve) is not int or not 60 <= reserve <= 3600:
            raise ValueError('Explicit bounded cleanup reserve required')
        for row in rows:
            if not isinstance(row, dict) or set(row) != {'name', 'requires', 'identity_sha256'} or not isinstance(row['name'], str) or not re.fullmatch('[a-z][a-z0-9-]{0,79}', row['name']) or row['name'] in seen or row['name'] not in self.owners:
                raise ValueError('Unique reviewed phase identities required')
            if not isinstance(row['requires'], list) or len(set(row['requires'])) != len(row['requires']) or not set(row['requires']).issubset(seen):
                raise ValueError('Dependencies must precede their owner, without cycles or omissions')
            owner = self.owners[row['name']]
            if type(owner) not in (PlanOwner, SchemaOwner, MasterdataOwner, IdentityOwner) or sha(canonical(owner.identity)) != row['identity_sha256']:
                raise ValueError('Owner differs from the independently reviewed concrete adapter')
            owner.preflight()
            commands = owner.plan.commands
            if type(commands) is not Commands or commands.environment != review['binding']['environment'] or commands.expiry > overall - datetime.timedelta(seconds=reserve) or commands.now() >= commands.expiry:
                raise ValueError('Owner deadline must preserve cleanup time under the live guard')
            from reference_release import ReleaseCollector
            if type(owner.collector) is ReleaseCollector:
                collectors = [owner.collector.kubernetes]
            elif type(owner.collector) is SchemaSetCollector:
                collectors = [*owner.collector.collectors.values(), owner.collector.freshness_collector]
            elif type(owner.collector) is MasterdataCollector:
                collectors = [owner.collector.postgres]
            else:
                collectors = [owner.collector.iam, owner.collector.kubernetes]
            if any(collector.commands is not commands for collector in collectors):
                raise ValueError('Owner and collectors must share the same bounded command executor')
            required = {(str((KIT / name).absolute()), digest) for name, digest in files.items()}
            required.add((str(Path(lock['path']).absolute()), lock['sha256']))
            bound = {(str(Path(item['path']).absolute()), item['sha256']) for item in owner.plan.review['bound_files']}
            if not required.issubset(bound):
                raise ValueError('Every plan must bind all reviewed controller source and lock bytes')
            if type(owner) in (SchemaOwner, MasterdataOwner, IdentityOwner) and (owner.publisher.binding != review['binding'] or owner.publisher.store is not self.journal.store):
                raise ValueError('Bootstrap and controller must share the exact durable checkpoint scope')
            seen.add(row['name'])
        if seen != set(self.owners) or type(self.disposal) is not SavedPlan or self.disposal.review.get('disposal') is not True:
            raise ValueError('Exact reviewed non-shared disposal plan required')
        self.disposal.verify()
        if sha(canonical({'terraform_root': str(self.disposal.root.absolute()), 'review': self.disposal.review})) != review['disposal_sha256']:
            raise ValueError('Disposal plan differs from the independently reviewed scope')
        for commands in (self.disposal.commands, self.journal.store.commands):
            if commands.environment != review['binding']['environment'] or commands.expiry != overall or commands.now() >= overall:
                raise ValueError('Storage and disposal must retain the full guarded cleanup deadline')

    def _authorize_resume(self):
        """A checkpoint alone cannot prove an unrecorded cleanup never ran."""
        record = self.resume_review
        if not isinstance(record, dict) or set(record) != {'path', 'sha256'}:
            raise ReconciliationRequired('Restored runs require an independent exact-checkpoint continuation review')
        value = decode_json(read_bound(record['path'], record['sha256']))
        fields = {'approved', 'authorization_id', 'controller_review_sha256', 'last_reference',
                  'environment', 'operation_id', 'disposal_not_started', 'expires_at'}
        expiry = datetime.datetime.fromisoformat(value.get('expires_at', '').replace('Z', '+00:00'))
        commands = self.journal.store.commands
        if set(value) != fields or value['approved'] is not True or not isinstance(value['authorization_id'], str) or not value['authorization_id'].strip() or value['controller_review_sha256'] != self.review_sha or value['last_reference'] != self.journal.records[-1] or value['environment'] != self.review['binding']['environment'] or value['operation_id'] != self.review['binding']['operation_id'] or value['disposal_not_started'] is not True or expiry.tzinfo is None or not commands.now() < expiry <= commands.expiry:
            raise ReconciliationRequired('Continuation review differs from the exact restored checkpoint and live scope')

    def execute(self):
        if self.started:
            raise ReconciliationRequired('Use a fresh controller and restore the durable journal')
        self.preflight()
        self.started = True
        state = self.journal.load()
        if state is None:
            state = {'owners': {name: {'status': 'pending'} for name in self.owners}, 'cleanup': 'pending'}
        if state['cleanup'] != 'pending' or any(row['status'] == 'started' for row in state['owners'].values()):
            raise ReconciliationRequired('Interrupted mutation or cleanup requires explicit reconciliation; nothing replayed')
        for row in self.review['owners']:
            if state['owners'][row['name']]['status'] == 'verified' and any(state['owners'][dep]['status'] != 'verified' for dep in row['requires']):
                raise ReconciliationRequired('Restored owner is missing a verified dependency')
        if self.journal.records:
            self._authorize_resume()
        primary = None
        try:
            for row in self.review['owners']:
                name = row['name']; owner = self.owners[name]
                self.preflight()  # Recheck source/input bindings before every owner.
                if any(state['owners'][dep]['status'] != 'verified' for dep in row['requires']):
                    raise ValueError('A prerequisite owner did not pass')
                if state['owners'][name]['status'] == 'verified':
                    retained = state['owners'][name]
                    destination = self.journal.work / ('retained-report-' + name + '.json')
                    self.journal.store.download(json.loads(retained['report_reference']['reference']), destination)
                    _verify(read_bound(destination, retained['report_sha256']), owner.version)
                    _verify(owner.recheck(), owner.version)
                    continue  # Never repeat an already recorded mutation.
                state['owners'][name] = {'status': 'started'}
                self.journal.append(state)  # Must survive runner loss before mutation.
                report, checkpoint = owner.execute('owner-' + name)
                _verify(report, owner.version)
                digest = sha(report)
                report_path = self.journal.work / ('collected-report-' + name + '.json')
                with open(report_path, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
                    stream.write(report); stream.flush(); os.fsync(stream.fileno())
                _sync_directory(self.journal.work)
                reference = self.journal.store.publish(report_path, digest)
                state['owners'][name] = {'status': 'verified', 'report_sha256': digest,
                                        'report_reference': reference, 'checkpoint': checkpoint}
                self.journal.append(state)
        except BaseException as error:
            primary = error
        cleanup_error = None
        try:
            state['cleanup'] = 'started'
            # Loss of checkpoint storage must not suppress already-authorized
            # disposal. Keep the journal failure visible alongside cleanup.
            publication_error = None
            try:
                self.journal.append(state)
            except BaseException as error:
                publication_error = error
            try:
                self.disposal.apply('controller-disposal')
            except BaseException as error:
                if publication_error is not None:
                    raise ControllerAndCleanupError(publication_error, error) from publication_error
                raise
            state['cleanup'] = 'applied'
            if publication_error is not None:
                raise publication_error
            self.journal.append(state)
        except BaseException as error:
            cleanup_error = error
        if primary is not None and cleanup_error is not None:
            raise ControllerAndCleanupError(primary, cleanup_error) from primary
        if primary is not None:
            raise primary
        if cleanup_error is not None:
            raise cleanup_error
        return {'owners_verified': list(self.owners), 'scoped_disposal_applied': True,
                'scoped_disposal_independently_verified': False, 'journal_reference': self.journal.records[-1],
                'capacity_apply_allowed': False, 'runtime_accepted': False}


def load_controller(review_path, reviewed_sha256, inputs_path, inputs_sha256, work):
    """Wire actual command/API-free configuration into concrete execution owners.

    Loading verifies local artifacts only. Commands, database queries and storage
    requests start only when execute() is explicitly invoked. Input files must be
    supplied by the later reviewed runtime handoff, never generated as approval.
    """
    from reference_collectors import KubernetesCollector
    from reference_postgres import PostgresCollector
    from reference_release import ReleaseCollector
    review = decode_json(read_bound(review_path, reviewed_sha256))
    validate_source_review(review)
    inputs = decode_json(read_bound(inputs_path, inputs_sha256))
    if set(inputs) not in ({'owners', 'disposal', 'checkpoint_store'}, {'owners', 'disposal', 'checkpoint_store', 'resume_review'}) or set(inputs['owners']) != {row['name'] for row in review['owners']}:
        raise ValueError('Complete independently bound runtime owner configuration required')
    if not 1 <= len(inputs['owners']) <= 128 or any(not isinstance(name, str) or not re.fullmatch('[a-z][a-z0-9-]{0,79}', name) for name in inputs['owners']):
        raise ValueError('Bounded plain owner identities required before creating work paths')
    work = Path(work).absolute()
    _private_directory(work.parent)
    if any(p.is_symlink() for p in (work, *work.parents)) or work.exists():
        raise ValueError('Fresh private controller work directory required')
    work.mkdir(mode=0o700)
    def directory(name):
        if not re.fullmatch('[a-z][a-z0-9-]{0,100}', name):
            raise ValueError('Work directory escaped its protected runner root')
        path = work / name; path.mkdir(mode=0o700); return path
    binding = review['binding']
    expiry = datetime.datetime.fromisoformat(review['expires_at'].replace('Z', '+00:00'))
    reserve = review['cleanup_reserve_seconds']
    deploy = Commands(directory('deploy-commands'), (expiry - datetime.timedelta(seconds=reserve)).isoformat(), binding['environment'])
    cleanup = Commands(directory('cleanup-commands'), review['expires_at'], binding['environment'])
    storage = Commands(directory('storage-commands'), review['expires_at'], binding['environment'])
    def read(record):
        if not isinstance(record, dict) or set(record) != {'path', 'sha256'}:
            raise ValueError('Explicit private input path and hash required')
        return decode_json(read_bound(record['path'], record['sha256']))
    store = CheckpointStore(storage, read(inputs['checkpoint_store']))
    journal = OperationJournal(store, directory('journal'), binding, reviewed_sha256, list(inputs['owners']))
    owners = {}
    for name, spec in inputs['owners'].items():
        if not isinstance(spec, dict) or set(spec) not in ({'kind', 'terraform_root', 'plan_review', 'collector'}, {'kind', 'terraform_root', 'plan_review', 'collector', 'initializer_addresses'}):
            raise ValueError('Explicit concrete owner configuration required')
        saved = SavedPlan(deploy, spec['terraform_root'], read(spec['plan_review']))
        config = spec['collector']
        if config.get('kind') == 'kubernetes-workloads' and set(config) == {'kind', 'kubectl', 'kubeconfigs', 'contract'}:
            collector = ReleaseCollector(KubernetesCollector(deploy, config['kubectl'], config['kubeconfigs']), config['contract']['path'], config['contract']['sha256'])
        elif config.get('kind') == 'postgres-schema-set' and set(config) == {'kind', 'contract', 'lock', 'services', 'freshness'}:
            def postgres(row):
                if set(row) != {'path', 'sha256', 'service'}:
                    raise ValueError('Exact protected libpq service binding required')
                return PostgresCollector(deploy, row['path'], row['sha256'], row['service'])
            collector = SchemaSetCollector(config['contract']['path'], config['contract']['sha256'],
                config['lock']['path'], config['lock']['sha256'], {db: postgres(row) for db, row in config['services'].items()}, postgres(config['freshness']))
        elif config.get('kind') == 'postgres-masterdata' and set(config) == {'kind', 'contract', 'schema', 'lock', 'service', 'initialization_window'}:
            row = config['service']
            if set(row) != {'path', 'sha256', 'service'}: raise ValueError('Exact protected masterdata libpq service required')
            collector = MasterdataCollector(PostgresCollector(deploy, row['path'], row['sha256'], row['service']),
                config['contract'], config['schema'], config['lock'], config['initialization_window'])
        elif config.get('kind') == 'iam-realm' and set(config) == {'kind', 'contract', 'lock', 'credentials', 'token', 'server_identity', 'kubectl', 'kubeconfigs', 'http'}:
            from rancher_http import prepare, consumer
            from reference_iam import IAMCollector
            http = config['http']
            if set(http) != {'record', 'artifacts'}: raise ValueError('Hash-locked HTTP dependency record required')
            if config['lock'] != review['lock']: raise ValueError('HTTP consumer lock differs from controller review')
            locked_http = decode_json(read_bound(config['lock']['path'], config['lock']['sha256'], private=False))
            if http['record']['sha256'] != locked_http['observation_bootstrap']['http_artifacts_sha256']:
                raise ValueError('HTTP artifact record must match the lock before importing code')
            record = read(http['record'])
            directory_http = prepare(record, Path(http['artifacts']), work / (name + '-http'))
            client = consumer(directory_http, allowed_hosts={'iam.' + reference_identity()['domain']})
            collector = IdentityCollector(IAMCollector(client, deploy, config['token']['path'], config['token']['sha256']),
                KubernetesCollector(deploy, config['kubectl'], config['kubeconfigs']), config['contract'], config['lock'],
                config['credentials'], config['server_identity'], http)
        else:
            raise ValueError('Unsupported collector; no fixture callback may authorize execution')
        if spec['kind'] == 'saved-plan' and set(spec) == {'kind', 'terraform_root', 'plan_review', 'collector'}:
            owner = PlanOwner(saved, collector)
        elif spec['kind'] in ('schema-bootstrap', 'masterdata-bootstrap', 'identity-bootstrap') and 'initializer_addresses' in spec:
            owner_type = {'schema-bootstrap': SchemaOwner, 'masterdata-bootstrap': MasterdataOwner, 'identity-bootstrap': IdentityOwner}[spec['kind']]
            if type(collector) is not owner_type.collector_type: raise ValueError('Initializer and semantic adapter differ')
            expected = {name + '.json': {'version': collector.version, 'inputs_sha256': saved.review['tfvars_sha256']}}
            receipts = directory(name + '-receipts')
            publisher = ReceiptPublisher(receipts, directory(name + '-publications'), binding, expected, store)
            owner = owner_type(saved, collector, publisher, receipts / (name + '.json'), spec['initializer_addresses'])
        else:
            raise ValueError('Unsupported owner; concrete freshness adapter required')
        owners[name] = owner
    spec = inputs['disposal']
    if set(spec) != {'terraform_root', 'plan_review'}:
        raise ValueError('Explicit scoped saved disposal plan required')
    disposal = SavedPlan(cleanup, spec['terraform_root'], read(spec['plan_review']))
    return ProductionController(review_path, reviewed_sha256, owners, disposal, journal, inputs.get('resume_review'))


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--review-sha256', required=True)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--inputs-sha256', required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--execute-reviewed-owners', action='store_true')
    args = parser.parse_args()
    try:
        controller = load_controller(args.review, args.review_sha256, args.inputs, args.inputs_sha256, args.work)
    except Exception:
        print(json.dumps({'local_configuration_verified': False, 'commands_executed': False,
                          'reason': 'Protected review/configuration rejected; no input values exposed'}))
        raise SystemExit(1) from None
    if not args.execute_reviewed_owners:
        print(json.dumps({'local_configuration_verified': True, 'commands_executed': False, 'runtime_accepted': False}))
        return
    try:
        result = controller.execute()
    except BaseException as error:
        # Exceptions may originate in parsers/clients that include protected
        # input bytes. Keep complete tracebacks private and public output terse.
        path = Path(args.work).absolute() / 'controller-error.log'
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            write_diagnostics(error, stream)
        print(json.dumps({'controller_passed': False, 'protected_diagnostics': str(path), 'runtime_accepted': False}))
        raise SystemExit(1) from None
    print(json.dumps(result))


def write_diagnostics(error, stream):
    """Persist all nested failures, including ones outside Python's cause chain."""
    import traceback
    traceback.print_exception(type(error), error, error.__traceback__, file=stream)
    for number, child in enumerate(getattr(error, 'exceptions', ()), 1):
        stream.write('\nNested protected failure ' + str(number) + '\n')
        write_diagnostics(child, stream)


if __name__ == '__main__':
    main()
