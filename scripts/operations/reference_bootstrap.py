"""Connect saved Terraform bootstrap plans to durable one-shot receipt publication.

This is a Kit adaptation around pinned Helm owners. It never creates capacity,
retries an interrupted initializer or enables a public workflow. The outer
controller still owns dependency ordering, disposal and final live acceptance.
"""
import hashlib
import json
import os
import re
from pathlib import Path

from reference_checkpoints import bundle, restore, run_checkpointed_initialization, _guard, _private_directory, _expectations, _sync_directory
from reference_runtime import read_bound

INITIALIZERS = {'postgres-init', 'keycloak-init', 'masterdata-loader', 'keycloak',
                'postgres-init-esignet', 'esignet-partner-onboarder'}


def initializer_changes(plan):
    result = {}
    for row in plan['resource_changes']:
        if row.get('mode') != 'managed' or row.get('type') != 'helm_release': continue
        change = row['change']
        names = {(change.get(side) or {}).get('name') for side in ('before', 'after')}
        address_owner = re.search(r'(?:module\.(?:postgres_init|keycloak_init|masterdata_loader|keycloak)(?:\[[^]]+\])?\.|helm_release\.keycloak(?:$|\[))', row['address'])
        if address_owner and not names.intersection(INITIALIZERS):
            raise ValueError('Initializer release identity is renamed or unknown in saved plan')
        if names.intersection(INITIALIZERS) or address_owner: result[row['address']] = change['actions']
    return result


def assert_bootstrap_reapply(plan):
    """A normal plan must not update/recreate source initialization Helm owners."""
    changes = initializer_changes(plan)
    if any(actions != ['no-op'] for actions in changes.values()):
        raise ValueError('Normal reapply cannot mutate a destructive initialization owner')
    return {'initialization_owners_unchanged': sorted(changes)}


class ReceiptPublisher:
    """Actual bundle -> immutable store -> protected version-journal wiring.

    A stage includes every already-created receipt and no unreviewed receipt.
    Future units may be absent; a previously observed receipt cannot disappear.
    Journal files must additionally be retained outside the runner by the outer
    controller before handing off to another runner. They contain no passwords.
    """
    def __init__(self, receipts, work, binding, expected, store, retained_references=None):
        self.receipts = _private_directory(receipts)
        self.work = _private_directory(work)
        if self.receipts == self.work or self.receipts in self.work.parents or self.work in self.receipts.parents:
            raise ValueError('Separate private receipt and publication directories required')
        _expectations(expected)
        if store.review['environment'] != binding['environment'] or store.review['operation_id'] != binding['operation_id']:
            raise ValueError('Checkpoint store differs from receipt source/run binding')
        self.binding, self.expected, self.store = dict(binding), dict(expected), store
        self.observed = set()
        self.retained = dict(retained_references or {})

    def __call__(self):
        names = {p.name for p in self.receipts.glob('*.json')}
        if not names or not names.issubset(self.expected) or not self.observed.issubset(names):
            raise ValueError('Missing prior receipt or unexpected bootstrap unit')
        selected = {name: self.expected[name] for name in sorted(names)}
        raw = bundle(self.receipts, self.binding, selected)
        digest = hashlib.sha256(raw).hexdigest()
        path = self.work / (digest + '.bundle')
        if path.exists():
            read_bound(path, digest)
        else:
            with open(path, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
                stream.write(raw); stream.flush(); os.fsync(stream.fileno())
            _sync_directory(self.work)
        result = self.store.publish(path, digest, retained_reference=self.retained.get(digest))
        if result.get('sha256') != digest:
            raise ValueError('Checkpoint store acknowledged different bundle bytes')
        reference = json.loads(result['reference'])
        if reference.get('sha256') != digest:
            raise ValueError('Retained checkpoint version differs from bundle digest')
        journal = json.dumps({'schema_version': 1, 'binding': self.binding, 'receipt_inventory': selected,
                              'reference': reference}, sort_keys=True, separators=(',', ':')).encode()
        journal_path = self.work / (digest + '.publication')
        if journal_path.exists():
            read_bound(journal_path, hashlib.sha256(journal).hexdigest())
        else:
            with open(journal_path, 'xb', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
                stream.write(journal); stream.flush(); os.fsync(stream.fileno())
            _sync_directory(self.work)
        self.observed = names
        self.retained[digest] = reference
        return result


def run_saved_bootstrap(saved_plan, phase, receipt, environment, version, inputs_sha256,
                        initializer_addresses, prove_fresh, verify, publisher):
    """Execute a reviewed saved plan once, publishing started state before apply.

    The input receipt digest is the saved plan's reviewed tfvars digest. Contracts
    and all other source/input artifacts must also appear in bound_files. The
    initializer inventory is independent review data and must match the actual
    Helm owners in the reviewed plan exactly.
    """
    saved_plan.verify()
    if saved_plan.review.get('disposal', False) or saved_plan.commands.environment != environment:
        raise ValueError('Bootstrap requires the guarded non-disposal environment plan')
    if inputs_sha256 != saved_plan.review['tfvars_sha256']:
        raise ValueError('Bootstrap receipt inputs differ from saved-plan reviewed tfvars')
    if not callable(prove_fresh) or not callable(verify) or not isinstance(publisher, ReceiptPublisher):
        raise ValueError('Freshness verifier, semantic collector and wired receipt publisher required')
    receipt = Path(receipt).absolute()
    expected = {'version': version, 'inputs_sha256': inputs_sha256}
    if receipt.parent != publisher.receipts or publisher.expected.get(receipt.name) != expected or publisher.binding['environment'] != environment:
        raise ValueError('Bootstrap receipt differs from independently reviewed publisher inventory')
    plan = json.loads(read_bound(saved_plan.review['plan_json_path'], saved_plan.review['plan_json_sha256']))
    actual = initializer_changes(plan)
    if not initializer_addresses or len(set(initializer_addresses)) != len(initializer_addresses) or set(actual) != set(initializer_addresses):
        raise ValueError('Actual initializer owners differ from independent saved-plan inventory')
    if any(row.get('mode') == 'managed' and row['address'] not in actual and row['change']['actions'] != ['no-op'] for row in plan['resource_changes']):
        raise ValueError('Bootstrap plans cannot also mutate separately owned resources')
    if receipt.exists():
        assert_bootstrap_reapply(plan)
        saved_plan.verify_binary(phase + '-reconcile')
    elif not any(actions == ['create'] for actions in actual.values()) or any(actions not in (['create'], ['no-op']) for actions in actual.values()):
        raise ValueError('Missing receipts cannot authorize updating an existing initializer')
    return run_checkpointed_initialization(receipt, environment, version, inputs_sha256,
        prove_fresh, lambda: saved_plan.apply(phase), verify, publisher)


def restore_publication(publication_path, reviewed_publication_sha256, destination, download_path,
                        binding, expected, store):
    """Restore an independently retained/reviewed publication, never discover latest.

    The publication digest binds the exact receipt inventory at that stage. Future
    units remain absent and still need actual freshness proof before initialization.
    """
    _guard(binding); _expectations(expected)
    raw = read_bound(publication_path, reviewed_publication_sha256)
    if len(raw) > 1024 * 1024: raise ValueError('Oversized checkpoint publication')
    publication = json.loads(raw)
    if set(publication) != {'schema_version', 'binding', 'receipt_inventory', 'reference'} or publication['schema_version'] != 1 or publication['binding'] != binding:
        raise ValueError('Publication differs from reviewed source/run binding')
    selected = publication['receipt_inventory']
    _expectations(selected)
    if not set(selected).issubset(expected) or any(expected[name] != row for name, row in selected.items()):
        raise ValueError('Publication contains unreviewed receipt bindings')
    if store.review['environment'] != binding['environment'] or store.review['operation_id'] != binding['operation_id']:
        raise ValueError('Restore storage differs from reviewed source/run scope')
    destination = Path(destination).absolute()
    _private_directory(destination.parent)
    if destination.exists() or destination.is_symlink(): raise ValueError('Restore destination must be fresh')
    downloaded = store.download(publication['reference'], download_path)
    result = restore(downloaded['path'], publication['reference']['sha256'], destination, binding, selected)
    result['pending_receipts'] = sorted(set(expected) - set(selected))
    return result


def run_schema_bootstrap(saved_plan, phase, receipt, environment, initializer_addresses,
                         schema_collector, publisher):
    """Concrete schema set/freshness -> receipt/store -> saved-plan execution path."""
    from reference_postgres import SchemaSetCollector
    if not isinstance(schema_collector, SchemaSetCollector):
        raise ValueError('Concrete source-bound full schema collector required')
    plan = json.loads(read_bound(saved_plan.review['plan_json_path'], saved_plan.review['plan_json_sha256']))
    for row in plan['resource_changes']:
        if row.get('mode') != 'managed' or row.get('type') != 'helm_release': continue
        names = {(row['change'].get(side) or {}).get('name') for side in ('before', 'after')}
        if names.intersection(INITIALIZERS - {'postgres-init'}) and row['change']['actions'] != ['no-op']:
            raise ValueError('Schema-only freshness cannot authorize IAM or master-data initialization')
    bound = {(row['path'], row['sha256']) for row in saved_plan.review.get('bound_files', [])}
    if (str(schema_collector.contracts_path), schema_collector.contracts_sha) not in bound or (str(schema_collector.lock_path), schema_collector.lock_sha) not in bound:
        raise ValueError('Saved plan must independently bind the exact schema packet and lock')
    if not re.fullmatch('[a-z0-9-]+', phase):
        raise ValueError('Plain exclusive schema report phase required')
    reports = []
    def collect():
        raw = schema_collector.verify()
        reports.append(raw)
        return raw
    result = run_saved_bootstrap(saved_plan, phase, receipt, environment, schema_collector.version,
        saved_plan.review['tfvars_sha256'], initializer_addresses, schema_collector.prove_fresh,
        collect, publisher)
    raw = reports[0]
    if len(reports) != 1 or len(raw) > 4 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != result['report_sha256']:
        raise ValueError('Exact collected schema report bytes required')
    path = publisher.work / (phase + '.report')
    with open(path, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    _sync_directory(publisher.work)
    result['report_path'] = str(path)
    return result


def run_semantic_bootstrap(saved_plan, phase, receipt, initializer_addresses, collector, publisher):
    """Concrete initial-data/realm freshness and semantic checks, not callbacks."""
    from reference_masterdata import MasterdataCollector
    from reference_identity import IdentityCollector
    allowed = {MasterdataCollector: 'masterdata-loader', IdentityCollector: 'keycloak-init'}
    if type(collector) not in allowed: raise ValueError('Concrete supported initialization collector required')
    collector.preflight(); saved_plan.verify()
    bound = {(str(Path(r['path']).absolute()), r['sha256']) for r in saved_plan.review['bound_files']}
    if not set(collector.controller_binding()['bound_files']).issubset(bound):
        raise ValueError('Saved initialization plan lacks independently bound semantic inputs')
    plan = json.loads(read_bound(saved_plan.review['plan_json_path'], saved_plan.review['plan_json_sha256']))
    for row in plan['resource_changes']:
        if row.get('mode') != 'managed' or row.get('type') != 'helm_release': continue
        names = {(row['change'].get(side) or {}).get('name') for side in ('before', 'after')}
        if names.intersection(INITIALIZERS - {allowed[type(collector)]}) and row['change']['actions'] != ['no-op']:
            raise ValueError('Freshness for this initializer cannot authorize another bootstrap owner')
    if not re.fullmatch('[a-z0-9-]+', phase): raise ValueError('Plain exclusive bootstrap report phase required')
    reports = []
    def collect():
        raw = collector.verify(); reports.append(raw); return raw
    result = run_saved_bootstrap(saved_plan, phase, receipt, saved_plan.commands.environment, collector.version,
        saved_plan.review['tfvars_sha256'], initializer_addresses, collector.prove_fresh, collect, publisher)
    if len(reports) != 1 or len(reports[0]) > 4 * 1024 * 1024 or hashlib.sha256(reports[0]).hexdigest() != result['report_sha256']:
        raise ValueError('Exact independently collected bootstrap report required')
    path = publisher.work / (phase + '.report')
    with open(path, 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        stream.write(reports[0]); stream.flush(); os.fsync(stream.fileno())
    _sync_directory(publisher.work); result['report_path'] = str(path)
    return result
