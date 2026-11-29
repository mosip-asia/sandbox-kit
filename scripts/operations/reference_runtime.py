"""Protected command, saved-plan and exact-owner disposal primitives.

No capacity is created by importing or checking this module. Callers must supply
independently reviewed hashes and a live operation guard. Full logs and plan JSON
remain private; failure tails are bounded and mask live credentials before logging.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from credential_redaction import mask as mask_credentials

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/implementation'))
from kit_environments import dns_records, reference_identity

MAX_REVIEW_VALIDITY = datetime.timedelta(days=3)
INTERRUPT_GRACE_SECONDS = 1200
APPLY_TIMEOUT_SECONDS = 6000
# The normal chain's single-job MOSIP apply needs about two hours (157 of 181 creates took 100 minutes). Only the chain cluster-apply job
# (timeout 270 min, credentials 21600 s, env-* role maximum 21600 s) has the room for this budget; every other path keeps APPLY_TIMEOUT_SECONDS.
MOSIP_CHAIN_APPLY_TIMEOUT_SECONDS = 10800


def chain_apply_timeout_seconds(stage):
    return MOSIP_CHAIN_APPLY_TIMEOUT_SECONDS if stage == 'mosip' else APPLY_TIMEOUT_SECONDS


def graceful_run(argv, input=None, capture_output=True, timeout=None, check=False, grace=INTERRUPT_GRACE_SECONDS):
    """Like subprocess.run, but interrupt before killing on timeout.

    Terraform persists state and releases its backend lock after SIGINT. A bare
    SIGKILL leaves both the lock and orphaned provider plugins behind.
    """
    pipe = subprocess.PIPE if capture_output else None
    with subprocess.Popen(argv, stdin=subprocess.PIPE if input is not None else None, stdout=pipe, stderr=pipe) as process:
        try:
            stdout, stderr = process.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.send_signal(signal.SIGINT)
            try:
                stdout, stderr = process.communicate(timeout=grace)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate()
            raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr)
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def _sensitive_plan_values(plan):
    """Collect only Terraform values explicitly marked sensitive in plan JSON."""
    values = set()

    def collect(value, mask):
        if mask is True:
            if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                values.add(str(value))
            return
        if isinstance(mask, dict) and isinstance(value, dict):
            for key, child_mask in mask.items():
                if key in value:
                    collect(value[key], child_mask)
        elif isinstance(mask, list) and isinstance(value, list):
            for index, child_mask in enumerate(mask):
                if index < len(value):
                    collect(value[index], child_mask)

    for row in plan.get('variables', {}).values():
        if isinstance(row, dict) and row.get('sensitive') is True:
            collect(row.get('value'), True)
    for row in plan.get('resource_changes', []):
        change = row.get('change', {})
        for side in ('before', 'after'):
            collect(change.get(side), change.get(side + '_sensitive'))
    return tuple(sorted((v for v in values if v), key=len, reverse=True))


def _short_command_diagnostic(stderr, sensitive_values=()):
    """Return a short human error tail with reviewed credentials masked."""
    if not stderr:
        return ''
    text = stderr.decode('utf-8', 'replace') if isinstance(stderr, bytes) else str(stderr)
    text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
    text = mask_credentials(text, sensitive_values)
    for name in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN',
                 'KIT_WIREGUARD_CONFIG'):
        value = os.environ.get(name)
        if value:
            text = text.replace(value, '[REDACTED]')
    lines = [' '.join(line.split()) for line in text.splitlines() if line.strip()]
    return ' | '.join(lines[-4:])[-600:]


def decode_json(raw):
    """Reject ambiguous repeated fields in protected execution reviews."""
    def unique(pairs):
        value = {}
        for key, row in pairs:
            if key in value:
                raise ValueError('Duplicate protected review field')
            value[key] = row
        return value
    return json.loads(raw, object_pairs_hook=unique)


def next_read_phase(commands, prefix):
    """Share read-only receipt numbering across collectors on one executor.

    Mutating phases keep their independently reviewed fixed names. Restarts must
    still use fresh command directories; existing receipts are never overwritten.
    """
    if not re.fullmatch('[a-z0-9-]+', prefix): raise ValueError('Plain collector phase prefix required')
    if not hasattr(commands, '_kit_read_phases'): commands._kit_read_phases = {}
    number = commands._kit_read_phases.get(prefix, 0) + 1
    commands._kit_read_phases[prefix] = number
    return prefix + '-' + str(number)


def read_bound(path, expected, private=True):
    path = Path(path).absolute()
    if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected):
        raise ValueError('Independently reviewed input digest required')
    if any(p.is_symlink() for p in (path, *path.parents)) or not path.is_file():
        raise ValueError('Bound input must be a regular file without symlink parents')
    if private and (path.stat().st_mode & 0o077 or path.parent.stat().st_mode & 0o077):
        raise ValueError('Bound input and containing directory must be private')
    raw = path.read_bytes()
    if digest(raw) != expected:
        raise ValueError('Input changed after review')
    return raw


class Commands:
    """One bounded attempt, protected stdout/stderr and a durable phase ledger."""
    def __init__(self, work, expires_at, environment, run=graceful_run, now=None):
        self.work = Path(work).absolute()
        if any(p.is_symlink() for p in (self.work, *self.work.parents)):
            raise ValueError('Command work directory must use canonical paths')
        self.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(p.is_symlink() for p in (self.work, *self.work.parents)) or self.work.stat().st_mode & 0o077:
            raise ValueError('Command work directory must be private')
        self.expiry = datetime.datetime.fromisoformat(expires_at.replace('Z', '+00:00'))
        self.now = now or (lambda: datetime.datetime.now(datetime.timezone.utc))
        checked_at = self.now()
        if self.expiry.tzinfo is None or not checked_at < self.expiry <= checked_at + MAX_REVIEW_VALIDITY:
            raise ValueError('Execution review deadline must be within three days')
        if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + environment:
            raise ValueError('Live environment operation guard required')
        self.environment = environment
        self.run = run
        self.used = set()

    def invoke(self, phase, argv, timeout=1200, input=None, diagnostic_values=None):
        if not re.fullmatch('[a-z0-9-]+', phase) or phase in self.used or not argv or any(not isinstance(a, str) for a in argv):
            raise ValueError('Each declared command phase may execute only once')
        if os.environ.get('KIT_OPERATION_GUARD') != 'environment/' + self.environment:
            raise ValueError('Live environment operation guard was lost')
        if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0 < timeout < float('inf'):
            raise ValueError('Command timeout must be positive and finite')
        remaining = (self.expiry - self.now()).total_seconds()
        if remaining <= 0:
            raise ValueError('Execution deadline expired')
        self.used.add(phase)
        # Exclusive receipt precedes mutation, so process restarts cannot replay
        # a consumed operation merely because an in-memory set was lost.
        receipt = self.work / (phase + '.json')
        with open(receipt, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            json.dump({'phase': phase, 'status': 'started'}, stream)
            stream.flush(); os.fsync(stream.fileno())
        directory_fd = os.open(self.work, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        start = time.monotonic()
        status = 'failed'
        def keep(stdout, stderr):
            for suffix, data in [('stdout', stdout), ('stderr', stderr)]:
                with open(self.work / (phase + '.' + suffix), 'xb', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
                    stream.write(data or b'')
        try:
            try:
                result = self.run(argv, input=input, capture_output=True, timeout=min(timeout, remaining), check=False)
            except subprocess.TimeoutExpired as error:
                status = 'timed-out'
                keep(error.stdout if isinstance(error.stdout, bytes) else None, error.stderr if isinstance(error.stderr, bytes) else None)
                raise
            keep(result.stdout, result.stderr)
            if result.returncode:
                values = diagnostic_values if diagnostic_values is not None else getattr(self, 'diagnostic_values', ())
                detail = _short_command_diagnostic(result.stderr, values)
                message = 'Reviewed command failed'
                if detail:
                    message += ': ' + detail
                raise RuntimeError(message)
            status = 'passed'
            return result.stdout
        finally:
            with receipt.open('w') as stream:
                json.dump({'phase': phase, 'status': status, 'seconds': round(time.monotonic() - start, 3)}, stream)
                stream.flush(); os.fsync(stream.fileno())


def assert_observation_recovery(plan):
    """One reviewed repair: discard the competing ConfigMap, finish absent releases."""
    prefix = 'module.reference[0].module.observation.'
    expected = {prefix + 'kubernetes_config_map_v1.rancher_system_values': ['delete'],
                prefix + 'helm_release.rancher': ['create'], prefix + 'helm_release.keycloak': ['create']}
    changed = {r['address']: r['change']['actions'] for r in plan['resource_changes']
               if r.get('mode') == 'managed' and r['change']['actions'] != ['no-op']}
    if changed != expected or plan.get('variables', {}).get('reference', {}).get('value', {}).get('stage') != 'observation':
        raise ValueError('OBS repair must only remove the competing ConfigMap and create absent Rancher/Keycloak releases')
    row, = [r for r in plan['resource_changes'] if r['address'] == prefix + 'kubernetes_config_map_v1.rancher_system_values']
    metadata, = row['change']['before']['metadata']
    labels = metadata.get('labels', {})
    if (metadata['name'] != 'rancher-config' or metadata['namespace'] != 'cattle-system'
            or not metadata.get('uid') or labels.get('created-by-sandbox-kit') != 'true'
            or labels.get('sandbox-kit-environment') != reference_identity()['label']):
        raise ValueError('OBS repair requires the exact existing Kit-owned ConfigMap')
    return metadata['uid']


def empty_disposal(review, plan):
    """A capacity-only teardown whose complete saved plan finds nothing left to delete: an earlier, interrupted destroy removed the resources. Applying it changes
    no resource; the survivor audit after it and the independent inventory still have to find nothing."""
    return (review.get('disposal') is True and review.get('capacity_only') is True and review.get('already_disposed') is True and
            review.get('allowed_addresses') == [] and plan.get('errored') is False and plan.get('complete') is True and
            not any(row.get('mode') == 'managed' for row in plan.get('resource_changes') or []))


def assert_plan(plan, allowed_addresses, disposal=False, environment=None, observation_recovery=False, integration_plan_targets=None):
    """Require exact reviewed owners; normal plans cannot delete or create AWS capacity."""
    environment = environment or reference_identity()['id']  # the registered reference environment unless stated
    if integration_plan_targets:
        from esignet_lifecycle import assert_integration_targets
        if disposal or observation_recovery:
            raise ValueError('Partial integration cannot be used for recovery or disposal')
        assert_integration_targets(plan, integration_plan_targets, environment)
        if plan.get('applyable') is False:
            raise ValueError('Partial integration plan is not applyable')
    if plan.get('errored') or (plan.get('complete') is False and not integration_plan_targets):
        raise ValueError('Terraform plan is incomplete or not applyable')
    changes = plan.get('resource_changes')
    from esignet_lifecycle import protect_retained, protect_initializers, is_disable_delete
    protect_retained(plan, disposal)
    protect_initializers(plan, disposal)
    if not isinstance(changes, list) or not allowed_addresses or len(set(allowed_addresses)) != len(allowed_addresses):
        raise ValueError('Explicit exact Terraform owner inventory required')
    managed = [row for row in changes if row.get('mode') == 'managed']
    addresses = [row['address'] for row in managed]
    if len(set(addresses)) != len(addresses) or set(addresses) != set(allowed_addresses):
        raise ValueError('Plan owners differ from independently reviewed inventory')
    if observation_recovery:
        if disposal or environment != reference_identity()['id']: raise ValueError('OBS repair cannot be a disposal or another environment')
        assert_observation_recovery(plan)
    tagged_parents = {}
    for row in managed:
        before = row['change'].get('before') or {}
        tags = before.get('tags_all') or before.get('tags') or {}
        if row['type'] in ('aws_instance', 'aws_ebs_volume') and tags.get('created-by-sandbox-kit') == 'true' and tags.get('sandbox-kit-environment') == environment + '-sandbox-kit' and row['change']['actions'] == ['delete']:
            tagged_parents[before.get('id')] = row['type']
    for row in managed:
        actions = row['change']['actions']
        if observation_recovery and actions == ['delete']:
            continue  # Exact ConfigMap deletion was checked above.
        if disposal:
            if actions != ['delete']:
                raise ValueError('Scoped disposal must delete exactly the reviewed owners')
            before = row['change'].get('before') or {}
            tags = before.get('tags_all') or before.get('tags') or {}
            if row['type'] == 'aws_route53_record':
                # Untagged by nature: only the environment's own two configured names in its configured zone.
                owned = dns_records(environment)
                if (owned is None or before.get('type') != 'A' or before.get('zone_id') != owned['zone_id']
                        or (before.get('name') or '').rstrip('.') not in owned['names']):
                    raise ValueError('DNS disposal record is not one of the environment\'s own configured records')
                continue
            if row['type'] == 'aws_volume_attachment':
                if tagged_parents.get(before.get('instance_id')) != 'aws_instance' or tagged_parents.get(before.get('volume_id')) != 'aws_ebs_volume':
                    raise ValueError('Untagged attachment requires both exact tagged parents in the reviewed disposal plan')
                continue
            if row['type'].startswith('aws_') and (tags.get('created-by-sandbox-kit') != 'true' or tags.get('sandbox-kit-environment') != environment + '-sandbox-kit'):
                raise ValueError('AWS disposal owner tags differ or select shared resources')
        else:
            if actions == ['delete'] and is_disable_delete(plan, row):
                continue
            if row['type'].startswith('aws_') or actions not in (['create'], ['update'], ['no-op']):
                raise ValueError('Platform/application plan cannot create capacity, delete or replace owners')
    return {'owners': len(managed), 'disposal': disposal}


class SavedPlan:
    """Bind source, input, plan and exact owner inventory immediately before apply."""
    def __init__(self, commands, terraform_root, review):
        self.commands, self.root, self.review = commands, Path(terraform_root), review

    def verify(self):
        review = self.review
        root = self.root.absolute()
        if any(path.is_symlink() for path in (root, *root.parents)) or not root.is_dir():
            raise ValueError('Canonical existing Terraform root required')
        if review.get('approved') is not True or not review.get('authorization_id'):
            raise ValueError('Independent saved-plan execution review required')
        if review.get('capacity_apply_allowed') is not False:
            raise ValueError('Larger capacity apply is explicitly held')
        if not review.get('bound_files'):
            raise ValueError('Complete reviewed source/input binding is required')
        for row in review['bound_files']:
            read_bound(row['path'], row['sha256'], private=row['private'])
        read_bound(review['tfvars_path'], review['tfvars_sha256'])
        read_bound(review['plan_path'], review['plan_sha256'])
        raw = read_bound(review['plan_json_path'], review['plan_json_sha256'])
        from esignet_lifecycle import integration_targets
        assert_plan(json.loads(raw), review['allowed_addresses'], review.get('disposal', False), self.commands.environment,
                    review.get('observation_install_recovery', False),
                    integration_targets(review, self.commands.environment))

    def verify_binary(self, phase):
        self.verify()
        # Re-decode the actual saved binary plan; a companion JSON file cannot
        # independently vouch for an unrelated Terraform plan.
        raw = self.commands.invoke(phase + '-show', ['terraform', '-chdir=' + str(self.root), 'show', '-json', self.review['plan_path']])
        if json.loads(raw) != json.loads(read_bound(self.review['plan_json_path'], self.review['plan_json_sha256'])):
            raise ValueError('Saved plan JSON differs from actual Terraform binary plan')
        self.verify()
        return json.loads(raw)

    def apply(self, phase):
        decoded = self.verify_binary(phase)
        if self.review.get('capability'):
            from esignet_operation import before_apply
            before_apply(self, decoded)
        layer = None
        if self.review.get('disposal'):
            from destroy_guard import before_disposal
            layer = before_disposal(self)
        result = self.commands.invoke(phase, ['terraform', '-chdir=' + str(self.root), 'apply', '-input=false', '-no-color', self.review['plan_path']], timeout=self.review.get('apply_timeout_seconds', APPLY_TIMEOUT_SECONDS), diagnostic_values=_sensitive_plan_values(decoded))
        if layer is not None:
            from destroy_guard import after_disposal
            after_disposal(self, layer)
        return result
