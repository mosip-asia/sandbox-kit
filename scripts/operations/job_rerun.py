#!/usr/bin/env python3
"""Narrow DEV repair: recreate the FAILED one-shot Job `keymanager/kernel-keygen` from its own spec, in the held environment, and nothing else.

Why it exists: the chart installs the key generator as a plain Job with backoffLimit 0. When its one pod fails, nothing recreates it, Terraform sees the release as present
(a no-change plan), and the recovery loop can only re-verify the same failure. The pod is the only thing that failed; the Helm release, the Terraform state and the
database rows of the key pairs it already made are fine. This recreates that one Job object.

What it does, in order (every command is a fixed literal matched exactly; nothing a caller supplies reaches a command except which choice to restart keymanager):
  1. read the Job, its pods and keymanager's pods (read-only) and REFUSE unless the Job is the expected failed one: this name and namespace, Helm-owned by the release
     `kernel-keygen`, Kit labels, the pinned image digest of the lock, one container, backoffLimit 0, failed, not complete, not active, at most one pod, and keymanager running;
  2. save the Job's spec and the manifest it will recreate it from (evidence, retained before anything is changed);
  3. delete that Job (foreground) and confirm it is gone;
  4. create it again from the saved manifest (same pod template; only the server-assigned fields and selector are dropped) and confirm the recreated pod template, image,
     Helm ownership annotations and labels equal the original;
  5. wait for the new Job to complete (bounded) and keep the tail of the new pod's log;
  6. only if asked AND only if keymanager started before the Job completed (the Kit's own rule: it reads the HSM keystore at start), restart the keymanager Deployment
     and wait for it to be ready. Never otherwise.
Optionally (a validated `secret_key_label`), BEFORE the Job is touched, it first removes the one orphan secret key the failed run left on the SoftHSM token, through PKCS#11
(`pkcs11-tool --delete-object`), and only when the token holds exactly what is expected: six RSA private keys, six certificates, and exactly one secret key, AES length 32, with that
label. Nothing else on the token is touched; the six key pairs and the key_alias rows are not involved.
A repeated dispatch is safe: a complete Job is reported as already complete and nothing is touched; a Job missing after an interrupted run is recreated from the manifest saved
by that run; a Job that failed again after a repair is refused until the failure is diagnosed (at most two repairs per chain)."""
import argparse
import copy
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(KIT / 'scripts/operations'), str(KIT / 'scripts/implementation')]

import net_diagnostic as nd

NAMESPACE, JOB, RELEASE, DEPLOYMENT = 'keymanager', 'kernel-keygen', 'kernel-keygen', 'keymanager'
IMAGE_REPOSITORY = 'docker.io/mosipid/keys-generator'
K = nd.KUBECTL
K_LONG = K.replace('--request-timeout=15s', '--request-timeout=150s')
READ_JOB = K + ' get job ' + JOB + ' -n ' + NAMESPACE + ' -o json'
READ_JOB_PODS = K + ' get pods -n ' + NAMESPACE + ' -l job-name=' + JOB + ' -o json'
READ_KEYMANAGER = K + ' get deployment ' + DEPLOYMENT + ' -n ' + NAMESPACE + ' -o json'
READ_KEYMANAGER_PODS = K + ' get pods -n ' + NAMESPACE + ' -l app.kubernetes.io/instance=' + DEPLOYMENT + ' -o json'
READ_NEW_LOG = K + ' logs -n ' + NAMESPACE + ' -l job-name=' + JOB + ' -c keygen --tail=300'
DELETE_JOB = K_LONG + ' delete job ' + JOB + ' -n ' + NAMESPACE + ' --cascade=foreground --wait=true --timeout=120s'
CREATE_JOB = K_LONG + ' create -f -'
RESTART = K + ' rollout restart deployment/' + DEPLOYMENT + ' -n ' + NAMESPACE
HSM_INSTANCE = 'softhsm-kernel'
LABEL_RE = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
EXPECTED_PAIRS = 6
TOKEN_COMMANDS = set()          # the listing and the one delete of the token, registered for ONE validated label by `register_token_commands`
READS = frozenset({READ_JOB, READ_JOB_PODS, READ_KEYMANAGER, READ_KEYMANAGER_PODS, READ_NEW_LOG})
MUTATIONS = frozenset({DELETE_JOB, CREATE_JOB, RESTART})
ALLOWED = READS | MUTATIONS
MAX_REPAIRS = 2
COMPLETE_SECONDS, RESTART_SECONDS, POLL_SECONDS = 420, 600, 10
DROP_METADATA = ('uid', 'resourceVersion', 'creationTimestamp', 'generation', 'managedFields', 'selfLink', 'ownerReferences', 'finalizers', 'deletionTimestamp')
DROP_TEMPLATE_LABELS = ('controller-uid', 'batch.kubernetes.io/controller-uid')
DROP_ANNOTATIONS = ('batch.kubernetes.io/job-tracking', 'kubectl.kubernetes.io/last-applied-configuration')


class RepairRefused(Exception):
    """Carries a fixed reason label only."""


def assert_repair_command(command):
    """The only commands ever sent: this exact list, nothing built from input."""
    if command not in ALLOWED and command not in TOKEN_COMMANDS:
        raise RepairRefused('command_not_in_the_repair_list')
    return command


def token_commands(label):
    """(listing, delete) for the kernel SoftHSM token. The listing is the inspect's own validated command; the delete first re-counts inside the container and refuses unless the
    token holds exactly one secret key, AES length 32, carrying this label, then deletes that object by class and label. The PIN is expanded by the container's shell."""
    if not isinstance(label, str) or not LABEL_RE.fullmatch(label):
        raise RepairRefused('invalid_secret_key_label')
    listing = nd.hsm_list_commands(HSM_INSTANCE)[1]
    base = nd.hsm_resolve(HSM_INSTANCE) + nd.KUBECTL + ' exec "$POD" -n ' + nd.HSM_NAMESPACE + ' -c ' + nd.HSM_CONTAINER + ' -- sh -c '
    find = 'm=; for f in ' + ' '.join(nd.HSM_MODULES) + '; do [ -f "$f" ] && m=$f && break; done; '
    tool = 'pkcs11-tool --module "$m" --login --pin "$SECURITY_OFFICER_PIN" '
    script = (find + '[ -n "$m" ] || { echo "error=no_pkcs11_module"; exit 0; }; [ -n "$SECURITY_OFFICER_PIN" ] || { echo "error=no_pin"; exit 0; }; '
              'o=$(' + tool + '--list-objects 2>&1); '
              's=$(printf "%s\\n" "$o" | grep -c "^Secret Key Object; AES length 32"); a=$(printf "%s\\n" "$o" | grep -c "^Secret Key Object"); '
              'l=$(printf "%s\\n" "$o" | grep -c "^  label:      ' + label + '$"); '
              '[ "$s" = 1 ] && [ "$a" = 1 ] && [ "$l" = 1 ] || { echo "error=precondition_not_met secret_aes=$s secret_any=$a label_lines=$l"; exit 0; }; '
              + tool + '--delete-object --type secrkey --label ' + label + ' 2>&1 | sed -e "s/PIN/P-N/g" -e "s/pin/p-n/g"; echo "end_of_delete"')
    return listing, base + "'" + script + "'"


def register_token_commands(label):
    TOKEN_COMMANDS.clear()
    listing, delete = token_commands(label)
    TOKEN_COMMANDS.update({listing, delete})
    return listing, delete


def parse_listing(text):
    """The token's objects from a `pkcs11-tool --list-objects` text: counts of private keys and certificates, the certificate labels, and every secret key as (kind, label).
    `complete` is true only for a listing that ended with its marker and carries no error line."""
    lines = text.splitlines()
    out = {'private': 0, 'certificates': [], 'secret': [], 'complete': 'end_of_listing' in lines and not any(l.startswith('error=') for l in lines)}
    current = None
    for line in lines:
        if line.startswith('Private Key Object'):
            out['private'] += 1
            current = None
        elif line.startswith('Certificate Object'):
            current = ('certificate', None)
        elif line.startswith('Secret Key Object'):
            current = ('secret', line.split(';', 1)[1].strip() if ';' in line else '')
        elif line.startswith('Public Key Object') or line.startswith('Data Object'):
            out.setdefault('other', 0)
            out['other'] += 1
            current = None
        elif current and line.strip().startswith('label:'):
            label = line.split(':', 1)[1].strip()
            if current[0] == 'certificate':
                out['certificates'].append(label)
            else:
                out['secret'].append((current[1], label))
            current = None
    return out


def digest_of_lock(kit=KIT):
    lock = json.loads((Path(kit) / 'upstream-lock.json').read_bytes())
    rows = [r for r in lock['reference_image_manifests'] if r['repository'] == 'mosipid/keys-generator']
    if len(rows) != 1 or not re.fullmatch(r'sha256:[0-9a-f]{64}', rows[0]['linux_amd64_digest']):
        raise RepairRefused('pinned_image_digest_unreadable')
    return rows[0]['linux_amd64_digest']


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def check_job(job, pods, expected_digest, environment_label):
    """Raise RepairRefused unless `job` is exactly the failed one-shot Job this repair is allowed to recreate. Returns the facts it relied on."""
    if not isinstance(job, dict) or job.get('kind') != 'Job':
        raise RepairRefused('not_a_job')
    meta, spec, status = job.get('metadata') or {}, job.get('spec') or {}, job.get('status') or {}
    labels, annotations = meta.get('labels') or {}, meta.get('annotations') or {}
    if meta.get('name') != JOB or meta.get('namespace') != NAMESPACE:
        raise RepairRefused('not_the_expected_job')
    if (annotations.get('meta.helm.sh/release-name'), annotations.get('meta.helm.sh/release-namespace')) != (RELEASE, NAMESPACE) or labels.get('app.kubernetes.io/managed-by') != 'Helm':
        raise RepairRefused('not_owned_by_the_expected_release')
    if labels.get('created-by-sandbox-kit') != 'true' or labels.get('sandbox-kit-environment') != environment_label or labels.get('app.kubernetes.io/instance') != RELEASE:
        raise RepairRefused('not_a_kit_owned_job_of_this_environment')
    if meta.get('deletionTimestamp'):
        raise RepairRefused('job_is_being_deleted')
    containers = ((spec.get('template') or {}).get('spec') or {}).get('containers') or []
    if len(containers) != 1 or containers[0].get('name') != 'keygen':
        raise RepairRefused('unexpected_containers')
    if containers[0].get('image') != IMAGE_REPOSITORY + '@' + expected_digest:
        raise RepairRefused('image_is_not_the_pinned_digest')
    if spec.get('backoffLimit') != 0 or (spec.get('completions') or 1) != 1:
        raise RepairRefused('not_a_one_shot_job')
    if status.get('succeeded') or any(c.get('type') == 'Complete' and c.get('status') == 'True' for c in status.get('conditions') or []):
        raise RepairRefused('job_already_complete')
    if status.get('active'):
        raise RepairRefused('job_is_running')
    if not status.get('failed') or not any(c.get('type') == 'Failed' and c.get('status') == 'True' for c in status.get('conditions') or []):
        raise RepairRefused('job_has_not_failed')
    items = (pods or {}).get('items') or []
    if len(items) > 1 or any((p.get('status') or {}).get('phase') not in ('Failed',) for p in items):
        raise RepairRefused('unexpected_pods')
    return {'uid': meta.get('uid'), 'failed': status.get('failed'), 'pods': [p['metadata']['name'] for p in items], 'image': containers[0]['image']}


def build_manifest(job):
    """The Job's own spec as a create manifest: server-assigned fields, the selector and the controller labels are dropped, everything else is kept."""
    manifest = {'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': copy.deepcopy(job['metadata']), 'spec': copy.deepcopy(job['spec'])}
    for key in DROP_METADATA:
        manifest['metadata'].pop(key, None)
    annotations = manifest['metadata'].get('annotations') or {}
    for key in DROP_ANNOTATIONS:
        annotations.pop(key, None)
    manifest['metadata']['annotations'] = annotations
    manifest['spec'].pop('selector', None)
    labels = ((manifest['spec'].get('template') or {}).get('metadata') or {}).get('labels') or {}
    for key in DROP_TEMPLATE_LABELS:
        labels.pop(key, None)
    return manifest


def same_job(before, after):
    """True when the recreated Job has the original pod template, Helm ownership annotations and Kit labels (the controller adds its own labels and uid)."""
    def helm(meta):
        return {k: v for k, v in (meta.get('annotations') or {}).items() if k.startswith('meta.helm.sh/') or k.startswith('helm.sh/')}
    def kit_labels(meta):
        return {k: v for k, v in (meta.get('labels') or {}).items() if not k.startswith(('batch.kubernetes.io/', 'controller-uid', 'job-name'))}
    def template(job):
        t = copy.deepcopy(job['spec']['template'])
        labels = ((t.get('metadata') or {}).get('labels')) or {}
        for key in list(labels):
            if key.startswith(('batch.kubernetes.io/', 'controller-uid', 'job-name')):
                labels.pop(key)
        return t
    return (canonical(template(before)) == canonical(template(after)) and helm(before['metadata']) == helm(after['metadata'])
            and kit_labels(before['metadata']) == kit_labels(after['metadata']) and before['spec'].get('backoffLimit') == after['spec'].get('backoffLimit'))


def _time(value):
    return dt.datetime.fromisoformat(value.replace('Z', '+00:00'))


def _rc(text):
    match = re.match(r'rc=(-?\d+)\n', text)
    return int(match.group(1)) if match else None


def _json(text):
    """The JSON a successful read printed: the rc line and anything after the stderr marker are not part of it."""
    if _rc(text) not in (None, 0):
        raise RepairRefused('read_failed')
    body = text.split('\n', 1)[1] if text.startswith('rc=') else text
    return json.loads(body.split('\n[stderr]\n', 1)[0])


def _missing(text):
    """True only for kubectl's own NotFound answer for this Job: a failed read, never JSON that happens to contain the words."""
    return _rc(text) not in (None, 0) and 'Error from server (NotFound)' in text


def check_manifest(manifest, expected_digest, environment_label):
    """The manifest about to be created (fresh or read back from retained evidence) must be exactly this one Job: nothing else is ever sent to `kubectl create`."""
    if not isinstance(manifest, dict) or set(manifest) != {'apiVersion', 'kind', 'metadata', 'spec'}:
        raise RepairRefused('manifest_is_not_a_plain_job')
    if manifest['apiVersion'] != 'batch/v1' or manifest['kind'] != 'Job':
        raise RepairRefused('manifest_is_not_a_job')
    text = json.dumps(manifest)
    if '<masked>' in text or '<pem removed>' in text:
        raise RepairRefused('manifest_contains_masked_text')
    meta, spec = manifest['metadata'], manifest['spec']
    if not isinstance(meta, dict) or not isinstance(spec, dict) or meta.get('name') != JOB or meta.get('namespace') != NAMESPACE or 'generateName' in meta:
        raise RepairRefused('manifest_is_not_the_expected_job')
    annotations, labels = meta.get('annotations') or {}, meta.get('labels') or {}
    if (annotations.get('meta.helm.sh/release-name'), annotations.get('meta.helm.sh/release-namespace')) != (RELEASE, NAMESPACE) or labels.get('app.kubernetes.io/managed-by') != 'Helm':
        raise RepairRefused('manifest_not_owned_by_the_expected_release')
    if labels.get('created-by-sandbox-kit') != 'true' or labels.get('sandbox-kit-environment') != environment_label:
        raise RepairRefused('manifest_not_a_kit_owned_job_of_this_environment')
    pod_spec = (spec.get('template') or {}).get('spec') or {}
    containers = pod_spec.get('containers') or []
    if len(containers) != 1 or containers[0].get('name') != 'keygen' or containers[0].get('image') != IMAGE_REPOSITORY + '@' + expected_digest or pod_spec.get('initContainers'):
        raise RepairRefused('manifest_containers_are_not_the_pinned_one')
    if spec.get('backoffLimit') != 0 or 'selector' in spec or 'status' in manifest:
        raise RepairRefused('manifest_is_not_a_one_shot_job')
    if pod_spec.get('hostNetwork') or pod_spec.get('hostPID') or pod_spec.get('hostIPC') or any('hostPath' in (v or {}) for v in pod_spec.get('volumes') or []):
        raise RepairRefused('manifest_uses_host_access')
    if (containers[0].get('securityContext') or {}).get('privileged'):
        raise RepairRefused('manifest_is_privileged')
    return manifest


def _refresh_keymanager(run, summary, step, sleep, restart_keymanager, completed):
    """Keymanager reads the HSM keystore when it starts (the Kit's own rule): restart it, only when asked, only when it started before the Job completed, and wait for the
    rolling update to be ready (the old pod keeps serving until the new one is). False when the restart failed or did not become ready (the result is set)."""
    started = sorted(p['status']['startTime'] for p in _json(run(READ_KEYMANAGER_PODS)).get('items', []) if (p.get('status') or {}).get('startTime'))
    needed = bool(completed and started and _time(started[0]) < _time(completed))
    summary['keymanager'] = {'started': started[:1], 'job_completed': completed, 'restart_needed': needed, 'restart_requested': bool(restart_keymanager)}
    if not (needed and restart_keymanager):
        return True
    step('restarting_keymanager')
    generation_before = (_json(run(READ_KEYMANAGER)).get('metadata') or {}).get('generation') or 0
    restarted = run(RESTART)
    if _rc(restarted) != 0 or 'restarted' not in restarted:
        summary['result'] = 'keymanager_restart_failed'
        return False
    waited = 0
    while waited <= RESTART_SECONDS:
        d = _json(run(READ_KEYMANAGER))
        spec_replicas = (d.get('spec') or {}).get('replicas')
        spec_replicas = 1 if spec_replicas is None else spec_replicas
        st = d.get('status') or {}
        if ((d['metadata'].get('generation') or 0) > generation_before and st.get('observedGeneration', 0) >= (d['metadata'].get('generation') or 0) and st.get('updatedReplicas') == spec_replicas
                and st.get('readyReplicas') == spec_replicas and not st.get('unavailableReplicas')):
            break
        sleep(POLL_SECONDS)
        waited += POLL_SECONDS
    else:
        summary['result'] = 'keymanager_not_ready_after_restart'
        return False
    step('keymanager_ready')
    return True


def repair(ssh, *, expected_digest, environment_label, restart_keymanager=False, prior_manifest=None, save=None, secret_key_label=None, sleep=time.sleep, clock=time.monotonic):
    """Run the repair. `ssh(command, input=None)` sends one command from the fixed list to the control node and returns its text. `save(saved)` retains the Job and the
    manifest BEFORE the Job is deleted (when it raises, nothing was deleted). Returns the summary; after the delete, any failure is reported in the summary (with the manifest
    in `saved`), never raised, so the manifest is never lost."""
    summary = {'steps': [], 'result': None}
    try:
        return _repair(summary, ssh, expected_digest, environment_label, restart_keymanager, prior_manifest, save, sleep, secret_key_label)
    except Exception as error:
        if not (summary.get('saved') or {}).get('deleted_not_recreated'):
            raise
        summary['result'] = 'error_after_delete'
        summary['reason'] = str(error) if isinstance(error, RepairRefused) else type(error).__name__
        return summary


def _repair(summary, ssh, expected_digest, environment_label, restart_keymanager, prior_manifest, save, sleep, secret_key_label=None):

    def step(name, **facts):
        summary['steps'].append(dict(name=name, **facts))

    def run(command, data=None):
        assert_repair_command(command)
        return ssh(command, data)

    first = run(READ_JOB)
    if _missing(first):
        if not prior_manifest:
            raise RepairRefused('job_missing_and_no_saved_manifest')
        manifest = check_manifest(copy.deepcopy(prior_manifest), expected_digest, environment_label)   # an earlier interrupted repair deleted it: recreate it from what that run saved
        summary['saved'] = {'manifest': manifest, 'deleted_not_recreated': True}
        step('job_missing_recreating_from_the_saved_manifest')
        before = None
    else:
        before = _json(first)
        status = before.get('status') or {}
        if status.get('succeeded') or any(c.get('type') == 'Complete' and c.get('status') == 'True' for c in status.get('conditions') or []):
            check_job(dict(before, status={'failed': 1, 'conditions': [{'type': 'Failed', 'status': 'True'}]}), {'items': []}, expected_digest, environment_label)   # identity only
            step('job_already_complete', uid=before['metadata'].get('uid'))
            summary['result'] = 'already_complete'
            _refresh_keymanager(run, summary, step, sleep, restart_keymanager, status.get('completionTime'))   # a complete Job whose keymanager still predates it: restart only when asked
            return summary
        facts = check_job(before, _json(run(READ_JOB_PODS)), expected_digest, environment_label)
        step('checked', **facts)
        manifest = check_manifest(build_manifest(before), expected_digest, environment_label)
        token_listing, token_delete = register_token_commands(secret_key_label) if secret_key_label else (None, None)
        precheck = None
        if token_listing:
            precheck = parse_listing(run(token_listing))
            if not precheck['complete']:
                raise RepairRefused('token_listing_incomplete')
            if precheck['private'] != EXPECTED_PAIRS or len(precheck['certificates']) != EXPECTED_PAIRS or precheck.get('other'):
                raise RepairRefused('token_does_not_hold_the_expected_six_key_pairs')
            if precheck['secret'] not in ([], [('AES length 32', secret_key_label)]):
                raise RepairRefused('token_secret_keys_are_not_the_expected_one')
            summary['token'] = {'before': {'private_keys': precheck['private'], 'certificates': sorted(precheck['certificates']), 'secret_keys': [list(x) for x in precheck['secret']]}}
        summary['saved'] = {'job_before': before, 'manifest': manifest, 'deleted_not_recreated': False}
        if save:
            save(dict(summary['saved'], deleted_not_recreated=True))   # retained BEFORE anything is changed; when this fails the Job is untouched and the error is raised
        summary['saved']['deleted_not_recreated'] = True
        if precheck is not None and not precheck['secret']:
            step('token_secret_key_already_absent')
        elif precheck is not None:
            step('removing_the_orphan_secret_key_from_the_token', label=secret_key_label)
            removed = run(token_delete)
            after = parse_listing(run(token_listing))
            summary['token']['after'] = {'private_keys': after['private'], 'certificates': sorted(after['certificates']), 'secret_keys': [list(x) for x in after['secret']]}
            if not (after['complete'] and after['private'] == EXPECTED_PAIRS and sorted(after['certificates']) == sorted(precheck['certificates']) and not after['secret'] and not after.get('other')):
                summary['result'] = 'token_repair_failed'
                step('token_check_failed_after_the_delete', output=removed[:300])
                summary['saved']['deleted_not_recreated'] = False      # the Job was not touched
                return summary
            step('orphan_secret_key_removed', output=removed[:300])
        step('deleting_the_failed_job')
        out = run(DELETE_JOB)
        gone, waited_delete = False, 0
        while True:
            if _missing(run(READ_JOB)):
                gone = True
                break
            if waited_delete >= 150:
                break
            sleep(POLL_SECONDS)
            waited_delete += POLL_SECONDS
        if not gone:
            raise RepairRefused('job_still_present_after_delete')   # reported with the saved manifest; the next dispatch resumes once it is gone
        step('deleted', output=out[:300])
    created = run(CREATE_JOB, json.dumps(manifest).encode())
    read_back = run(READ_JOB)
    if _missing(read_back):
        # The Job is gone and was not recreated (the create failed or was lost): the saved manifest is what the next dispatch recreates it from. Reported, never raised, so
        # the evidence is retained.
        summary['result'] = 'create_failed_job_deleted'
        summary.setdefault('saved', {})['deleted_not_recreated'] = True
        step('create_failed', output=created[:300])
        return summary
    after = _json(read_back)
    summary.setdefault('saved', {})['deleted_not_recreated'] = False
    if not same_job(before if before is not None else manifest, after) or (before is not None and after['metadata'].get('uid') == before['metadata'].get('uid')):
        summary['result'] = 'recreated_job_differs_from_the_original'          # a Job exists that is not the original spec: reported loudly, left for a person to judge
        step('recreated_differs', uid=after['metadata'].get('uid'))
        return summary
    step('recreated', output=created[:300], uid=after['metadata'].get('uid'))
    waited = 0
    state = {}
    while waited <= COMPLETE_SECONDS:
        job = _json(run(READ_JOB)).get('status') or {}
        state = {'active': job.get('active'), 'succeeded': job.get('succeeded'), 'failed': job.get('failed')}
        if state['succeeded']:
            break
        if state['failed'] and not state['active']:
            break
        sleep(POLL_SECONDS)
        waited += POLL_SECONDS
    summary['job_state'] = state
    summary['log_tail'] = run(READ_NEW_LOG)[-12000:]
    if not state.get('succeeded'):
        summary['result'] = 'failed_again' if state.get('failed') else 'still_running_after_the_wait'
        step('not_complete', **state)
        return summary
    step('completed', **state)
    completed = _json(run(READ_JOB))['status'].get('completionTime')
    if not _refresh_keymanager(run, summary, step, sleep, restart_keymanager, completed):
        return summary
    summary['result'] = 'recreated_and_completed'
    return summary


def _exists(store, key):
    """Whether the object is retained, from the VERSION LISTING (the chain-store role cannot head a key that is not there: a missing key answers 403, so a head cannot tell
    absence from a failure; `mosip_recovery.diagnostics_retained` reads it the same way). Any failed or incomplete listing RAISES: an error never reads as 'no record'."""
    marker = {}
    try:
        for _ in range(5):
            page = store.client.list_object_versions(Bucket=store.bucket, ExpectedBucketOwner=store.account_id, Prefix=key, **marker) or {}
            if any(row.get('Key') == key for row in page.get('Versions', [])):
                return True
            if page.get('IsTruncated') is False or (not page.get('NextKeyMarker') and not page.get('NextVersionIdMarker')):
                return False
            marker = {'KeyMarker': page.get('NextKeyMarker'), 'VersionIdMarker': page.get('NextVersionIdMarker')}
    except Exception:
        raise RepairRefused('retained_repairs_unreadable') from None
    raise RepairRefused('retained_repairs_unreadable')


def retained_repairs(output, environment, chain_id, store):
    """The summaries and saved manifests of earlier dispatches of this chain, oldest first (numbers 1 to 100). The list ends at the first number the store says does not exist;
    a record that exists but cannot be read, verified or parsed RAISES, so a store failure can never hide an earlier repair or its saved manifest."""
    import chain_stage_interface
    found = []
    for attempt in range(1, 101):
        prefix = chain_stage_interface.evidence_prefix(environment, chain_id, 'mosip', 'repair', attempt)
        if not _exists(store, prefix + 'output-evidence.json'):
            break
        try:
            summary = json.loads(output.read(environment, chain_id, 'mosip', 'repair', attempt, 'repair-summary.json', store=store))
            manifest = None
            if _exists(store, prefix + 'job-manifest.json'):
                manifest = json.loads(output.read(environment, chain_id, 'mosip', 'repair', attempt, 'job-manifest.json', store=store))
        except RepairRefused:
            raise
        except Exception:
            raise RepairRefused('retained_repair_record_unreadable') from None
        if not isinstance(summary, dict):
            raise RepairRefused('retained_repair_record_unreadable')
        found.append({'attempt': attempt, 'summary': summary, 'manifest': manifest})
    return found


FAILED_RESULTS = ('failed_again', 'still_running_after_the_wait')
NOT_A_REPAIR = ('refused', 'already_complete', 'not_started')


def plan_from_prior(prior):
    """(manifest to recreate from or None, refusal or None) given the earlier dispatches: a limit on failed repairs since the last success, and an interrupted one to resume.
    Refusals and already-complete reports neither count nor hide anything."""
    results = [p['summary'].get('result') for p in prior]
    since = []
    for result in results:
        if result in ('recreated_and_completed', 'already_complete'):
            since = []
        elif result in FAILED_RESULTS:
            since.append(result)
    if len(since) >= MAX_REPAIRS:
        return None, 'repair_limit_reached_diagnose_the_failure_first'
    real = [p for p in prior if p['summary'].get('result') not in NOT_A_REPAIR]
    if real and real[-1]['summary'].get('deleted_not_recreated'):
        for entry in reversed(real):
            if entry['manifest']:
                return entry['manifest'], None
    return None, None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--environment', required=True)
    parser.add_argument('--chain-id', required=True)
    parser.add_argument('--hosts-attempt', type=int, required=True)
    parser.add_argument('--capacity-attempt', type=int, required=True)
    parser.add_argument('--mosip-attempt', type=int, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--restart-keymanager', choices=('true', 'false'), default='false')
    parser.add_argument('--secret-key-label', default='')
    args = parser.parse_args(argv)
    os.umask(0o077)
    import credential_redaction
    credential_redaction.configure_or_protected()
    import chain_authorization_dispatch as dispatch
    import chain_gate
    import chain_secret_store
    import chain_stage_output
    import kit_environments as ke
    env = os.environ
    actions = {'repository': env.get('GITHUB_REPOSITORY'), 'ref': env.get('GITHUB_REF'), 'sha': env.get('GITHUB_SHA'),
               'actor': env.get('GITHUB_ACTOR'), 'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR')}
    phase = 'gate'
    summary = {'result': 'not_started', 'steps': []}
    try:
        config = ke.load()
        store = dispatch.authorization_store(args.environment, config)
        chain_gate.authorize(args.environment, args.chain_id, 'mosip', 'recover', actions=actions, config=config, store=store,
                             continuation=chain_gate.continuation_from_environment(store, args.environment))
        phase = 'inputs'
        inventory = json.loads(chain_stage_output.read(args.environment, args.chain_id, 'capacity', 'deploy', args.capacity_attempt, 'foundation-inventory.json', store=store))
        handoff = json.loads(chain_stage_output.read(args.environment, args.chain_id, 'hosts', 'deploy', args.hosts_attempt, 'host-handoff.json', store=store))
        hosts = {'control': nd.main_host(inventory, 'control'), 'support': nd.main_host(inventory, 'support')}
        fingerprints = [fp.split(':', 1)[1] for fp in handoff['authenticated_host_fingerprints'].values()]
        import chain_state_store
        state = chain_state_store.ChainStateStore(store.client, store.bucket, store.account_id, store.kms_key_arn, args.environment, args.chain_id,
                                                  storage_protection_verifier=store.storage_protection_verifier).read()[0]
        secrets = chain_secret_store.ChainSecretStore(store.client, store.bucket, store.account_id, store.kms_key_arn, args.environment, state['deployment_generation'],
                                                      storage_protection_verifier=store.storage_protection_verifier)
        phase = 'prior'
        prior = retained_repairs(chain_stage_output, args.environment, args.chain_id, store)
        manifest, refusal = plan_from_prior(prior)
        if refusal:
            raise RepairRefused(refusal)
        phase = 'ssh'
        with tempfile.TemporaryDirectory(prefix='job-rerun-') as directory:
            os.chmod(directory, 0o700)
            key = Path(directory) / 'id'
            key.write_bytes(secrets.read('ssh-private-key')[0])
            key.chmod(0o600)
            known = nd.pin_hosts(hosts, fingerprints, directory)

            def ssh(command, data=None):
                assert_repair_command(command)
                options = ['-i', str(key), '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=' + str(known),
                           '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'ConnectTimeout=15']
                result = subprocess.run(['ssh'] + options + ['ubuntu@' + hosts['control'], command], input=data, capture_output=True, timeout=300)
                text = (result.stdout + (b'\n[stderr]\n' + result.stderr if result.stderr else b'')).decode('utf-8', 'replace')
                if command == READ_JOB:      # the Job is recreated from this read: never masked or cut (it is only ever retained privately, never printed)
                    return 'rc=%d\n%s' % (result.returncode, text)
                return 'rc=%d\n%s' % (result.returncode, nd.mask_workload(text[-nd.MAX_WORKLOAD_OUTPUT:]))
            args.work.mkdir(parents=True, exist_ok=True, mode=0o700)
            counter = {'next': len(prior) + 1}

            def retain(result_summary, saved):
                """Retain one write-once entry (the first free number): the summary, the manifest and the Job as it was."""
                saved = saved or {}
                for stale in ('repair-summary.json', 'job-manifest.json', 'job-before.json'):
                    (args.work / stale).unlink(missing_ok=True)
                files = ['repair-summary.json']
                (args.work / 'repair-summary.json').write_text(json.dumps(dict(result_summary, deleted_not_recreated=saved.get('deleted_not_recreated', False)), indent=1, sort_keys=True))
                if saved.get('manifest'):
                    (args.work / 'job-manifest.json').write_text(json.dumps(saved['manifest'], indent=1, sort_keys=True)); files.append('job-manifest.json')
                if saved.get('job_before'):
                    (args.work / 'job-before.json').write_text(json.dumps(saved['job_before'], indent=1, sort_keys=True)); files.append('job-before.json')
                last = None
                for number in range(counter['next'], 101):
                    try:
                        chain_stage_output.retain(args.environment, args.chain_id, 'mosip', 'repair', number, args.work, files, store=store)
                        counter['next'] = number + 1
                        return number
                    except Exception as error:
                        last = error
                raise last or RuntimeError('no free repair attempt')

            def save_before_delete(saved):
                retain({'result': 'about_to_delete', 'steps': []}, saved)

            phase = 'repair'
            label = args.environment + '-sandbox-kit'            # the label every Kit-owned object of this environment carries
            try:
                summary = repair(ssh, expected_digest=digest_of_lock(), environment_label=label, restart_keymanager=args.restart_keymanager == 'true',
                                 prior_manifest=manifest, save=save_before_delete, secret_key_label=args.secret_key_label or None)
            except RepairRefused as refused:
                summary = {'result': 'refused', 'reason': str(refused), 'steps': summary.get('steps', [])}
            phase = 'retain'
            saved = summary.pop('saved', None)
            used = retain(summary, saved)
        print(nd.public_text(json.dumps(summary, indent=1, sort_keys=True)))
        print(json.dumps({'result': summary.get('result'), 'retained_as': 'mosip/repair/%d' % used}))
    except Exception as error:
        print('Job repair did not complete at %s (%s)' % (phase, type(error).__name__))
        raise SystemExit(1)
    if summary.get('result') not in ('recreated_and_completed', 'already_complete'):
        raise SystemExit(2)


if __name__ == '__main__':
    main()
