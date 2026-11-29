#!/usr/bin/env python3
"""Print only named, non-secret outcome fields from a protected stage run."""
import collections
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
import public_facts
import secret_text

OUTCOME = ('action', 'stages', 'power_state', 'presence', 'execution_allowed', 'next_action', 'runtime_accepted', 'verified',
           'applied', 'already_present', 'additional_vms', 'capacity_applied', 'initialization_executed', 'approved', 'bootstrap_inputs_complete', 'services_inputs_complete')
INITIALIZATION = ('initialized', 'recovered')
# Demo environment: hide only live bearer tokens; keep full messages and identifiers.
LONG_TOKEN = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|(?i:bearer)\s+\S+')
LOGGING_STATES = ('succeeded', 'failed', 'unfinished', 'absent', 'unreadable')
FAILURE = re.compile(r'^[A-Za-z_.]*(Error|Exception): .*')


def scalars(value):
    return isinstance(value, (bool, int, str)) or (isinstance(value, list) and all(isinstance(x, str) for x in value))


def bounded_diagnosis(value):
    """Counts and booleans only, plus the two fixed receipt status strings."""
    plain = lambda v: isinstance(v, (bool, int))
    result = {k: v for k, v in value.items() if plain(v)}
    for key in ('receipt_status', 'continuation_marker_status', 'partner_status'):
        if isinstance(value.get(key), str) and re.fullmatch('[A-Za-z_-]{1,32}', value[key]):
            result[key] = value[key]
    if isinstance(value.get('licences'), list):
        result['licences'] = [{k: v for k, v in row.items() if plain(v)} for row in value['licences'] if isinstance(row, dict)][:10]
    return result


def bounded_journey(value):
    """Step names, outcomes and masked error text; never tokens, keys, OTPs or identity values."""
    safe = lambda v: isinstance(v, str) and re.fullmatch(r'[A-Za-z0-9 :._/()-]{0,120}', v)
    text = lambda v: LONG_TOKEN.sub('<token>', str(v))[:1500]
    result = {k: v for k, v in value.items() if isinstance(v, (bool, int)) or (k in ('client_id', 'captcha', 'completed_at', 'mail_mode') and safe(v))}
    for key in ('databases', 'id_token_checks', 'userinfo_signature'):
        if isinstance(value.get(key), dict):
            result[key] = json.loads(LONG_TOKEN.sub('<token>', json.dumps(value[key])))
    for key in ('steps', 'userinfo_claims'):
        if isinstance(value.get(key), list):
            result[key] = [v for v in value[key] if safe(v)][:40]
    if isinstance(value.get('token'), dict):
        result['token'] = {k: v for k, v in value['token'].items()
                           if k in ('token_type', 'id_token_verified', 'acr', 'subject_present') and (isinstance(v, bool) or safe(v))}
    if 'error' in value:
        result['error'] = text(value['error'])
    for key in ('verify_errors', 'otp_retries'):
        if isinstance(value.get(key), list):
            result[key] = [text(v) for v in value[key]][:8]
    if isinstance(value.get('page'), dict):
        page = value['page']
        result['page'] = {'path': text(page.get('path', '')), 'buttons': [text(b) for b in page.get('buttons', [])][:12],
                          'inputs': page.get('inputs') if isinstance(page.get('inputs'), int) else None,
                          'recaptcha_frames': page.get('recaptcha_frames') if isinstance(page.get('recaptcha_frames'), int) else None}
    if isinstance(value.get('network'), list):
        result['network'] = [{'path': text(c.get('path', '')), 'status': c.get('status') if isinstance(c.get('status'), int) else None,
                              'errors': [text(e) for e in c.get('errors', [])][:4]} for c in value['network'] if isinstance(c, dict)][:12]
    if isinstance(value.get('mail'), dict):
        result['mail'] = {k: v for k, v in value['mail'].items() if isinstance(v, int)}
    if isinstance(value.get('job_failure'), dict):
        result['job_failure'] = {'job': text(value['job_failure'].get('job', '')),
                                 'tail': [text(v) for v in value['job_failure'].get('tail', [])][:12]}
    return result


def outcome(value):
    result = {k: value[k] for k in OUTCOME if k in value and scalars(value[k])}
    if isinstance(value.get('initialization'), dict):
        result['initialization'] = {k: value['initialization'][k] for k in INITIALIZATION if isinstance(value['initialization'].get(k), bool)}
    survivors = value.get('survivors')
    if isinstance(survivors, dict):
        result['survivors'] = {k: (v if isinstance(v, (bool, int)) else
                                   {n: c for n, c in v.items() if isinstance(c, int)} if isinstance(v, dict) else
                                   [LONG_TOKEN.sub('<token>', str(x))[:300] for x in v][:40] if isinstance(v, list) else None)
                               for k, v in survivors.items()}
    for key in ('ida_seeding', 'ida_credential_path'):
        if isinstance(value.get(key), dict):
            result[key] = {k: v for k, v in value[key].items() if isinstance(v, (bool, int))}
            keys = value[key].get('keymanager_ida_keys')
            if isinstance(keys, dict):
                result[key]['keymanager_ida_keys'] = {k: c for k, c in keys.items() if isinstance(c, int)}
            rerun = value[key].get('ida_module_rerun')
            if isinstance(rerun, dict):
                result[key]['ida_module_rerun'] = {'failures': rerun.get('failures'),
                                                   'tail': [LONG_TOKEN.sub('<token>', str(v))[:600] for v in rerun.get('tail', [])][:8]}
    salts = value.get('ida_salts')
    if isinstance(salts, dict):
        result['ida_salts'] = {k: v for k, v in salts.items() if isinstance(v, (bool, int)) or k == 'copied_from_idrepo'}
        result['ida_salts']['tail'] = [LONG_TOKEN.sub('<token>', str(v))[:1500] for v in salts.get('tail', [])][:6]
    module = value.get('ida_module')
    if isinstance(module, dict):
        result['ida_module'] = {k: v for k, v in module.items() if isinstance(v, (bool, int))}
        result['ida_module']['tail'] = [LONG_TOKEN.sub('<token>', str(v))[:1500] for v in module.get('tail', [])][:8]
    diagnosis = value.get('journey_diagnosis')
    if isinstance(diagnosis, dict):
        mask = lambda v: LONG_TOKEN.sub('<token>', str(v))[:1500]
        result['journey_diagnosis'] = {ns: {'jobs': [{'name': mask(j.get('name')), 'succeeded': j.get('succeeded'), 'failed': j.get('failed')}
                                                      for j in entry.get('jobs', [])][:12],
                                            'unready_pods': [mask(p) for p in entry.get('unready_pods', [])][:12],
                                            'errors': {mask(k): [mask(l) for l in v][:6] for k, v in list(entry.get('errors', {}).items())[:10]}}
                                       for ns, entry in list(diagnosis.items())[:6] if isinstance(entry, dict) and ns not in ('databases', 'credential_path_logs')}
        if isinstance(diagnosis.get('credential_path_logs'), dict):
            longmask = lambda v: LONG_TOKEN.sub('<token>', str(v))[:1500]
            result['journey_diagnosis']['credential_path_logs'] = {mask(k): [longmask(l) for l in v][:5]
                                                                   for k, v in list(diagnosis['credential_path_logs'].items())[:8]}
        counts = diagnosis.get('databases')
        if isinstance(counts, dict):
            flat = lambda v: v if isinstance(v, int) else ({mask(k): n for k, n in v.items() if isinstance(n, int)} if isinstance(v, dict)
                                                          else [mask(x) for x in v][:3] if isinstance(v, list) else None)
            result['journey_diagnosis']['databases'] = {mask(k): flat(v) for k, v in counts.items() if k != 'errors'}
            result['journey_diagnosis']['databases']['errors'] = [mask(e) for e in counts.get('errors', [])][:6]
    journey = value.get('journey')
    if isinstance(journey, dict):
        result['journey'] = bounded_journey(journey)
    diagnosis = value.get('partner_diagnosis')
    if isinstance(diagnosis, dict):
        result['partner_diagnosis'] = bounded_diagnosis(diagnosis)
    handoff = value.get('initialization_handoff')
    if isinstance(handoff, dict) and isinstance(handoff.get('misp'), dict):
        misp = handoff['misp']
        result['misp_handoff'] = {'status': misp.get('status'), 'temporary_iam_user_absent': misp.get('temporary_iam_user_absent') is True,
                                  'licence_hash_present': bool(misp.get('key_sha256')), 'certificate_hash_present': bool(misp.get('certificate_sha256'))}
    return result


def plan_counts(path, limit=60):
    rows = [r for r in json.loads(path.read_bytes()).get('resource_changes', []) if r.get('mode') == 'managed']
    counts = collections.Counter('+'.join(r['change']['actions']) for r in rows)
    changed = [{'address': r['address'], 'actions': r['change']['actions']} for r in rows if r['change']['actions'] != ['no-op']]
    return {'managed_owners': len(rows), 'counts': dict(counts), 'changed': changed[:limit], 'changed_truncated': len(changed) > limit}


def summarize(logs):
    logs = Path(logs)
    result = {}
    stage_log = logs/'stage.log'
    lines = stage_log.read_text(errors='replace').splitlines() if stage_log.is_file() else []
    for line in reversed(lines):
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict):
            result['outcome'] = outcome(value)
            break
    if 'outcome' not in result:
        for line in reversed(lines):
            if FAILURE.match(line):
                result['failure'] = LONG_TOKEN.sub('<token>', line)[:1500]
                break
    work = logs/'commands'
    if (work/'review-result.json').is_file():
        result['review'] = json.loads((work/'review-result.json').read_text())
    if (work/'prepared-plan.json').is_file():
        result['plan'] = plan_counts(work/'prepared-plan.json')
    state = logging_state(logs)
    if state:
        result['logging_initializer'] = state
    return masked(result, public_facts.required())


def logging_state(logs):
    found = None
    for path in sorted(Path(logs).glob('commands/logging-initializer.json')) + sorted(Path(logs).glob('step*/commands/logging-initializer.json')):
        try:
            state = json.loads(path.read_bytes()).get('state')
        except (OSError, ValueError, AttributeError):
            state = 'unreadable'
        if state in LOGGING_STATES:
            found = state
    return found


# The only words a public summary may copy: this Kit's own states, actions and stages, digests and chain identifiers.
PUBLIC_WORDS = frozenset((
    'deploy reapply verify recover plan prepare-review inspect cleanup destroy apply chain diagnostics pause resume teardown capacity hosts observation rancher platform mosip '
    'esignet present absent running stopped succeeded failed unfinished not_checked unreadable verified started').split())
_PUBLIC_VALUE = re.compile(r'[0-9a-f]{64}|[0-9a-f]{40}|chain-[0-9]{6,20}')


def _own_fields():
    """The field names this file itself writes. Any other key was copied from somewhere."""
    return frozenset(re.findall(r"'([A-Za-z_]{1,60})'", Path(__file__).read_text(encoding='utf-8'))) | {'create', 'update', 'delete', 'no-op'}


def masked(value, public=False, fields=None):
    """Every string of the summary through the shared secret masker: it is printed to the Actions log. Where the log is public, nothing unknown is copied: numbers
    and flags stay, a string is kept only from the closed vocabulary and otherwise reduced to its known facts, and a key this file does not name is numbered."""
    if public and fields is None:
        fields = _own_fields()
    if isinstance(value, dict):
        result = {}
        for number, (key, item) in enumerate(value.items(), 1):
            if public and key not in fields:
                key = 'item %d' % number
            result[secret_text.mask_secrets(key) if isinstance(key, str) else key] = masked(item, public, fields)
        return result
    if isinstance(value, list):
        return [masked(item, public, fields) for item in value]
    if not isinstance(value, str):
        return value
    if public:
        return value if value in PUBLIC_WORDS or _PUBLIC_VALUE.fullmatch(value) else '; '.join(public_facts.facts(value)) or '<withheld>'
    return secret_text.mask_secrets(value)


VERIFYING_ACTIONS = ('deploy', 'reapply', 'verify', 'recover', 'chain')


def has_logging_setup(environment):
    """Only the reference profile deploys the logging setup Job. An environment that cannot be read counts as having it, so a warning is not lost."""
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
        import kit_environments
        return kit_environments.environment(environment, kit_environments.load())['profile'] == 'rdi-reference'
    except Exception:
        return True


def warnings(summary):
    state = summary.get('logging_initializer')
    if state in (None, 'succeeded'):
        return []
    if state == 'not_checked':
        return ['::warning title=Logging setup::The Elasticsearch policy and dashboard Job was NOT CHECKED: this run recorded no state for it, because '
                'verification did not run or did not reach the check. Nothing here says whether the Job succeeded; check kit-logging-init in cattle-logging-system.']
    return ['::warning title=Logging setup::The Elasticsearch policy and dashboard Job was %s at the latest verification. The stage result is unaffected; '
            'check the kit-logging-init Job in cattle-logging-system.' % state]


if __name__ == '__main__':
    if sys.argv[1] == '--logging-warning':             # --logging-warning LOGS [ENVIRONMENT]: a workflow that prints no summary of its own
        if not sys.argv[3:] or has_logging_setup(sys.argv[3]):
            for line in warnings({'logging_initializer': logging_state(sys.argv[2]) or 'not_checked'}):
                print(line)
    else:                                              # LOGS [STAGE ACTION ENVIRONMENT]
        value = summarize(sys.argv[1])
        stage, action, environment = (sys.argv[2:] + ['', '', ''])[:3]
        if stage in ('platform', 'mosip') and action in VERIFYING_ACTIONS and has_logging_setup(environment):
            value.setdefault('logging_initializer', 'not_checked')
        print(json.dumps(value, indent=2, sort_keys=True))
        for line in warnings(value):
            print(line)
