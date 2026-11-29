"""Redaction, size limits and failure isolation shared by every diagnostic that can reach a public Actions log or the store.

Three rules, applied here once so each diagnostic does not re-invent them:

* Redaction. Private keys and certificates, kubeconfig credential fields, passwords, tokens, bearer and JWT strings, cloud
  keys, long encoded blobs, URL query strings and fragments, and private filesystem paths are replaced before text is retained
  or printed. A 40- or 64-character hex string (a commit or SHA-256 digest) is kept: digests are the point of the evidence.
  Known live values (for example generated credentials) can be passed in and are masked wherever they appear.
* Bounds. Every line, every list of lines and every summary has a hard size limit, and an oversized JSON document is replaced
  by its digest and size rather than truncated into something misleading.
* Isolation. A diagnostic step that raises is recorded as `could_not_run` with a fixed class label, never with the exception
  text (which can hold a value), and never propagates: a diagnostic can report that it failed but cannot stop recovery,
  teardown, inventory or release.
"""
import hashlib
import json
import re

import credential_redaction
import secret_text

MAX_LINE = 300
MAX_LINES = 80
MAX_SUMMARY_BYTES = 8 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024
STEP_STATUS = ('ok', 'skipped', 'could_not_run')

_HEX_DIGEST = r'(?:[0-9a-f]{40}|[0-9a-f]{64})'
# The query group is optional so a long run of address characters is consumed once, not rescanned from every position.
_QUERY = re.compile(r'(https?://[^\s?#"\'<>\\]*)([?#](?:<redacted>|[^\s"\'<>\\])*)?')
_PRIVATE_PATH = re.compile(r'(?:/home/runner|/Users/[^/\s]+|/var/folders|/private/tmp|/tmp|/etc/(?:rancher|wireguard|kubernetes)|/root|/var/lib/rancher)/[^\s"\'<>:,;]*')
_BLOB = re.compile(r'(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{60,}={0,2}')
_PUBLIC_HEX = re.compile(r'(?://)?(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})')    # a container ID (`containerd://...`) or a certificate thumbprint


_IDENTIFIER = re.compile(r'[a-z0-9]+(?:[-_][a-z0-9]+)*')


def _benign_token(token):
    """A long token that is evidence, not a secret: a commit or SHA-256 hex digest, or a lowercase identifier (a Kubernetes pod or release
    name). Base64 and other mixed-case or `+`/`/` strings of this length are treated as encoded secret material."""
    if re.fullmatch(_HEX_DIGEST, token):
        return True
    if re.fullmatch(r'[0-9a-f]+', token):          # long hex that is not a commit or SHA-256 digest: key material, not a name
        return False
    return bool(_IDENTIFIER.fullmatch(token) and not token.isdigit())


_RELATIVE_PATH = re.compile(r'(?:[a-z0-9_-]{1,100}/){1,8}[a-z0-9_-]{1,120}')    # a lowercase file name such as `workloads/main-...-log`


def _path_like(token):
    """A file or URL path: a lowercase relative one, or (whatever its letter case) one starting with `/` with at least three short segments and no `+` or `=`."""
    if _RELATIVE_PATH.fullmatch(token):
        return True
    parts = [part for part in token.split('/') if part]
    return token.startswith('/') and len(parts) >= 3 and all(len(part) <= 48 for part in parts) and not set(token) & set('+=')


def _kept_blob(match):
    token = match.group(0)
    return token if _benign_token(token) or _PUBLIC_HEX.fullmatch(token) or _path_like(token) else '<blob removed>'


_COMPOUND = re.compile(r'[\s"\',;{}\[\]()<>=:\\]')


def _live(text, values):
    for value in values:
        if value.isdigit() and value in text:      # a number as a whole number, and a string where JSON expects a value
            text = re.sub(r'([:\[,][ \t]{0,8})-?' + value + r'(?=[ \t\r\n]{0,8}[,\]}])', r'\1"<live value>"', text)
            text = re.sub(r'(?<![A-Za-z0-9.])' + value + r'(?![A-Za-z0-9]|\.[0-9])', '<live value>', text)
        elif len(value) >= 6:
            text = text.replace(value, '<live value>')
        elif value in text:                        # a short value only as a whole word, so it cannot cut through other text
            text = re.sub(r'(?<![A-Za-z0-9])' + re.escape(value) + r'(?![A-Za-z0-9])', '<live value>', text)
    return text


def _masked(text, live_values):
    values = sorted({v for v in live_values or () if isinstance(v, str) and len(v) >= 4}, key=len, reverse=True)
    # A value the patterns would split goes first. A plain word goes after them: replacing it first could remove the label (`password=...`) a pattern reads.
    text = _live(text, [v for v in values if _COMPOUND.search(v)])
    return _live(secret_text.mask_secrets(text), [v for v in values if not _COMPOUND.search(v)])


def redact(text, live_values=()):
    """`text` for a PUBLIC place: secrets and live values masked, and URL queries, private paths and long blobs removed."""
    text = text if isinstance(text, str) else str(text)
    if credential_redaction.sensitive_debug_enabled():
        return text                          # lab-only: application masking is off (allow_sensitive_debug_logs)
    text = _QUERY.sub(lambda m: m.group(1) + ('?<removed>' if m.group(2) else ''), _masked(text, live_values))
    text = _PRIVATE_PATH.sub('<private path>', text)
    return _BLOB.sub(lambda m: m.group(0) if _benign_token(m.group(0)) else '<blob removed>', text)


def protect(text, live_values=()):
    """A RETAINED diagnostic's text: the live values, secrets and long encoded blobs masked. Paths, URLs and everything else stay, because the encrypted store is
    read to find a cause and MOSIP recovery reads the retained stage log's traceback. Nothing is shortened or dropped. In the unmasked diagnostic mode the text
    is returned unchanged."""
    text = text if isinstance(text, str) else str(text)
    if credential_redaction.sensitive_debug_enabled():
        return text
    return _BLOB.sub(_kept_blob, _masked(text, live_values))


def sanitize_url(url):
    """scheme://host/path only: query, fragment, user info and port credentials are dropped."""
    if credential_redaction.sensitive_debug_enabled():
        return str(url or '')
    match = re.match(r'^(https?)://(?:[^@/\s]*@)?([A-Za-z0-9.-]+)(?::\d+)?(/[^?#\s]*)?', str(url or ''))
    return '%s://%s%s' % (match.group(1), match.group(2), match.group(3) or '/') if match else ''


def bound_lines(text, live_values=(), max_lines=MAX_LINES, max_line=MAX_LINE):
    """The last `max_lines` lines, each redacted and cut to `max_line`; the count of dropped lines is reported, not hidden."""
    lines = redact(text, live_values).splitlines()
    dropped = max(0, len(lines) - max_lines)
    kept = [line[:max_line] for line in lines[-max_lines:]]
    return ([('... %d earlier line(s) not shown' % dropped)] if dropped else []) + kept


def fixed_label(value, default='unspecified'):
    """A reason or phase label: lowercase words and underscores only, so it can never carry a value."""
    return value if isinstance(value, str) and re.fullmatch(r'[a-z][a-z0-9_.:-]{0,59}', value) else default


SECRET_KEY = re.compile(r'(?i)(?:^|[_.-])(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|credentials|authorization|auth|bearer|session[_-]?key|access[_-]?key|client[_-]?key[_-]?data|client[_-]?certificate[_-]?data|certificate[_-]?authority[_-]?data|kubeconfig|passphrase)s?(?:$|[_.-])')
# Keys that carry evidence about a secret-named object (names, counts, sources, digests), never the secret itself.
EVIDENCE_KEYS = frozenset({'source', 'present', 'names', 'count', 'status', 'name', 'kind', 'generation', 'observed', 'expected', 'missing', 'listed', 'objects'})
EVIDENCE_SUFFIXES = ('_sha256', '_count', '_at', '_ids', '_names', '_status')


def _evidence_key(key):
    return key in EVIDENCE_KEYS or str(key).endswith(EVIDENCE_SUFFIXES)


def redact_structure(value, live_values=(), under_secret=False, key=None):
    """`value` with secrets removed *before* it is serialized, so the result is always valid JSON.

    Strings are redacted as text (keys, tokens, PEM, URL queries, paths, blobs, live values). A leaf under a secret-named key
    (`password`, `token`, ...) is replaced whatever its type, numbers included. Inside a secret-named *container* (a `credentials`
    object), a leaf is kept only when its own key marks it as evidence (a name list, a count, a source, a digest); any other leaf is
    replaced, so a nested secret cannot ride along under an innocent key."""
    if credential_redaction.sensitive_debug_enabled():
        return value
    secret_here = bool(key is not None and SECRET_KEY.search(str(key)))
    if isinstance(value, dict):
        return {redact(str(k), live_values): redact_structure(v, live_values, under_secret or secret_here, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_structure(v, live_values, under_secret, key) for v in value]
    if value is None:
        return value
    # A boolean (or number) under a secret-named key is replaced like any other leaf: `password: true` still says something.
    if secret_here and not _evidence_key(key):
        return '<redacted>'
    if under_secret and key is not None and not _evidence_key(key):
        return '<redacted>'
    if isinstance(value, (bool, int, float)):
        return value
    return redact(value, live_values)


def cap_json(value, max_bytes=MAX_ARTIFACT_BYTES, live_values=()):
    """Canonical JSON bytes of the redacted structure, or a small marker holding the digest and size when over the limit.
    Redaction is structural, not a regex over the serialized text, so the output always parses."""
    raw = json.dumps(redact_structure(value, live_values), sort_keys=True, indent=1, default=str).encode()
    if len(raw) <= max_bytes:
        return raw + b'\n'
    marker = {'truncated': True, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'limit': max_bytes}
    return (json.dumps(marker, sort_keys=True) + '\n').encode()


# --- Public summaries: fields, not patterns -------------------------------------------------------------------------------------
# Regexes cannot recognise an unknown secret: a long lowercase password looks exactly like a Kubernetes name. So a public summary is
# built only from fields whose source cannot carry a secret (our own constants, enumerations, digests, counts, timestamps, ids), each
# checked against the shape that field must have; anything else prints as `?`. Free text (log lines, event messages, error text, pod
# names) is never a public-summary field. Redaction and live-value masking are a second layer for the protected store, not the guarantee.
_SHAPES = {
    'digest': re.compile(r'[0-9a-f]{64}'), 'commit': re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})'), 'chain': re.compile(r'chain-[0-9]{6,20}'),
    'generation': re.compile(r'gen-[0-9a-f]{8,32}'), 'int': re.compile(r'[0-9]{1,12}'), 'timestamp': re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z'),
    'label': re.compile(r'[a-z][a-z0-9_.:-]{0,59}'), 'environment': re.compile(r'[a-z][a-z0-9-]{0,38}[a-z0-9]'),
}


def field(kind, value, allowed=None):
    """`value` as a public-summary field of `kind` (a shape above), or of an enumerated set `allowed`; `?` for anything else."""
    if value is None:
        return '-'
    text = str(value)
    if allowed is not None:
        return text if text in allowed else '?'
    pattern = _SHAPES.get(kind)
    return text if pattern is not None and pattern.fullmatch(text) else '?'


def short_digest(value):
    text = field('digest', value)
    return text[:12] if text != '?' else '?'


def public_lines(lines, max_bytes=MAX_SUMMARY_BYTES, live_values=()):
    """Redacted, line-bounded text for a public log or step summary, within `max_bytes` in total."""
    out, used = [], 0
    for line in lines:
        clean = redact(str(line), live_values)[:MAX_LINE]
        if used + len(clean) + 1 > max_bytes:
            out.append('... summary truncated at %d bytes' % max_bytes)
            break
        out.append(clean)
        used += len(clean) + 1
    return '\n'.join(out)


class Recorder:
    """Which diagnostic steps ran, were skipped, or could not run, and why, with fixed labels only."""
    def __init__(self):
        self.steps = []

    def add(self, step, status, reason=None):
        if status not in STEP_STATUS:
            raise ValueError('Unknown step status')
        self.steps.append({'step': fixed_label(step, 'step'), 'status': status, **({'reason': fixed_label(reason)} if reason else {})})

    def skip(self, step, reason):
        self.add(step, 'skipped', reason)

    def run(self, step, fn, default=None):
        """Run one diagnostic step. A failure is recorded (class name only) and swallowed; the caller carries on."""
        try:
            value = fn()
        except Exception as error:                       # a diagnostic must never raise into recovery, teardown, inventory or release
            name = re.sub(r'[^a-z0-9]+', '_', type(error).__name__.lower())[:40] or 'error'
            self.add(step, 'could_not_run', 'error:' + name)
            return default
        self.add(step, 'ok')
        return value

    def report(self):
        problems = [s for s in self.steps if s['status'] != 'ok']
        return {'steps': list(self.steps), 'not_ok': len(problems), 'collection_complete': not any(s['status'] == 'could_not_run' for s in self.steps), 'skipped_or_failed': [s['step'] + ':' + s['status'] for s in problems][:40]}
