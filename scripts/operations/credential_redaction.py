"""Shared masking for live credential strings in bounded diagnostics."""
import re

import secret_text

SECRET_TEXT = re.compile(
    r'(?i)((?:pass(?:word|wd)?|secret|token|api[-_]?key|credential|authorization)[A-Za-z0-9_.-]{0,80}\s{0,40}[=:]\s{0,40})((?:bearer\s+)?\S+)'
    r'|(bearer\s+)[A-Za-z0-9._~+/=-]+|(AKIA|ASIA)[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----'
)
SENSITIVE_NAME = re.compile(r'pass(?:word|wd)?|passphrase|secret|token|api[-_]?key|credential|private[-_]?key|client[-_]?key[-_]?data|authorization|licen[cs]e[-_.]?key|misp[-_.]?key'
                            r'|(?<![A-Za-z])pin(?![A-Za-z])', re.I)
# Which entries DESCRIBE a credential instead of holding one is decided from keys alone, never from how a value is spelled. When in doubt a value is collected:
# masking too much costs a word in a log, masking too little publishes a credential.
# A key that is itself secret-named, outside any credential object, describes one when it ends like a name, a place, a count or the name of a field.
_DESCRIBING_NAME = re.compile(r'(?:^|[_.-])(?:name|names|namespace|host|hostname|port|path|file|filepath|url|uri|ref|refs|sha256|count|owners|references|status|at|type|kind|version|branch|enabled)$'
                              r'|(?:Name|Names|Namespace|Ref|Path|File|Url|VarsSecret)$|(?i:password_?key|token_?key)$|^(?i:existing\w{0,40}(?:secret|key)|secretname|secret_?keys)$')
# Inside an object that holds credentials, only these exact keys (and digests and counts) describe.
_DESCRIBING_ENTRY = frozenset({'name', 'namespace', 'kind', 'type', 'path', 'file', 'filepath', 'mountPath', 'url', 'uri', 'host', 'hostname', 'port', 'version', 'branch',
                               'enabled', 'sha256', 'source', 'count', 'environment', 'region', 'arn', 'secretName', 'optional', 'target', 'login', 'user', 'username',
                               'priority', 'fill_interval'})
_DESCRIBING_SUFFIX = re.compile(r'(?:_sha256|_count)$|^resources\.|PasswordKey$|^(?i:existing\w{0,40}(?:secret|key))$')
_LOGIN_SUFFIX = re.compile(r'(?:[_.]user|[_.]username)$')       # a login in a list of credentials; inside a secret or password object it may be keyed by one
_SECRET_PARENT = re.compile(r'(?i)passw|passphrase|secret|(?<![A-Za-z])pin(?![A-Za-z])')
_NUMBER_KEY = re.compile(r'(?i)password|passwd|passphrase|(?<![A-Za-z])pin(?![A-Za-z])')
# An object under such a key points at a credential held elsewhere.
_REFERENCE_PARENT = re.compile(r'(?:Ref|Refs|_ref|_refs)$|^(?i:existing\w{0,40}secret|valuefrom)$')
_ROUTE_KEYS = ('conf-secrets', 'credential', 'credentialrequest')      # service names in the routing inputs, whose value is a URL path


def _no_value(value):
    return str(value).lower() in ('', 'true', 'false', 'null', 'none')


# Lab-only switch (config `allow_sensitive_debug_logs`). A process turns it on explicitly at its entry point (`configure`); the default is off, so nothing masks
# less unless the configuration says so. When on, every application-level mask and redaction of diagnostic output is bypassed and the output may hold
# sensitive values. GitHub Actions applies its own secret masking to a run's log, which no application code can disable.
_SENSITIVE_DEBUG = False


def set_sensitive_debug(value):
    global _SENSITIVE_DEBUG
    if type(value) is not bool:
        raise ValueError('allow_sensitive_debug_logs must be true or false')
    _SENSITIVE_DEBUG = value


def sensitive_debug_enabled():
    return _SENSITIVE_DEBUG


def configure(config=None):
    """Read `allow_sensitive_debug_logs` from the kit configuration (invalid values raise), set the switch and return it."""
    import kit_environments
    set_sensitive_debug(kit_environments.allow_sensitive_debug_logs(config))
    return _SENSITIVE_DEBUG


def configure_or_protected():
    """`configure` for a diagnostic entry point: an invalid or refused value (true in a repository that is not private) keeps masking ON and says why, rather
    than stopping a diagnostic; a true value prints the notice to stderr. Returns whether masking is bypassed."""
    import sys
    try:
        enabled = configure()
    except ValueError as error:
        set_sensitive_debug(False)
        print('%s: diagnostic masking stays ON.' % error, file=sys.stderr, flush=True)
        return False
    if enabled:
        print(NOTICE, file=sys.stderr, flush=True)
    return enabled


NOTICE = ('SENSITIVE DEBUG LOGGING IS ENABLED (allow_sensitive_debug_logs): application masking of diagnostic output is OFF, so diagnostic logs and retained '
          'diagnostics may contain sensitive values. GitHub Actions may still mask its own registered secrets.')


def mask(text, values=()):
    """Mask explicit live values and common credential forms, preserving useful error text."""
    text = str(text)
    if _SENSITIVE_DEBUG:
        return text
    for value in sorted({v for v in values if isinstance(v, str) and v}, key=len, reverse=True):
        text = text.replace(value, '<redacted>')

    def replace(match):
        if match.group(1):
            return match.group(1) + '<redacted>'
        if match.group(3):
            return match.group(3) + '<redacted>'
        return '<redacted>'

    return SECRET_TEXT.sub(replace, secret_text.mask_secrets(text))


def _selector(node):
    """A Kubernetes-style `{name, key}` selector: its `key` names a field, it is not a value."""
    return 'key' in node and bool({'name', 'secretName'} & set(node)) and set(node) <= {'name', 'secretName', 'key', 'optional', 'namespace'}


def values_by_secret_name(value):
    """Collect the credential values of a document: everything inside an object or list whose key names a credential, and every secret-named entry elsewhere."""
    values = set()

    def visit(node, key='', held=False, numeric=False, strict=False):
        if isinstance(node, dict):
            selector = _selector(node)
            for name, child in node.items():
                name = str(name)
                if _REFERENCE_PARENT.search(name):
                    visit(child, name)
                    continue
                # A key holding `/` is a resource address (`Secret/namespace/name`), not the name of a credential.
                parent = isinstance(child, (dict, list)) and '/' not in name and bool(SENSITIVE_NAME.search(name))
                visit(child, name, (held or parent) and not (selector and name == 'key'), numeric or bool(_NUMBER_KEY.search(name)),
                      strict or (parent and bool(_SECRET_PARENT.search(name))))
        elif isinstance(node, list):
            for child in node:
                visit(child, key, held, numeric, strict)
        elif isinstance(node, (str, int, float)) and not isinstance(node, bool):
            text = str(node)
            if _no_value(text) or (re.fullmatch(r'-?[0-9]+', text) and not (numeric or _NUMBER_KEY.search(key))):
                return
            if key in _ROUTE_KEYS and text.startswith('/'):
                return
            if held:
                if key not in _DESCRIBING_ENTRY and not _DESCRIBING_SUFFIX.search(key) and (strict or not _LOGIN_SUFFIX.search(key)):
                    values.add(text)
            elif '/' not in key and SENSITIVE_NAME.search(key) and not _DESCRIBING_NAME.search(key):
                values.add(text)

    visit(value)
    return tuple(sorted(values, key=len, reverse=True))


def marked_values(values):
    """Values another rule already knows to be sensitive (Terraform's own marks): all of them, except flags, which would blank ordinary words."""
    return tuple(value for value in values if not _no_value(value))
