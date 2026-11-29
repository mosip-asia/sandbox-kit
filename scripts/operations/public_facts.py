"""What a PUBLIC run log may say about a failure: only words this Kit already knows.

No pattern can prove that a line of command output holds no secret, so in a repository that is not private nothing from the output is copied. A line is turned into
facts from fixed vocabularies: a known failure phrase (printed from the list below, not from the line), a built-in exception type, an HTTP status, a MOSIP or PKCS
error code, a Terraform resource address of a known provider, and the name and line of a file of this Kit. The full text stays in the protected diagnostics of
the workflows that retain it. A private repository or a local run shows masked lines instead (redact_log)."""
import builtins
from pathlib import Path
import re

KIT = Path(__file__).resolve().parents[2]
PHRASES = ('context deadline exceeded', 'timed out', 'timeout', 'connection refused', 'connection reset', 'no route to host', 'name resolution', 'no matches for kind',
           'cannot re-use a name', 'already exists', 'not found', 'access denied', 'accessdenied', 'permission denied', 'unauthorized', 'forbidden', 'imagepullbackoff',
           'errimagepull', 'crashloopbackoff', 'oomkilled', 'quota', 'throttl', 'insufficient capacity', 'no space left', 'certificate', 'handshake', 'job failed',
           'backofflimitexceeded', 'creation errored', 'installation failed', 'upgrade failed', 'verification failed', 'precondition', 'conflict', 'error acquiring the state lock')
EXCEPTIONS = frozenset(name for name in dir(builtins) if name.endswith(('Error', 'Exception'))) | {'CalledProcessError', 'TimeoutExpired', 'JSONDecodeError',
                                                                                              'ChainError', 'ClientError'}
_TYPE = re.compile(r'^[ \t]{0,40}(?:[a-z_]{1,40}\.){0,4}([A-Z][A-Za-z]{2,60})\b(?=:|[ \t]*$)')
_STATUS = re.compile(r'\bHTTP(?:/[0-9.]{1,4})?[ :]{1,3}([1-5][0-9]{2})\b')
_CODE = re.compile(r'\b(?:KER-[A-Z]{2,6}-[0-9]{3}|CKR_[A-Z_]{3,40})\b')
_ADDRESS = re.compile(r'(?<![\w.])(?:module\.[a-z0-9_]{1,60}\.){0,6}(?:aws|kubernetes|helm|terraform|random|tls|local|null)_[a-z0-9_]{1,60}\.[a-z_]{1,60}(?![\w])')
_PYTHON = re.compile(r'File "[^"]{0,400}?([A-Za-z0-9_]{1,80}\.py)", line ([0-9]{1,6})')
_TERRAFORM = re.compile(r'\bon [\w./-]{0,300}?([A-Za-z0-9_-]{1,80}\.tf) line ([0-9]{1,6})')
_files = {}


def _kit_file(name):
    if not _files:
        for pattern in ('scripts/**/*.py', 'terraform/**/*.tf'):
            _files.update({path.name: True for path in KIT.glob(pattern)})
    return name in _files


def facts(line):
    """The facts of one line, in a fixed order; empty when it holds none."""
    found = []
    stripped = line.lstrip(' \t│╷╵')
    if stripped.startswith('Error:'):
        found.append('Terraform or Helm error')
    kind = _TYPE.match(stripped)
    if kind and kind.group(1) in EXCEPTIONS:
        found.append(kind.group(1))
    lower = line.lower()
    found += [phrase for phrase in PHRASES if phrase in lower]
    found += ['HTTP ' + status for status in _STATUS.findall(line)]
    found += _CODE.findall(line)
    found += ['resource ' + address for address in _ADDRESS.findall(line)]
    found += ['%s line %s' % (name, number) for pattern in (_PYTHON, _TERRAFORM) for name, number in pattern.findall(line) if _kit_file(name)]
    return list(dict.fromkeys(found))[:12]


def summary(text, lines):
    """The last `lines` fact lines of `text`, each naming its line number, then how much was not shown."""
    rows = text.splitlines()
    described = ['log line %d: %s' % (number, '; '.join(found)) for number, found in ((n, facts(row)) for n, row in enumerate(rows, 1)) if found]
    return ['... %d log line(s); none is copied into a public log. Facts below; where this workflow retains diagnostics, they hold the masked full text.' % len(rows)] \
        + described[-lines:]


def text(value, environ=None):
    """`value` as a public log may show it: its known facts where the log is public, otherwise unchanged."""
    if not required(environ):
        return str(value)
    return '; '.join(facts(str(value))) or '<withheld>'


# Fields of a result that carry copied output, error or page text.
COPIED = ('error', 'errors', 'error_description', 'message', 'tail', 'body', 'body_prefix', 'page_title', 'headers', 'detail', 'reason_text')


def scrub(value, environ=None, copied=False):
    """A result structure for a public log: every string under a field that carries copied text becomes its facts. Everything else is unchanged, so a later step
    that reads the printed result still can."""
    if not required(environ):
        return value
    if isinstance(value, dict):
        return {key: scrub(item, environ, copied or str(key) in COPIED) for key, item in value.items()}
    if isinstance(value, list):
        return [scrub(item, environ, copied) for item in value]
    return text(value, environ) if copied and isinstance(value, str) else value


def required(environ=None):
    """True wherever the log may be read by the public: any run inside Actions whose repository is not known to be private."""
    import kit_environments
    return kit_environments.repository_visibility(environ) not in kit_environments.SENSITIVE_DEBUG_VISIBILITIES
