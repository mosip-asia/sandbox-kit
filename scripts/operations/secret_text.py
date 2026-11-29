"""The one pattern masker for secrets in free text, used by every printed and retained diagnostic.

It removes secret VALUES and leaves the rest: nothing is shortened or dropped, quoting stays so JSON keeps parsing, and the words of an error survive. Every
expression has bounded repetition around a literal anchor, so a multi-megabyte log is handled in linear time.

Limit: a value is recognised by its shape or by the name beside it. A generated value printed with no secret-like name near it ("the password is X", a
positional argument) is not recognised; pass it as a live value."""
import re

MARK = '<redacted>'

# A complete block holds only base64, white space, escaped newlines and header lines; a cut block ends at the first line that is not base64. A message that
# merely mentions a BEGIN header therefore removes nothing.
_PEM_HEAD = r'-----BEGIN [A-Z0-9 ]{1,40}-----'
_PEM_BREAK = r'(?:\\[rn]|\r?\n)'
# A log line prefix: `[pod/container]`, a timestamp, or a list, quote or diff mark.
_PEM_PREFIX = r'(?:(?:\[[^\]\r\n]{0,200}\]|\d{4}-\d\d-\d\d[T ][0-9:.,+]{5,25}Z?|[-|>+~])[ \t]{1,8}){0,3}'
_PEM_LINE = (r'(?:[ \t]{0,40}' + _PEM_PREFIX + r'(?:[A-Za-z0-9+/=]{1,200}|(?:Proc-Type|DEK-Info|Comment|Version|Charset):[^\r\n\\]{0,200})[ \t]{0,8}'
             r'(?=' + _PEM_BREAK + r'|-----END|["\']|$)|[ \t]{0,40}(?=' + _PEM_BREAK + r'))')
_PEM_FOOT = r'-----END [A-Z0-9 ]{1,40}-----'
_PEM = (
    re.compile(_PEM_HEAD + r'[A-Za-z0-9+/= \t\r\n\\]{0,20000}?' + _PEM_FOOT),
    re.compile(_PEM_HEAD + r'(?:' + _PEM_BREAK + _PEM_LINE + r')+(?:(?:' + _PEM_BREAK + r')?[ \t]{0,40}' + _PEM_PREFIX + _PEM_FOOT + r')?', re.M),
)

_SHAPES = (
    (re.compile(r'(?i)\b(bearer|basic)[ \t]+(?!<)[A-Za-z0-9._~+/=-]{6,}'), r'\1 ' + MARK),
    (re.compile(r'(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*'), '<jwt removed>'),
    (re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'), '<aws key id removed>'),
    (re.compile(r'\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}'), MARK),
    (re.compile(r'\bK10[0-9a-f]{20,200}::[^\s"\'<>]{1,200}'), MARK),
    # user:password@ in any URL, the user name optional (redis://:password@host)
    # the password runs to the LAST `@` before the host, so one holding `/` or `@` is removed whole; `host:8080/path@x` is a port, not a password
    (re.compile(r'([a-z][a-z0-9+.-]{0,30}://[^\s/:@"\'\\]{0,200}:)(?!<redacted>@)(?!\d{1,5}/)[^\s"\'\\]{1,400}@(?=[^\s/@"\'?#\\]{1,255}(?:[:/?#\s"\'\\,;)]|$))'), r'\1' + MARK + '@'),
    (re.compile(r'(?i)([?&](?:x-amz-signature|x-amz-credential|x-amz-security-token|signature|sig|access_token|refresh_token|id_token|token|code|otp|password|secret|key)=)(?!<)[^&\s"\'<>\\]+'),
     r'\1' + MARK),
    (re.compile(r'((?<!\S)(?:-u|--user)[ \t]+[^\s:"\'\\]{1,100}:)(?!<redacted>)[^\s"\'\\]{1,400}'), r'\1' + MARK),
    # a flag and its value, quoted or not, also as two entries of an argument list
    (re.compile(r'(?i)((?<![\w-])--?(?:[a-z]{1,20}-){0,3}(?:password|passwd|pass|token|secret|pin)(?:\\?["\'][ \t]{0,8},[ \t\r\n]{0,40}|[ \t]{1,8})(?:\\?["\'])?)(?![<$"\'\\ ,}-])[^\s"\'\\\]]{1,4000}'),
     r'\1' + MARK),
    # an upper-case environment entry as `kubectl describe` prints it: the whole rest of the line is the value
    (re.compile(r'(?m)^([ \t]{0,40}[A-Z0-9_]{0,60}(?:PASSWORD|PASSWD|SECRET|TOKEN|_PASS|_PIN|SECRET_KEY)(?:_KEY)?:[ \t]{1,40})(?![<(\s"\'|>\[{$])(?!(?:Error|error|\d{1,3}) )[^\r\n]{1,4000}'),
     r'\1' + MARK),
    # a sentence that states the value
    (re.compile(r'(?i)(\b(?:password|passwd|passphrase|pin)[ \t]{1,8}(?:is|was)[ \t]{1,8})(?!<)(?!(?:not|no|invalid|incorrect|required|missing|empty|expired|wrong|too|a|an|the|set|unset|being|already|still|unknown)\b)[^\s,;"\'\\]{1,400}'),
     r'\1' + MARK),
    (re.compile(r'(?i)(\bpassword[ \t]+E?\')(?!<redacted>)(?:[^\'\r\n]|\'\'){1,400}(\')'), r'\1' + MARK + r'\2'),
    (re.compile(r'(?i)(<(password|passwd|secret|token)>)(?!<redacted>)[^<\r\n]{1,400}(</\2>)'), r'\1' + MARK + r'\3'),
    (re.compile(r'(?i)(\bauthorization["\']?[ \t]{0,4}[:=][ \t]{0,4}["\']?(?:token|apikey|digest)[ \t]+)(?!<)[^\s"\',}]{1,400}'), r'\1' + MARK),
)

_COOKIE_LINE = re.compile(r'(?i)\b(?:set-)?cookie["\']?[ \t]{0,4}:[^\r\n]{1,2000}')
_COOKIE_VALUE = re.compile(r'([A-Za-z0-9_.-]{1,100}=)(?!<redacted>)([^;\s"\',\\]{1,1000})')

_WORDS = (r'(?:password|passwd|pwd|secret(?:[_-]?key)?|token|api[_-]?key|private[_-]?key|preshared[_-]?key|access[_-]?key|root[_-]?key|credential|authorization'
          r'|misp[_-]?key|licen[cs]e[_-]?key|dockerconfigjson|client[_-]?key[_-]?data|client[_-]?certificate[_-]?data|certificate[_-]?authority[_-]?data'
          r'|(?<![A-Za-z])(?:pass|pin)(?![A-Za-z])|(?<=["\'])auth(?=["\']))')
_WORD = re.compile(r'(?i)' + _WORDS)
# After the word: the rest of the name, an optional closing quote (plain or JSON-escaped), then the separator.
_AFTER = re.compile(r'(?P<rest>[\w.\[\]-]{0,80}?)(?P<close>(?:\\?["\'])?\]?)(?P<sep>[ \t]{0,40}(?:=>|:=|[:=])[ \t]{0,40})')
_REST = re.compile(r'[\w.\[\]-]{0,80}')
# Names that describe a secret-named object and are not its value.
_NOT_A_VALUE_NAME = re.compile(r'(?i)(?:name|names|ref|refs|type|kind|exception|error|seconds|file|filepath|path|dir|count|length|expiry|expiration|url|uri|endpoint|'
                               r'policy|enabled|required|present|version|sha256|_at|_id)s?$')
_PLACEHOLDER = re.compile(r'(?i)(?:<(?:redacted|nil|none|no value|set to the key|set|sensitive|unset|live value|pem removed|jwt removed|blob removed|removed|private path|aws key id removed)\b[^>\r\n]{0,200}>'
                          r'|<set to the key|\((?:sensitive value|sensitive|known after apply)\)|(?:(?:null|true|false|none|nil)|\$\{[^}\s]{0,200}\}|\$\([^)\s]{0,200}\)|\{\{[^}\r\n]{0,200}\}\})(?![^\s,;}\]"\'\\]))')
# Terraform progress after a resource address that happens to contain a secret word: the whole rest of the line is progress text.
_PROGRESS = re.compile(r'(?:(?:Creating|Reading|Destroying|Modifying|Refreshing state|Importing)\.\.\.|(?:Creation|Read|Destruction|Modifications) complete after [0-9hms]{1,20}'
                       r'|Still [a-z]{1,20}\.\.\.|Creation errored|Provisioning with [^\r\n]{1,80}\.\.\.)(?:[ \t]{0,8}\[[^\]\r\n]{0,300}\])?[ \t]{0,8}(?=\r|\n|$)')
_QUOTED = {quote: re.compile(quote + r'(?P<body>(?:\\.|[^\\\r\n' + quote + r']){0,100000})' + quote) for quote in ('"', "'")}
_ESCAPED = re.compile(r'(?P<open>\\["\'])(?P<body>(?:(?!\\["\'])[^\r\n]){0,4000}?)(?P<end>\\["\'])')
_BARE = re.compile(r'(?:\{[a-z0-9]{1,20}\})?[^\s,"\'}\]\[{\\]{1,4000}')
_ASSIGNED = re.compile(r'[^\s"\'\\]{1,4000}')                  # after `=` everything up to white space or a quote belongs to the value
_ARROW = re.compile(r'[ \t]{0,8}->[ \t]{0,8}')
_OLD = re.compile(r'(?:"[^"\r\n]{0,4000}"|\([^)\r\n]{0,60}\)|[^\s"]{1,400})[ \t]{0,8}->[ \t]{0,8}')
_BLOCK = re.compile(r'[|>][+-]?[0-9]?[ \t]{0,40}(?=\r?\n)')
_OWN_LINE = re.compile(r'[ \t]{0,200}(?:- )?["\']?[\w.-]{0,80}')
_NEXT_LINE = re.compile(r'\r?\n[ \t]{1,200}(?!- )(?P<body>[^\s:"\'{}\[\]<]{1,4000})[ \t]{0,40}(?=\r?\n|$)')
_BETWEEN = re.compile(r'[ \t]{0,8}[,}\]][ \t]{0,8}')
_STRUCTURE = re.compile(r'(?:\{|\[[ \t\r\n]{0,40}\{)(?=[ \t\r\n]{0,40}(?:\\?["\']|\}|\{|\r|\n))')      # an object, or a list of objects
# Strings are matched whole, empty ones included, so a closing quote never opens the next one. The second form is JSON held inside a JSON string.
_PLAIN_TOKEN = re.compile(r'(?P<string>"(?:\\.|[^"\\\r\n]){0,100000}"|\'(?:\\.|[^\'\\\r\n]){0,100000}\')|(?P<bracket>[{}\[\]])')
_ESCAPED_TOKEN = re.compile(r'(?P<string>\\"(?:(?!\\")[^\r\n]){0,100000}\\")|(?P<bracket>[{}\[\]])')
_IS_KEY = re.compile(r'[ \t]{0,8}[:=]')
_KEPT_MEMBER = re.compile(r'(?:name|type|kind|namespace|error|error_description|message|reason|status|code)\\?["\']?[ \t]{0,8}[:=][ \t]{0,8}$')
_STRUCTURE_LIMIT = 2000000


def _structure(text, position):
    """(end, [(start, end, replacement)]) for the object or list at `position`: every string VALUE inside it, at any depth. Keys, empty strings and the
    entries that say what an item is stay. `end` is None when it does not close within the limit; nothing is replaced then."""
    first = re.search(r'\\?["\']', text[position:position + 200])
    token = _ESCAPED_TOKEN if first and first.group(0) == '\\"' else _PLAIN_TOKEN
    quote = 2 if token is _ESCAPED_TOKEN else 1
    depth, changes = 0, []
    for found in token.finditer(text, position, position + _STRUCTURE_LIMIT):
        if found.group('bracket'):
            depth += 1 if found.group('bracket') in '{[' else -1
            if depth <= 0:
                return found.end(), changes
            continue
        start, end = found.start() + quote, found.end() - quote
        body = text[start:end]
        if (body and not _IS_KEY.match(text, found.end()) and not _PLACEHOLDER.match(body)
                and not _KEPT_MEMBER.search(text, max(position, found.start() - 60), found.start())):
            changes.append((start, end, MARK))
    return None, []


def _structures(text):
    """Mask what a secret-named object or list holds. The keyed rules still run over the same text afterwards, for the numbers and bare words in it."""
    pieces, done, skip = [], 0, 0
    for word in _WORD.finditer(text):
        if word.start() < skip:
            continue
        after = _AFTER.match(text, word.end())
        if not after or not _STRUCTURE.match(text, after.end()):
            continue
        end, changes = _structure(text, after.end())
        if end is None:
            skip = after.end() + _STRUCTURE_LIMIT        # do not rescan the same unclosed stretch for every later key
            continue
        skip = end
        for start, stop, replacement in changes:
            pieces += [text[done:start], replacement]
            done = stop
    pieces.append(text[done:])
    return ''.join(pieces)


_ITEM = re.compile(r'(\\?["\'])(?:(?!\\?["\'])[^\r\n]){1,4000}\1')      # one quoted list entry, its quotes possibly JSON-escaped
_LIST = re.compile(r'\[(?P<body>[^\]\[{}]{0,4000})\]')
# After `name: `, these begin an error message rather than a value: "invalid token: signature is expired", "fetch token: Post ..."
_MESSAGE = re.compile(r'(?:(?i:signature|error|unable|failed|cannot|could|invalid|expired|missing|unauthorized|forbidden|authentication|permission|denied|timed|timeout|open|not|no|jwt|creation)|Post|Get|Put|Delete)(?=[.,]|[ \t]+\S|[ \t]*(?:\r|\n|$|"))'
                      r'|(?i:error)(?![\w-])|\d{1,3}(?=[ \t]+[A-Za-z])|[\w./-]{1,200}(?=[ \t]+not found\b)')


def _value(text, position, quoted_key, separator=':'):
    # (start, end, replacement) of the value at `position`, or None when what is there is not a secret value. `quoted_key` is the key's closing quote when the
    # key is a JSON string, so that a bare value is replaced by a string.
    if _PLACEHOLDER.match(text, position):
        return None
    escaped = _ESCAPED.match(text, position)
    if escaped:
        body = escaped.group('body')
        if not body or _PLACEHOLDER.match(body):
            return None
        return escaped.start('body'), escaped.end('body'), MARK
    if text[position:position + 1] in ('"', "'"):
        found = _QUOTED[text[position]].match(text, position)
        if found:
            body = found.group('body')
            if not body or _PLACEHOLDER.match(body) or _BETWEEN.fullmatch(body):      # `"Enter password: ", "next"`: that quote closed a string
                return None
            return found.start('body'), found.end('body'), MARK
        position += 1                                   # an unterminated quote: mask the word after it
    listed = _LIST.match(text, position)
    if listed:
        body = listed.group('body')
        masked = _ITEM.sub(lambda m: m.group(1) + MARK + m.group(1), body)
        if masked != body:
            return listed.start('body'), listed.end('body'), masked
        if separator != '=':
            return None
    bare = (_ASSIGNED if separator == '=' else _BARE).match(text, position)
    if not bare:
        return None
    token = bare.group(0).rstrip(';,')
    if not token or _PLACEHOLDER.match(token) or token.endswith(':'):       # "credential: exec: ..." names the next field
        return None
    if separator == ':' and not quoted_key and _MESSAGE.match(text, position):
        return None
    return position, position + len(token), quoted_key + MARK + quoted_key


def _block(text, line_start, after):
    # The indented lines of a YAML block value (`password: |`).
    indent = len(text[line_start:after]) - len(text[line_start:after].lstrip(' '))
    start = text.find('\n', after) + 1
    end = start
    while end < len(text):
        stop = text.find('\n', end)
        stop = len(text) if stop < 0 else stop
        line = text[end:stop]
        if line.strip() and len(line) - len(line.lstrip(' ')) <= indent:
            break
        end = stop + 1
    body = text[start:end].rstrip('\n')
    if not body.strip() or body.strip() == MARK:
        return None
    first = body.split('\n', 1)[0]
    return start, start + len(body), ' ' * (len(first) - len(first.lstrip(' '))) + MARK


def _assignments(text):
    pieces, done = [], 0
    for word in _WORD.finditer(text):
        if word.start() < done:
            continue
        after = _AFTER.match(text, word.end())
        if not after:
            continue
        name = word.group(0) + _REST.match(text, word.end()).group(0).rstrip('].')
        if _NOT_A_VALUE_NAME.search(name):
            continue
        position = after.end()
        separator = after.group('sep').strip()
        if separator == ':' and _PROGRESS.match(text, position):
            continue
        close = after.group('close').rstrip(']')
        quoted_key = close if separator == ':' and close and text[position:position + 1] not in ('"', "'", '\\') else ''
        newline = text.rfind('\n', max(0, word.start() - 400), word.start())
        line_start = newline + 1 if newline >= 0 or word.start() <= 400 else None
        own_line = line_start is not None and _OWN_LINE.fullmatch(text, line_start, word.start())
        span = None
        if _BLOCK.match(text, position):
            span = _block(text, line_start, position) if own_line else None
        elif separator == ':' and text[position:position + 1] in ('\r', '\n'):
            below = _NEXT_LINE.match(text, position) if own_line else None
            if below and not _PLACEHOLDER.match(below.group('body')) and not _MESSAGE.match(below.group('body')):
                span = below.start('body'), below.end('body'), MARK
        else:
            span = _value(text, position, quoted_key, separator)
        if span and span[0] >= done:
            start, end, replacement = span
            pieces += [text[done:start], replacement]
            done = end
            arrow = _ARROW.match(text, done + (1 if text[done:done + 1] in ('"', "'") else 0))      # a Terraform change: old -> new
        else:
            arrow = _OLD.match(text, position)              # the old value is a placeholder: the new one may not be
        if arrow:
            changed = _value(text, arrow.end(), '')
            if changed and changed[0] >= done:
                pieces += [text[done:changed[0]], changed[2]]
                done = changed[1]
    pieces.append(text[done:])
    return ''.join(pieces)


# Kubernetes environment entries: the secret is under `value`, the secret-like word under `name`.
_NAMED = r'[\w.-]{0,80}?(?i:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|_pass|_pin)[\w.-]{0,40}'
_ENV = (
    re.compile(r'(\bname:[ \t]{1,8}["\']?' + _NAMED + r'["\']?[ \t]{0,8}\r?\n[ \t]{0,40}value:[ \t]{1,8}["\']?)(?!<redacted>)([^\r\n"\']{1,4000})'),
    re.compile(r'(\\?"type\\?"[ \t]{0,4}:[ \t]{0,4}\\?"(?:password|secret)\\?"[^{}\r\n]{0,200}?\\?"value\\?"[ \t]{0,4}:[ \t]{0,4}\\?")(?!<redacted>)((?:(?!\\?")[^\r\n]){1,4000})'),
    re.compile(r'(\\?"name\\?"[ \t]{0,4}:[ \t]{0,4}\\?"' + _NAMED + r'\\?"[ \t\r\n]{0,40},[ \t\r\n]{0,40}\\?"value\\?"[ \t]{0,4}:[ \t]{0,4}\\?")(?!<redacted>)((?:(?!\\?")[^\r\n]){1,4000})'),
)


_VALUE_FIRST = re.compile(r'(\\?"value\\?"[ \t]{0,4}:[ \t]{0,4}\\?")(?!<redacted>)((?:(?!\\?")[^\r\n]){1,4000}?)(?=\\?"[ \t\r\n]{0,40},[ \t\r\n]{0,40}\\?"name\\?"[ \t]{0,4}:[ \t]{0,4}\\?"' + _NAMED + r'\\?")')


def mask_secrets(text):
    for pattern in _PEM:
        text = pattern.sub('<pem removed>', text)
    for pattern, replacement in _SHAPES:
        text = pattern.sub(replacement, text)
    text = _COOKIE_LINE.sub(lambda line: _COOKIE_VALUE.sub(lambda m: m.group(0) if m.group(1).lower() in ('path=', 'domain=', 'max-age=', 'expires=', 'samesite=') else m.group(1) + MARK, line.group(0)), text)
    for pattern in _ENV:
        text = pattern.sub(lambda m: m.group(1) + MARK, text)
    text = _VALUE_FIRST.sub(lambda m: m.group(1) + MARK, text)
    return _assignments(_structures(text))
