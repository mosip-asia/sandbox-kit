"""Scan public material for generated or external secret values and common encodings of them.

Public material is anything that may be printed or uploaded: run logs, job summaries, sanitized plan summaries
and reviews marked non-private. The scan is evidence, not proof that no derived form remains. Results name the
source, the secret's label and the encoding only; a value is never returned or printed.
"""
import base64
import binascii
import json
import re
from urllib.parse import quote

MIN_LENGTH = 8


def flatten(value, prefix=''):
    """Yield (label, string) for every string leaf of a nested credential bundle; labels hold field names only."""
    if isinstance(value, dict):
        for key in sorted(value):
            yield from flatten(value[key], prefix + '.' + str(key) if prefix else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from flatten(item, '%s[%d]' % (prefix, index))
    elif isinstance(value, str):
        yield prefix, value


def encodings(value):
    raw = value.encode()
    forms = {
        'raw': value,
        'base64': base64.b64encode(raw).decode(),
        'base64url': base64.urlsafe_b64encode(raw).decode(),
        'hex': binascii.hexlify(raw).decode(),
        'url': quote(value, safe=''),
        'json': json.dumps(value)[1:-1],
    }
    for name, form in list(forms.items()):
        if name.startswith('base64'):
            forms[name + '_unpadded'] = form.rstrip('=')
    return forms


def scan(secrets, sources):
    """`secrets`: {label: value} or a nested bundle. `sources`: {name: text}. Returns sorted findings."""
    values = dict(flatten(secrets)) if not (isinstance(secrets, dict) and all(isinstance(v, str) for v in secrets.values())) else dict(secrets)
    findings = set()
    for label, value in values.items():
        if not isinstance(value, str) or len(value) < MIN_LENGTH:
            continue
        for encoding, needle in encodings(value).items():
            if len(needle) < MIN_LENGTH:
                continue
            for name, text in sources.items():
                if needle in text:
                    findings.add((name, label, encoding))
    return sorted(findings)


def too_short(secrets):
    """Labels whose values are too short to scan reliably; a caller should treat these as unscanned."""
    values = dict(flatten(secrets))
    return sorted(label for label, value in values.items() if len(value) < MIN_LENGTH)


def safe_label(label):
    return re.fullmatch(r'[A-Za-z0-9_.\[\]-]{1,200}', label) is not None
