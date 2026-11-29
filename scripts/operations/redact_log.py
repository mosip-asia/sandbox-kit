#!/usr/bin/env python3
"""Print the end of a run log's ERROR output for a workflow's public output (create-public-repo-plan S27).

  redact_log.py --lines N FILE
  redact_log.py --protect DIRECTORY      (mask diagnostic files in place before they are uploaded)

A public repository's logs can be read by anyone, and no pattern can prove arbitrary command output safe. So in the default mode:
  * in a repository that is not private, nothing is copied from the log: only the facts of `public_facts` are printed;
  * in a private repository or a local run, the run's own credential values (its input files under RUNNER_TEMP and secret-named environment variables) and
    then the shared pattern masker are applied, and only lines recognised as error output are printed, each bounded.
The whole masked file stays in the protected diagnostics of the workflows that retain it. When `allow_sensitive_debug_logs` is true (honoured only locally or in
a private repository) the tail is printed unchanged. Remaining limit, private and local runs only: a value the run does not hold as an input, written inside an
error line with nothing around it that names it, can still be printed."""
import argparse
import json
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import credential_redaction
import diag_safety
import public_facts

MAX_LINE = 2000


# Where a runner keeps the inputs of its run, relative to RUNNER_TEMP.
INPUT_PLACES = ('reference-credentials', 'reference', 'reference-logs/commands', 'kit-reference.conf', 'shared-inputs.json', 'shared-plan.json')
MAX_INPUT_BYTES = 16 * 1024 * 1024
_ASSIGNED = re.compile(r'(?<![\w.-])([\w.-]{1,80})[ \t]{0,8}=[ \t]{0,8}([^\s]{4,4000})')
ERROR_LINE = re.compile(r'^[ \t]*(?:[\u2502\u2577\u2575]|(?:Error|Warning)\b|Traceback \(most recent call last\)|File "[^"]*", line \d+|(?:ERROR|FATAL|PANIC):'
                        r'|[A-Za-z_][\w.]{0,80}(?:Error|Exception|Refused|Timeout|Expired)\b|(?:with|on) [\w."\[\]/-]{1,200}(?:,| line \d)|Apply complete|Plan: )'
                        r'|\b(?:KER|CKR)[-_][A-Z0-9_-]{2,40}|(?i:\b(?:error|errored|failed|failure|exception|denied|refused|timed out|timeout|unauthorized|forbidden|not found|expired|cannot|unable|deadline|no matches|in use|invalid|missing)\b)|^\{"action": ')
_LONG_WORD = re.compile(r'[^\s"\'=:,;()\[\]{}<>]{10,200}')


def known_values(runner_temp=None, environment=None):
    """The credential values this run holds. A file that cannot be read is skipped."""
    environment = os.environ if environment is None else environment
    values = {value for name, value in environment.items()
              if credential_redaction.SENSITIVE_NAME.search(name) and len(value) >= 4}
    runner_temp = runner_temp or environment.get('RUNNER_TEMP')
    roots = ([Path(runner_temp) / place for place in INPUT_PLACES] +
             sorted((Path(runner_temp) / 'reference-logs').glob('step*/commands'))) if runner_temp else []
    for root in roots:
        for path in [root] if root.is_file() else sorted(root.rglob('*')) if root.is_dir() else []:
            try:
                if not path.is_file() or path.is_symlink():
                    continue
                if path.stat().st_size > MAX_INPUT_BYTES:
                    # A large JSON input may carry credentials, including Terraform sensitive values.
                    # Refuse to publish diagnostics if it cannot be inspected; the caller's upload
                    # path excludes diagnostic output on failure. Binary plans are not parsed here.
                    if path.suffix.lower() in ('.json', '.yaml', '.yml', '.kubeconfig'):
                        raise RuntimeError('A structured input exceeds the diagnostic masking limit')
                    continue
                text = path.read_text(encoding='utf-8')
                if path.suffix in ('.token', '.password', '.secret'):
                    values.add(text.strip())
                    continue
                if path.suffix.lower() in ('.yaml', '.yml', '.kubeconfig'):
                    try:
                        import yaml
                        for document in yaml.safe_load_all(text):
                            values.update(credential_redaction.values_by_secret_name(document))
                    except Exception:           # `from None`: a parser's message quotes the line it failed on, which can be the credential
                        raise RuntimeError('A structured input could not be inspected for diagnostic masking') from None
                    continue
                try:
                    document = json.loads(text)
                except ValueError:
                    if path.suffix.lower() == '.json' and text.strip():     # an empty file, as an interrupted command leaves, holds nothing to mask
                        raise RuntimeError('A JSON input could not be inspected for diagnostic masking') from None
                    values.update(value for name, value in _ASSIGNED.findall(text)
                                  if credential_redaction.SENSITIVE_NAME.search(name) or name == 'PrivateKey')
                    continue
                values.update(credential_redaction.values_by_secret_name(document))
                if isinstance(document, dict) and 'resource_changes' in document:
                    from reference_runtime import _sensitive_plan_values
                    values.update(credential_redaction.marked_values(_sensitive_plan_values(document)))
            except (OSError, UnicodeError, ValueError, ImportError):
                if path.suffix.lower() in ('.json', '.yaml', '.yml', '.kubeconfig'):
                    raise RuntimeError('A structured input could not be inspected for diagnostic masking') from None
                continue
    return tuple(sorted((value for value in values if len(value) >= 4), key=len, reverse=True))


def _unnamed(match):
    word = match.group(0)
    mixed = re.search('[a-z]', word) and re.search('[A-Z]', word) and re.search('[0-9]', word)
    return '<token>' if mixed and '/' not in word and word.count('.') < 2 else word


def tail(text, lines, live_values=()):
    if credential_redaction.sensitive_debug_enabled():
        return text.splitlines()[-lines:]
    if public_facts.required():
        return public_facts.summary(text, lines)
    masked = diag_safety.redact(text, live_values).splitlines()
    errors = [_LONG_WORD.sub(_unnamed, line) for line in masked if ERROR_LINE.search(line)]
    half = MAX_LINE // 2
    kept = [line if len(line) <= MAX_LINE else '%s ...<%d characters>... %s' % (line[:half], len(line) - 2 * half, line[-half:]) for line in errors[-lines:]]
    withheld = len(masked) - len(kept)
    note = '... %d line(s) not shown: only recognised error output is printed here (where the workflow retains diagnostics, they hold the masked full file)' % withheld
    return ([note] if withheld else []) + kept


# Diagnostic output files. Handoffs that later steps read (JSON records, plans, kubeconfigs, passwords) are never rewritten.
DIAGNOSTIC_SUFFIXES = ('.stdout', '.stderr', '.log')
# Raw cluster output the first-run diagnostics write as numbered snapshots (`01-<namespace>-events.txt`, `01-<namespace>-<job>.status.json`). Nothing reads them back.
SNAPSHOT_NAME = re.compile(r'\d{2,}-.+(?:-events\.txt|-jobs\.txt|-error\.txt|\.status\.json)')
# The same set as `aws s3 sync --exclude` patterns, for an upload that happens before the files can be masked.
RAW_PATTERNS = ('*.stdout', '*.stderr', '*.log', '*-events.txt', '*-jobs.txt', '*-error.txt', '*.status.json')


def diagnostic_file(path):
    return path.suffix in DIAGNOSTIC_SUFFIXES or SNAPSHOT_NAME.fullmatch(path.name) is not None


def protect_directory(root, live_values=()):
    """Mask every diagnostic output file under `root` in place, whole, before it leaves the runner. Returns (masked, withheld): a file that cannot be masked is
    replaced by a notice, so it is never uploaded raw."""
    masked = withheld = 0
    for path in sorted(Path(root).rglob('*')):
        if not diagnostic_file(path) or not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_bytes().decode('utf-8', 'replace')
            path.write_text(diag_safety.protect(text, live_values), encoding='utf-8')
            masked += 1
        except Exception:
            path.write_text('This file could not be masked and was not uploaded.\n', encoding='utf-8')
            withheld += 1
    return masked, withheld


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--lines', type=int)
    parser.add_argument('--protect', action='store_true', help='mask the diagnostic files under a directory in place before they are uploaded')
    parser.add_argument('file')
    args = parser.parse_args(argv)
    if args.protect == (args.lines is not None):
        parser.error('give --lines N FILE, or --protect DIRECTORY')
    credential_redaction.configure_or_protected()
    if args.protect:
        if credential_redaction.sensitive_debug_enabled():
            return 0
        try:
            masked, withheld = protect_directory(args.file, known_values())
        except Exception:                   # never an exception's text; the non-zero exit makes the workflow upload no output file
            print('diagnostic files could not be masked', file=sys.stderr)
            return 1
        print('Diagnostic files masked before upload: %d, withheld: %d' % (masked, withheld))
        return 0
    try:
        text = Path(args.file).read_text(encoding='utf-8', errors='replace')
        # A public log gets facts only, which need no value; an input that cannot be inspected must not cost the failure its facts.
        values = () if credential_redaction.sensitive_debug_enabled() or public_facts.required() else known_values()
        for line in tail(text, max(1, args.lines), values):
            print(line)
    except Exception:                       # a diagnostic never prints an exception's text (it can hold a value) and never stops the job's cleanup
        print('log tail could not be printed', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
