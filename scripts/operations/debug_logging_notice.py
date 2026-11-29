#!/usr/bin/env python3
"""Mark the run summary when `allow_sensitive_debug_logs` is true, and refuse a start whose configuration states it wrongly.

Prints nothing and succeeds when the flag is false or omitted. When true it appends a clear notice to the run summary (and prints it). A value that is not a JSON
boolean fails here, before any resource is created, and so does true in a repository that is not private (a public repository's run logs can be read by
anyone; see kit_environments.repository_visibility)."""
import os
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/operations'))
sys.path.insert(0, str(KIT / 'scripts/implementation'))

import credential_redaction
import kit_environments as ke


def main():
    try:
        enabled = ke.allow_sensitive_debug_logs(ke.load())
    except ValueError as error:
        print(str(error), file=sys.stderr)
        return 1
    if enabled:
        print(credential_redaction.NOTICE)
        summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if summary:
            with open(summary, 'a', encoding='utf-8') as stream:
                stream.write('### ' + credential_redaction.NOTICE + '\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
