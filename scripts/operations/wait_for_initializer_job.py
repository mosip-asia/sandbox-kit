#!/usr/bin/env python3
"""Wait for a reviewed Kubernetes Job before Terraform reads its status."""
import json
import os
import subprocess
import sys
import time


def wait_for_job(kubectl, kubeconfig, namespace, name, timeout=1200, interval=5,
                 run=subprocess.run, sleep=time.sleep, clock=time.monotonic):
    """Poll generic Job status until complete, failed, missing or timed out."""
    if timeout <= 0 or interval <= 0:
        raise ValueError('Job wait timeout and interval must be positive')
    deadline = clock() + timeout
    command = [str(kubectl), '--kubeconfig=' + str(kubeconfig), '--request-timeout=30s',
               'get', 'job', name, '-n', namespace, '-o', 'json']
    while True:
        result = run(command, capture_output=True, text=True, check=False, timeout=40)
        if result.returncode:
            raise RuntimeError('Could not read Job status (%s)' % result.returncode)
        try:
            job = json.loads(result.stdout)
            spec, status = job.get('spec') or {}, job.get('status') or {}
            completions = spec.get('completions') or 1
            succeeded = status.get('succeeded') or 0
            failed = any(condition.get('type') == 'Failed' and condition.get('status') == 'True'
                         for condition in status.get('conditions', []))
        except (TypeError, ValueError, AttributeError):
            raise RuntimeError('Job status response was invalid JSON') from None
        if failed:
            raise RuntimeError('Job reported Failed=True')
        if succeeded >= completions:
            return
        remaining = deadline - clock()
        if remaining <= 0:
            raise TimeoutError('Job did not complete within %s seconds' % timeout)
        sleep(min(interval, remaining))


def main():
    try:
        wait_for_job(os.environ['KIT_KUBECTL_PATH'], os.environ['KIT_KUBECONFIG_PATH'],
                     os.environ['KIT_JOB_NAMESPACE'], os.environ['KIT_JOB_NAME'],
                     int(os.environ.get('KIT_JOB_WAIT_TIMEOUT_SECONDS', '1200')))
    except Exception as exc:
        print('Initializer Job wait failed: %s: %s' % (type(exc).__name__, str(exc)), file=sys.stderr)
        return 1
    print('Initializer Job completed successfully.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
