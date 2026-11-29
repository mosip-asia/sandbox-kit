"""A small model of GitHub Actions job `needs` and `if` evaluation, enough to compare job graphs offline.

It models: a job runs when its `if` is true (an `if` with no status function is `success() && (<if>)`, and no `if` is `success()`), `success()` means every
direct `needs` job succeeded, `always()` is true, `cancelled()` is false (no cancellation is simulated), results are `success`, `failure` or `skipped`.
It does NOT model: reusable-workflow internals, steps, concurrency, cancellation, or GitHub's real transitive-skip subtleties. Both sides of every comparison
use this one model, so a difference is a difference in the workflow's own conditions."""
import json
import re
import shutil
import subprocess

STATUS = re.compile(r'\b(always|cancelled|failure|success)\(\)')


def load(path):
    if not shutil.which('ruby'):
        raise unittest_skip()
    return json.loads(subprocess.run(['ruby', '-ryaml', '-rjson', '-e', 'puts JSON.dump(YAML.load_file(ARGV[0]))', str(path)], capture_output=True, text=True, check=True).stdout)


def unittest_skip():
    import unittest
    return unittest.SkipTest('ruby is needed to read the workflows')


def translate(condition):
    text = str(condition).strip()
    if text.startswith('${{') and text.endswith('}}'):
        text = text[3:-2].strip()
    text = re.sub(r'needs\.([A-Za-z_0-9]+)\.outputs\.([A-Za-z_0-9]+)', r"O.get('\1', {}).get('\2', '')", text)
    text = re.sub(r'needs\.([A-Za-z_0-9]+)\.result', r"R.get('\1', '')", text)
    text = re.sub(r'inputs\.([A-Za-z_0-9]+)', r"I.get('\1')", text)
    text = text.replace('github.run_attempt', "I.get('run_attempt', '1')")
    text = text.replace('always()', 'True').replace('cancelled()', 'False')
    parts = re.split(r"('[^']*')", text)                      # string literals stay as they are; only code is rewritten
    for index in range(0, len(parts), 2):
        code = re.sub(r'\btrue\b', 'True', parts[index])
        code = re.sub(r'\bfalse\b', 'False', code)
        code = code.replace('&&', ' and ').replace('||', ' or ')
        parts[index] = re.sub(r'!(?!=)', ' not ', code)
    return ''.join(parts)


def simulate(workflow, inputs, outputs=None, outcomes=None):
    """{job: 'success'|'failure'|'skipped'} for one scenario. `outcomes` maps a job that runs to 'failure'; every other job that runs succeeds."""
    jobs, outputs, outcomes = workflow['jobs'], outputs or {}, outcomes or {}
    needs = {name: ([job['needs']] if isinstance(job.get('needs'), str) else list(job.get('needs', []))) for name, job in jobs.items()}
    results = {}
    pending = set(jobs)
    while pending:
        name = next(n for n in sorted(pending) if all(d in results for d in needs[n]))
        job = jobs[name]
        successful = all(results[d] == 'success' for d in needs[name])
        condition = job.get('if')
        if condition is None:
            run = successful
        else:
            expression = translate(condition)
            run = bool(eval(expression, {'__builtins__': {}}, {'R': results, 'O': outputs, 'I': inputs}))
            if not STATUS.search(str(condition)):
                run = run and successful
        results[name] = outcomes.get(name, 'success') if run else 'skipped'
        pending.discard(name)
    return results


def scenarios(workflow, inputs, outputs):
    """The all-success run, then each job that ran failing once (everything downstream recomputed)."""
    base = simulate(workflow, inputs, outputs)
    yield 'all-success', base
    for name in sorted(n for n, r in base.items() if r == 'success'):
        yield 'fail-' + name, simulate(workflow, inputs, outputs, {name: 'failure'})
