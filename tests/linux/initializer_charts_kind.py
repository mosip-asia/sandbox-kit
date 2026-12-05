#!/usr/bin/env python3
"""The real RDI initializer charts through the Kit's own release and gate modules on a throwaway cluster (kind), with no cloud account.

REAL: the pinned chart packages (downloaded and digest-checked), the values the Kit compiles for them, the mosip-release and external-release modules with their
post-renderer, the gate blocks exactly as terraform/modules/mosip-applications/main.tf declares them, Job names, namespaces and backoff limits, and the platform
stage's wait for its initializer Jobs.
REPLACED: only what each Job's container does (a sleep that succeeds or fails on request); the dependent releases are a one-object marker chart.
Needs kind, kubectl, terraform, outbound HTTPS to the pinned chart sources and /usr/bin/python3 with PyYAML.
"""
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import traceback
import types

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import istio_ordering_kind as base
from istio_ordering_kind import ENVIRONMENT, KIT, apply, block, check, fresh_cluster, kubectl, moment, quoted, run

import artifact_cache
import kit_environments as ke
import build_prerequisite_inputs as prerequisites
from build_mosip_inputs import compile_mosip, conf_secret_names

MAIN = (KIT / 'terraform/modules/mosip-applications/main.tf').read_text()
BLOCKS = dict(re.findall(r'module "(\w+)" \{\n(.*?)^\}', MAIN, re.S | re.M))
SECONDS = 25

WRAPPER = '''#!/usr/bin/env python3
"""The Kit's post-renderer, then every Job's containers replaced by a stub whose outcome the test chooses."""
import json, subprocess, sys
import yaml
raw = sys.stdin.buffer.read()
rendered = subprocess.run([sys.executable, %(pin)r] + sys.argv[1:], input=raw, capture_output=True)
if rendered.returncode:
    sys.stderr.buffer.write(rendered.stderr); raise SystemExit(rendered.returncode)
plan = json.load(open(%(plan)r))
for doc in [d for d in yaml.safe_load_all(rendered.stdout) if d]:
    if doc.get('kind') == 'Job' and 'helm.sh/hook' not in (doc['metadata'].get('annotations') or {}):
        code = plan.get(doc['metadata']['name'], 0)
        pod = doc['spec']['template']['spec']
        doc['spec']['template'].setdefault('metadata', {}).setdefault('annotations', {})['sidecar.istio.io/inject'] = 'false'
        doc['spec']['template']['spec'] = {'restartPolicy': pod.get('restartPolicy', 'Never'), 'containers': [
            {'name': 'work', 'image': %(image)r, 'command': ['/bin/sh', '-c', 'sleep %(seconds)d; exit %%d' %% code]}]}
    sys.stdout.write('---\\n' + json.dumps(doc) + '\\n')
'''


def download(lock, wanted, cache):
    for chart in lock['charts']:
        if any((use['layer'], use['release']) in wanted for use in chart['uses']):
            target = cache / chart['cache_filename']
            if not target.exists():
                target.write_bytes(artifact_cache.fetch_verified({'name': chart['chart'], 'url': chart['url'], 'sha256': chart['sha256'], 'bytes': None}))


def chart_of(lock, layer, release):
    row, = [c for c in lock['charts'] if any(u['layer'] == layer and u['release'] == release for u in c['uses'])]
    return row


def compiled_inputs(lock, cache, work):
    """The MOSIP inputs the Kit compiles for the reference environment, with placeholder credentials."""
    import base64
    config = {'profile': 'rdi-reference', 'environment': ke.reference()['id'], 'domain': ke.reference()['domain'], 'cluster_id': 'offline-fixture',
              'workload_values': {}, 'offline_fixture': True}
    secrets = {name: 'F' * 16 for name in conf_secret_names(lock, cache)}
    secrets['mosip-ida-kyc-token-secret'] = base64.b64encode(b'F' * 32).decode()
    secrets['mosip-partner-crypto-p12-password'] = 'fixture-' * 8
    compiled = compile_mosip(config, {'conf_secrets': secrets, 'minio_root_user': 'fixture-user', 'minio_root_password': 'fixture-' * 8}, cache, lock)
    paths = {}
    for name, value in compiled.items():
        path = work / (name + '.json')
        path.write_text(json.dumps(value))
        paths[name] = path
    return paths


def attribute(body, name):
    return re.search(r'(?m)^\s*%s\s*=\s*"([^"]+)"' % name, body).group(1)


def chain(stack, lock, cache, inputs, wrapper, chart, releases):
    """For each initializer: its real release, the gate block of the reference module, and a marker that stands for the releases behind the gate."""
    modules = ''
    for source in releases:
        body = BLOCKS[source]
        release, namespace = attribute(body, 'release'), attribute(body, 'namespace')
        gate = BLOCKS['wait_' + source]
        path = inputs[release]
        modules += block(source, os.path.relpath(KIT / 'terraform/modules/mosip-release', stack), release=quoted(release), namespace=quoted(namespace),
                         environment_id=quoted(ke.reference()['id']), chart_path=quoted(cache / chart_of(lock, 'mosip', release)['cache_filename']),
                         input_path=quoted(path), input_sha256=quoted(base.digest(path)), lock_path=quoted(KIT / 'upstream-lock.json'),
                         postrenderer_path=quoted(wrapper))
        modules += block('wait_' + source, os.path.relpath(KIT / 'terraform/modules/job-gate', stack), environment_id=quoted(ke.reference()['id']),
                         namespace=quoted(attribute(gate, 'namespace')), job=quoted(attribute(gate, 'job')), lock_path=quoted(KIT / 'upstream-lock.json'),
                         timeout_seconds=300, depends_on='[module.%s]' % source)
        modules += 'resource "helm_release" "after_%s" {\n  name = "after-%s"\n  chart = %s\n  namespace = %s\n  depends_on = [module.wait_%s]\n}\n' % (
            source, release.replace('_', '-'), quoted(chart), quoted(attribute(gate, 'namespace')), source)
    return modules


def marker(kubeconfig, namespace):
    return kubectl(kubeconfig, 'get', 'configmaps', '-n', namespace, '--field-selector', 'metadata.name=dependent-started')['items']


def main():
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    work = Path(tempfile.mkdtemp(prefix='initializer-charts-')).resolve()
    sources = ['kernel_keygen', 'idrepo_saltgen', 'ida_keygen', 'regproc_salt', 'partner_onboarder']
    try:
        cache = work / 'charts'
        cache.mkdir()
        wanted = {('mosip', u['release']) for c in lock['charts'] for u in c['uses'] if u['layer'] == 'mosip'} | {('external', 'postgres-init'), ('external', 'keycloak-init')}
        download(lock, wanted, cache)
        inputs = compiled_inputs(lock, cache, work)
        plan = work / 'outcomes.json'
        plan.write_text('{}')
        wrapper = work / 'postrender.py'
        wrapper.write_text(WRAPPER % {'pin': str(KIT / 'scripts/operations/pin_manifest_images.py'), 'plan': str(plan),
                                      'image': prerequisites.image(lock, 'rancher/shell:v0.1.25'), 'seconds': SECONDS})
        dependent = work / 'dependent-chart'
        (dependent / 'templates').mkdir(parents=True)
        (dependent / 'Chart.yaml').write_text('apiVersion: v2\nname: dependent\nversion: 0.1.0\n')
        (dependent / 'templates/marker.yaml').write_text('apiVersion: v1\nkind: ConfigMap\nmetadata: {name: dependent-started}\n')

        # 1. every initializer succeeds: each dependent starts only after its Job completed
        kubeconfig = fresh_cluster(work)
        names = {s: (attribute(BLOCKS['wait_' + s], 'namespace'), attribute(BLOCKS['wait_' + s], 'job')) for s in sources}
        for namespace, _ in names.values():
            run(['kubectl', '--kubeconfig', kubeconfig, 'create', 'namespace', namespace])
        stack = work / 'success'
        done = apply(stack, kubeconfig, chain(stack, lock, cache, inputs, wrapper, dependent, sources))
        if done.returncode:
            print(done.stdout[-5000:] + done.stderr[-5000:])
        check('the five real initializer releases, their gates and dependents apply', done.returncode == 0)
        if done.returncode == 0:
            for source, (namespace, job) in names.items():
                status = kubectl(kubeconfig, 'get', 'job', job, '-n', namespace)['status']
                completed, started = moment(status['completionTime']), moment(marker(kubeconfig, namespace)[0]['metadata']['creationTimestamp'])
                check('%s: the dependent started after Job %s/%s completed' % (source, namespace, job), status.get('succeeded') == 1 and completed <= started,
                      'job %s, dependent %s' % (completed.time(), started.time()))
            extra = [j['metadata']['namespace'] + '/' + j['metadata']['name'] for j in kubectl(kubeconfig, 'get', 'jobs', '-A')['items'] if j['metadata']['name'].startswith('kit-wait-')]
            check('passed gates leave no Job for the verification census to reject', not extra, ', '.join(extra))
            jobs = {j['metadata']['name'] for j in kubectl(kubeconfig, 'get', 'jobs', '-n', 'onboarder')['items']}
            check('the onboarding chart creates the Job the gate names among its module Jobs', 'partner-onboarder-ida' in jobs and len(jobs) >= 5, ', '.join(sorted(jobs)))
            again = apply(stack, kubeconfig, chain(stack, lock, cache, inputs, wrapper, dependent, sources))
            check('applying again over completed initializers changes nothing', again.returncode == 0 and '0 added, 0 changed, 0 destroyed' in again.stdout)

        # 2. a real initializer fails: apply fails, retry fails, repair then passes
        kubeconfig = fresh_cluster(work)
        namespace, job = names['ida_keygen']
        run(['kubectl', '--kubeconfig', kubeconfig, 'create', 'namespace', namespace])
        plan.write_text(json.dumps({job: 1}))
        stack = work / 'failure'
        modules = chain(stack, lock, cache, inputs, wrapper, dependent, ['ida_keygen'])
        for label in ('a failed ida-keygen fails the apply', 'the retry over the failed ida-keygen fails'):
            done = apply(stack, kubeconfig, modules)
            check(label + ' and nothing dependent starts', done.returncode != 0 and not marker(kubeconfig, namespace))
        failed = kubectl(kubeconfig, 'get', 'job', job, '-n', namespace)
        run(['kubectl', '--kubeconfig', kubeconfig, 'delete', 'job', job, '-n', namespace, '--wait=true'])
        repaired = {key: value for key, value in failed.items() if key in ('apiVersion', 'kind')}
        repaired['metadata'] = {k: v for k, v in failed['metadata'].items() if k in ('name', 'namespace', 'labels', 'annotations')}
        template = failed['spec']['template']
        template['metadata']['labels'] = {k: v for k, v in template['metadata'].get('labels', {}).items() if 'controller-uid' not in k and k != 'job-name'}
        template['spec']['containers'][0]['command'] = ['/bin/sh', '-c', 'sleep %d' % SECONDS]
        repaired['spec'] = {'backoffLimit': failed['spec'].get('backoffLimit', 6), 'template': template}
        run(['kubectl', '--kubeconfig', kubeconfig, 'apply', '-f', '-'], input=json.dumps(repaired))
        done = apply(stack, kubeconfig, modules)
        if done.returncode:
            print(done.stdout[-4000:] + done.stderr[-4000:])
        check('after the Job is repaired the same apply passes and the dependent starts', done.returncode == 0 and bool(marker(kubeconfig, namespace)))

        # 3. the platform stage's wait over the real database and realm initializer charts
        platform_checks(work, lock, cache, wrapper, plan)
    except BaseException as error:
        check('checks ran to the end', False, '%s: %s' % (type(error).__name__, str(error)[:300]))
        traceback.print_exc()
    finally:
        run(['kind', 'delete', 'cluster', '--name', base.CLUSTER], check=False)
        shutil.rmtree(work, ignore_errors=True)
    for line in base.RESULTS:
        print('ORDERING ' + line)
    print('ORDERING total: %d passed, %d failed' % (len(base.RESULTS) - len(base.FAILED), len(base.FAILED)))
    return 1 if base.FAILED else 0


def platform_checks(work, lock, cache, wrapper, plan):
    from reference_first_run import FirstRun
    values = {'postgres-init': {'values': {}, 'sets': {}}, 'keycloak-init': {'values': {}, 'sets': {}}}
    values['postgres-init']['values'] = {'databases': {name: {'enabled': True, 'host': 'postgres.invalid', 'port': 5432, 'su': {'user': 'postgres', 'secret': {'name': 'x', 'key': 'x'}},
                                                              'dml': 1, 'repoUrl': 'https://example.invalid/r.git', 'branch': 'v1'} for name in ('mosip_master', 'mosip_kernel')}}
    for label, failing in (('success', None), ('failure', 'db-mosip-kernel-init-job')):
        kubeconfig = fresh_cluster(work)
        for namespace in ('postgres', 'keycloak'):
            run(['kubectl', '--kubeconfig', kubeconfig, 'create', 'namespace', namespace])
        plan.write_text(json.dumps({failing: 1} if failing else {}))
        stack = work / ('platform-' + label)
        modules = ''
        for release, namespace in (('postgres-init', 'postgres'), ('keycloak-init', 'keycloak')):
            path = work / ('external-' + release + '.json')
            path.write_text(json.dumps(values[release]))
            modules += block(release.replace('-', '_'), os.path.relpath(KIT / 'terraform/modules/external-release', stack), release=quoted(release), namespace=quoted(namespace),
                             environment_id=quoted(ke.reference()['id']), chart_path=quoted(cache / chart_of(lock, 'external', release)['cache_filename']),
                             input_path=quoted(path), input_sha256=quoted(base.digest(path)), lock_path=quoted(KIT / 'upstream-lock.json'), postrenderer_path=quoted(wrapper))
        done = apply(stack, kubeconfig, modules)
        if done.returncode:
            print(done.stdout[-4000:] + done.stderr[-4000:])
            check('platform %s: the real initializer charts apply' % label, False)
            continue
        running = [j for j in kubectl(kubeconfig, 'get', 'jobs', '-A')['items'] if j['metadata']['namespace'] in ('postgres', 'keycloak') and not j.get('status', {}).get('succeeded')]
        check('platform %s: the apply returned while real initializer Jobs were unfinished' % label, bool(running), '%d unfinished' % len(running))
        adapter = FirstRun.__new__(FirstRun)
        adapter.kube = types.SimpleNamespace(obj=lambda cluster, args: kubectl(kubeconfig, *args))
        started = time.monotonic()
        try:
            adapter.wait_platform_initializers(seconds=240, interval=5)
            outcome = ''
        except ValueError as error:
            outcome = str(error)
        if failing:
            check('platform failure: the wait reports the failed Job', failing in outcome, outcome[:200])
        else:
            jobs = [j for j in kubectl(kubeconfig, 'get', 'jobs', '-A')['items'] if j['metadata']['namespace'] in ('postgres', 'keycloak')]
            check('platform success: the wait returns only when every Job has succeeded', not outcome and len(jobs) >= 3 and all(j['status'].get('succeeded') for j in jobs),
                  '%d Jobs after %d s %s' % (len(jobs), time.monotonic() - started, outcome[:160]))


if __name__ == '__main__':
    sys.exit(main())
