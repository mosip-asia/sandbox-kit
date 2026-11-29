#!/usr/bin/env python3
"""A release that others depend on does not report success before its readiness Job has finished: the Kit's own modules, the pinned Helm provider and a real
Kubernetes API (kind), with no cloud account.

1. Control: an ordinary Job under wait_for_jobs=true. Terraform returns while the Job is still running (the provider ignores the setting on a first install).
2. The same Job as the Kit marks its mesh check (a Helm hook): Terraform returns only after it has succeeded.
3. The real Istio operator, mesh and gateway modules on a fresh cluster: the apply succeeds and the mesh check completed before the gateway release was created.
4. The initializer gate module (terraform/modules/job-gate): a failing initializer fails the apply and starts nothing, a retry fails again, and after the
   initializer is repaired the apply passes, with the dependent release created only after it completed and the initializer left alone.

Differences from a deployment: one kind node; smaller CPU and memory requests; the two monitoring.coreos.com objects are left out (their definitions come from a chart
that is not part of the repository). Needs kind, kubectl, terraform and /usr/bin/python3 with PyYAML.
"""
import copy
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))
import build_prerequisite_inputs as prerequisites
from pin_manifest_images import mark_ownership

CLUSTER, ENVIRONMENT, NAMESPACE, SLOW = 'kit-ordering', 'ordering-test', 'istio-system', 45
FAILED, RESULTS = [], []


def run(argv, check=True, **options):
    done = subprocess.run([str(a) for a in argv], capture_output=True, text=True, **options)
    if check and done.returncode:
        print(done.stdout[-4000:] + done.stderr[-4000:])
        raise SystemExit('command failed: ' + ' '.join(str(a) for a in argv[:4]))
    return done


def check(name, condition, detail=''):
    line = ('PASS ' if condition else 'FAIL ') + name + (' (' + detail + ')' if detail else '')
    RESULTS.append(line)
    print(line, flush=True)
    if not condition:
        FAILED.append(name)


def kubectl(kubeconfig, *argv):
    return json.loads(run(['kubectl', '--kubeconfig', kubeconfig, *argv, '-o', 'json']).stdout)


def moment(text):
    return dt.datetime.fromisoformat(text.replace('Z', '+00:00'))


def digest(path):
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def apply(work, kubeconfig, modules):
    work.mkdir(parents=True, exist_ok=True)       # applying again keeps the state: that is the retry
    (work / 'main.tf').write_text('''terraform {
  required_providers {
    helm       = { source = "hashicorp/helm", version = "= 2.17.0" }
    kubernetes = { source = "hashicorp/kubernetes", version = "= 2.36.0" }
  }
}
provider "helm" {
  kubernetes { config_path = "%s" }
}
provider "kubernetes" {
  config_path = "%s"
}
''' % (kubeconfig, kubeconfig) + modules)
    run(['terraform', '-chdir=' + str(work), 'init', '-input=false', '-no-color'])
    return run(['terraform', '-chdir=' + str(work), 'apply', '-auto-approve', '-input=false', '-no-color'], check=False, timeout=1500)


def block(name, source, **values):
    return 'module "%s" {\n  source = "%s"\n%s}\n' % (name, source, ''.join('  %s = %s\n' % (k, v) for k, v in values.items()))


def quoted(value):
    return json.dumps(str(value))


def manifests(work, name, resources, depends=''):
    path = work / (name + '.json')
    path.write_text(json.dumps({'resources': resources}))
    values = dict(release=quoted('istio-mesh'), environment_id=quoted(ENVIRONMENT), input_path=quoted(path), input_sha256=quoted(digest(path)),
                  lock_path=quoted(KIT / 'upstream-lock.json'), postrenderer_path=quoted(KIT / 'scripts/operations/pin_manifest_images.py'))
    if depends:
        values['depends_on'] = depends
    return block('mesh', os.path.relpath(KIT / 'terraform/modules/prerequisite-manifests', work / name), **values)


def slow_job(lock, gate):
    resources = []
    prerequisites.readiness(resources, NAMESPACE, [], lock, gate=gate)
    job, = [r for r in resources if r['kind'] == 'Job']
    job['spec']['template']['spec']['containers'][0]['command'] = ['/bin/sh', '-c', 'sleep %d' % SLOW]
    mark_ownership(resources, ENVIRONMENT)
    return resources, job['metadata']['name']


def fresh_cluster(work):
    run(['kind', 'delete', 'cluster', '--name', CLUSTER], check=False)
    kubeconfig = work / 'kubeconfig'
    run(['kind', 'create', 'cluster', '--name', CLUSTER, '--kubeconfig', kubeconfig, '--wait', '180s'], timeout=600)
    return kubeconfig


def target_job(kubeconfig, lock, namespace, name, command):
    """An initializer Job as a release leaves it behind: created, not waited for."""
    manifest = {'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': {'name': name, 'namespace': namespace},
                'spec': {'backoffLimit': 0, 'template': {'spec': {'restartPolicy': 'Never', 'containers': [
                    {'name': 'work', 'image': prerequisites.image(lock, 'rancher/shell:v0.1.25'), 'command': ['/bin/sh', '-c', command]}]}}}}
    run(['kubectl', '--kubeconfig', kubeconfig, 'apply', '-f', '-'], input=json.dumps(manifest))
    return kubectl(kubeconfig, 'get', 'job', name, '-n', namespace)['metadata']['uid']


def gate_checks(work, lock):
    """The initializer gate: it waits, fails with the target, fails again on a retry, passes once the target has succeeded, and never touches the target."""
    kubeconfig = fresh_cluster(work)
    namespace, name = 'keymanager', 'kernel-keygen'
    run(['kubectl', '--kubeconfig', kubeconfig, 'create', 'namespace', namespace])
    chart = work / 'dependent-chart'
    (chart / 'templates').mkdir(parents=True)
    (chart / 'Chart.yaml').write_text('apiVersion: v2\nname: dependent\nversion: 0.1.0\n')
    (chart / 'templates/marker.yaml').write_text('apiVersion: v1\nkind: ConfigMap\nmetadata: {name: dependent-started}\n')
    stack = work / 'gate'
    modules = block('wait', os.path.relpath(KIT / 'terraform/modules/job-gate', stack), environment_id=quoted(ENVIRONMENT), namespace=quoted(namespace),
                    job=quoted(name), lock_path=quoted(KIT / 'upstream-lock.json'), timeout_seconds=240)
    modules += 'resource "helm_release" "dependent" {\n  name = "dependent"\n  chart = %s\n  namespace = %s\n  depends_on = [module.wait]\n}\n' % (quoted(chart), quoted(namespace))

    def dependent():
        return kubectl(kubeconfig, 'get', 'configmaps', '-n', namespace, '--field-selector', 'metadata.name=dependent-started')['items']

    def gate_releases():
        return kubectl(kubeconfig, 'get', 'secrets', '-n', namespace, '-l', 'owner=helm,name=kit-wait-' + name)['items']

    first = target_job(kubeconfig, lock, namespace, name, 'sleep %d; exit 1' % SLOW)
    for label in ('a failing initializer fails the apply', 'a retry against the same failed initializer fails again'):
        done = apply(stack, kubeconfig, modules)
        check(label, done.returncode != 0)
        check(label + ': nothing dependent started and no gate release is left', not dependent() and not gate_releases())
        check(label + ': the initializer is untouched', kubectl(kubeconfig, 'get', 'job', name, '-n', namespace)['metadata']['uid'] == first)

    run(['kubectl', '--kubeconfig', kubeconfig, 'delete', 'job', name, '-n', namespace, '--wait=true'])     # the repair, made outside the gate
    second = target_job(kubeconfig, lock, namespace, name, 'sleep %d' % SLOW)
    done = apply(stack, kubeconfig, modules)
    if done.returncode:
        print(done.stdout[-3000:] + done.stderr[-3000:])
    check('once the initializer succeeds the same apply passes', done.returncode == 0)
    if done.returncode == 0:
        job = kubectl(kubeconfig, 'get', 'job', name, '-n', namespace)
        started = moment(dependent()[0]['metadata']['creationTimestamp'])
        completed = moment(job['status']['completionTime'])
        check('the dependent release started only after the initializer completed', completed <= started, 'job %s, dependent %s' % (completed.time(), started.time()))
        for _ in range(30):       # Helm deletes the Job with background propagation: its pod goes a moment later
            left = [r['metadata']['name'] for kind in ('jobs', 'pods') for r in kubectl(kubeconfig, 'get', kind, '-n', namespace)['items'] if r['metadata']['name'].startswith('kit-wait-')]
            if not left:
                break
            time.sleep(2)
        check('a gate that passed leaves no Job or pod behind', not left, ', '.join(left))
        check('the gate never repeated or replaced the initializer', job['metadata']['uid'] == second and job['status'].get('succeeded') == 1)


def main():
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    work = Path(tempfile.mkdtemp(prefix='istio-ordering-')).resolve()        # module sources are relative paths
    try:
        for gate, label in ((False, 'control: an ordinary Job is not waited for on a first install'), (True, 'the hook Job is waited for')):
            kubeconfig = fresh_cluster(work)
            run(['kubectl', '--kubeconfig', kubeconfig, 'create', 'namespace', NAMESPACE])
            resources, job = slow_job(lock, gate)
            name = 'hook' if gate else 'plain'
            done = apply(work / name, kubeconfig, manifests(work, name, resources))
            if done.returncode:
                print(done.stdout[-3000:] + done.stderr[-3000:])
                check(label, False, 'apply failed')
                continue
            status = kubectl(kubeconfig, 'get', 'job', job, '-n', NAMESPACE)['status']
            succeeded = status.get('succeeded', 0)
            check(label, succeeded == (1 if gate else 0), 'job succeeded=%d when terraform returned' % succeeded)

        kubeconfig = fresh_cluster(work)
        run(['kubectl', '--kubeconfig', kubeconfig, 'create', 'namespace', NAMESPACE])
        files = prerequisites.source_files()
        mesh = prerequisites.build_mesh(files, {'environment': ENVIRONMENT}, lock)['resources']
        mesh = [r for r in mesh if not r['apiVersion'].startswith('monitoring.coreos.com/')]
        small = {'requests': {'cpu': '50m', 'memory': '128Mi'}}
        components = mesh[0]['spec']['components']
        components.setdefault('pilot', {}).setdefault('k8s', {})['resources'] = copy.deepcopy(small)
        for gateway in components['ingressGateways']:
            gateway.setdefault('k8s', {})['resources'] = copy.deepcopy(small)
        # the removed monitoring objects changed the Job's inputs, not its commands
        job, = [r for r in mesh if r['kind'] == 'Job']
        stack = work / 'real'
        common = dict(environment_id=quoted(ENVIRONMENT), lock_path=quoted(KIT / 'upstream-lock.json'),
                      postrenderer_path=quoted(KIT / 'scripts/operations/pin_manifest_images.py'))
        operator_chart = lock['group_artifacts']['prereq']['istio:operator-chart']
        modules = block('operator', os.path.relpath(KIT / 'terraform/modules/istio-operator', stack),
                        chart_path=quoted(KIT / 'terraform/upstream/charts' / (operator_chart + '.tgz')), **common)
        modules += manifests(work, 'real', mesh, depends='[module.operator]')
        modules += block('gateways', os.path.relpath(KIT / 'terraform/modules/istio-gateway', stack), domain=quoted('ordering.example.invalid'),
                         public_hosts=json.dumps(['api.ordering.example.invalid']), depends_on='[module.mesh]', **common)
        done = apply(stack, kubeconfig, modules)
        if done.returncode:
            print(done.stdout[-5000:] + done.stderr[-5000:])
            run_state = run(['kubectl', '--kubeconfig', kubeconfig, 'get', 'pods,jobs', '-n', NAMESPACE], check=False)
            print(run_state.stdout)
        check('the real operator, mesh and gateway modules apply on a fresh cluster', done.returncode == 0)
        if done.returncode == 0:
            completed = moment(kubectl(kubeconfig, 'get', 'job', job['metadata']['name'], '-n', NAMESPACE)['status']['completionTime'])
            release = kubectl(kubeconfig, 'get', 'secrets', '-n', NAMESPACE, '-l', 'owner=helm,name=istio-addons')['items']
            created = moment(release[0]['metadata']['creationTimestamp'])
            check('the mesh check completed before the gateway release was created', completed <= created, 'job %s, release %s' % (completed.time(), created.time()))
            gateways = kubectl(kubeconfig, 'get', 'gateways.networking.istio.io', '-n', NAMESPACE)['items']
            check('both gateways exist', {g['metadata']['name'] for g in gateways} >= {'public', 'internal'})
        gate_checks(work, lock)
    except BaseException as error:                  # one readable line in the log, whatever stopped the checks
        check('checks ran to the end', False, '%s: %s' % (type(error).__name__, str(error)[:300]))
        traceback.print_exc()
    finally:
        run(['kind', 'delete', 'cluster', '--name', CLUSTER], check=False)
        shutil.rmtree(work, ignore_errors=True)
    for line in RESULTS:
        print('ORDERING ' + line)
    print('ORDERING total: %d passed, %d failed' % (len(RESULTS) - len(FAILED), len(FAILED)))
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
