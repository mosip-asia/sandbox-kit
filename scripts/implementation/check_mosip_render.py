#!/usr/bin/env python3
"""Render every pinned MOSIP application input and check image/source/owner closure.

Helm output stays private. No Job, source launcher or Kubernetes call executes.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from collect_upstream_charts import yaml
from kit_environments import reference_identity
from render_reference_charts import documents
from build_mosip_inputs import selection, sources
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'operations'))
from pin_manifest_images import pin_images, pin_operator_images, prepare_bootstrap, mark_ownership
from verify_effective_manifests import inspect


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock','cache','compiled','helm','private-output','report']:
        parser.add_argument('--'+name, type=Path, required=True)
    args = parser.parse_args()
    sources()
    lock = json.loads(args.lock.read_bytes())
    apps = selection()
    args.private_output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.private_output.stat().st_mode & 0o077:
        raise ValueError('Private render directory required')
    checks = []
    launcher = (Path(__file__).resolve().parents[1]/'operations/locked_source_launcher.sh').read_text()
    for name, reference in sorted(apps.items(), key=lambda item:item[1]['priority']):
        if name == 'conf-secrets' or reference.get('enabled') is not True:
            continue
        chart = next(c for c in lock['charts'] if any(u['layer']=='mosip' and u['release']==name for u in c['uses']))
        package = args.cache/chart['cache_filename']; source = args.compiled/(name+'.json'); value = json.loads(source.read_bytes())
        if hashlib.sha256(package.read_bytes()).hexdigest() != chart['sha256']:
            raise ValueError('MOSIP chart package changed')
        path = args.private_output/(name+'-values.json')
        path.write_text(json.dumps(value['values'])); path.chmod(0o600)
        command = [str(args.helm.resolve()), 'template', name, str(package), '--namespace', reference['namespace'], '--kube-version', '1.28.9', '-f', str(path)]
        for key, entry in value['sets'].items(): command += ['--set-json', key+'='+json.dumps(entry)]
        result = subprocess.run(command, capture_output=True)
        log=args.private_output/(name+'.stderr');log.write_bytes(result.stderr);log.chmod(0o600)
        if result.returncode:
            checks.append({'release':name,'passed':False,'failure':'helm_render_failed'});continue
        try:
            objects = documents(result.stdout)
            install_hooks = [obj for obj in objects
                             if any(phase in (obj.get('metadata', {}).get('annotations', {}) or {}).get('helm.sh/hook', '').split(',')
                                    for phase in ('pre-install', 'post-install', 'pre-upgrade', 'post-upgrade'))]
            if install_hooks and inspect(install_hooks, lock):
                raise ValueError('Native Helm installation hook images are not locked before post-rendering')
            pods = pin_images(objects,lock);operators = pin_operator_images(objects,lock)
            source_count = prepare_bootstrap(objects,lock,launcher);owned = mark_ownership(objects,reference_identity()['id'])
            rendered = args.private_output/(name+'-pinned.json');rendered.write_text(json.dumps(objects));rendered.chmod(0o600)
            errors = inspect(objects, lock)
            for obj in objects:
                if obj.get('kind') == 'PersistentVolumeClaim' and obj.get('spec', {}).get('storageClassName') not in [None, 'nfs-csi', 'nfs-csi-activemq']:
                    errors.append({'path': '/spec/storageClassName', 'reason': 'PVC selects an unowned storage class'})
            if errors:
                checks.append({'release': name, 'passed': False, 'errors': errors}); continue
            checks.append({'release':name,'passed':True,'resources':len(objects),'pod_images_pinned':pods,'operator_images_pinned':operators,'source_commands_pinned':source_count,'owned_resources':owned,'pinned_render_sha256':hashlib.sha256(rendered.read_bytes()).hexdigest(),'compiled_input_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'chart_sha256':chart['sha256']})
        except (ValueError,KeyError,AssertionError):
            checks.append({'release':name,'passed':False,'failure':'locked_render_contract_failed'})
    passed=len(checks)==len(apps)-1 and all(c['passed'] for c in checks)
    args.report.write_text(json.dumps({'lock_sha256': hashlib.sha256(args.lock.read_bytes()).hexdigest(), 'passed':passed,'checks':checks,'runtime_accepted':False,'source_launchers_executed':False},indent=2)+'\n')
    print(json.dumps({'releases':len(checks),'passed':sum(c['passed'] for c in checks),'runtime_accepted':False}))
    if not passed: raise SystemExit(1)


if __name__ == '__main__':main()
