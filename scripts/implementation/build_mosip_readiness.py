#!/usr/bin/env python3
"""Publish values-free application ownership and rendered resource settings."""
import argparse
import hashlib
import json
from pathlib import Path

from build_mosip_inputs import package, selection, sources


def build(lock, cache, renders, report):
    if not report.get('passed') or len(report['checks']) != 67:
        raise ValueError('All selected application render checks must pass first')
    checks = {row['release']: row for row in report['checks']}
    rows = []
    previous = 'external-services acceptance (2.8)'
    for name, reference in selection().items():
        chart, _ = package(lock, cache, name)
        row = {'component': name, 'cluster': 'main', 'namespace': reference['namespace'],
               'priority': reference['priority'], 'chart_version': chart['version'], 'chart_sha256': chart['sha256'],
               'owner': 'Terraform retained Secret' if name == 'conf-secrets' else 'Terraform Helm release',
               'depends_on': previous, 'source_hooks': sorted(reference.get('hooks', {})), 'runtime_accepted': False}
        if name == 'conf-secrets':
            row.update(retained_keys=20, adaptation='Replace random template with explicit retained Secret; unchanged package retained as provenance')
        else:
            record = checks[name]
            path = renders / (name + '-pinned.json')
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != record['pinned_render_sha256']:
                raise ValueError('Application render changed after inspection')
            objects = json.loads(raw)
            workloads, pvcs, endpoints = [], [], []
            for obj in objects:
                kind = obj['kind']; spec = obj.get('spec') or {}
                pod = spec.get('template', {}).get('spec', {}) if kind in ['Deployment', 'StatefulSet', 'DaemonSet', 'Job'] else spec if kind == 'Pod' else {}
                for container in (pod.get('containers') or []) + (pod.get('initContainers') or []):
                    workloads.append({'kind': kind, 'resource_name': obj['metadata']['name'], 'container': container['name'],
                        'image': container['image'], 'resources': container.get('resources', {}),
                        'startup_probe': container.get('startupProbe'), 'container_security_context': container.get('securityContext'),
                        'pod_security_context': pod.get('securityContext')})
                if kind == 'PersistentVolumeClaim':
                    pvcs.append({'name': obj['metadata']['name'], 'storage_class': spec.get('storageClassName'), 'access_modes': spec.get('accessModes')})
                if kind in ['VirtualService', 'Ingress', 'Gateway']:
                    endpoints.append({'kind': kind, 'name': obj['metadata']['name'], 'hosts': spec.get('hosts', []),
                                      'ingress_hosts': [r.get('host') for r in spec.get('rules', [])]})
            row.update(render=record, workloads=workloads, pvcs=pvcs, routing=endpoints,
                       api_versions=sorted({o['apiVersion'] for o in objects}))
        rows.append(row)
        previous = name
    from esignet_contract import scope
    return {'schema_version': 1, 'source_scope': 'Infra mosip-platform-java21 selection; no chart version substituted',
            'source_files_verified': len(sources()), 'components': rows, 'components_count': len(rows),
            'helm_releases': 67, 'retained_secret_owners': 1, 'all_render_checks_passed': True,
            'live_endpoints_usable': False, 'java_runtime_verified': False, 'runtime_accepted': False,
            'esignet_excluded': not scope(lock), 'core_ida_retained': True, 'production_values_published': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'cache', 'renders', 'render-report', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if json.loads(args.render_report.read_bytes()).get('lock_sha256') != hashlib.sha256(args.lock.read_bytes()).hexdigest():
        raise ValueError('Render report differs from the current lock bytes')
    packet = build(json.loads(args.lock.read_bytes()), args.cache, args.renders, json.loads(args.render_report.read_bytes()))
    args.output.write_text(json.dumps(packet, indent=2) + '\n')
    print(json.dumps({'components': packet['components_count'], 'helm_releases': packet['helm_releases'], 'runtime_accepted': False}))


if __name__ == '__main__': main()
