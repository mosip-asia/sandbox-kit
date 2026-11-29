#!/usr/bin/env python3
"""Foundation-only NFS/PG persistence fixture. Never runs a MOSIP journey.

Write once, then assert from a newly created Pod after reapply/recovery. Assert
mode refuses missing claims and never recreates data. Cleanup removes only the
test Pod and Secret; PVCs/PVs/disks remain for an explicit retention decision.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess

NAMESPACE = 'kit-foundation-test'
LABELS = {'app.kubernetes.io/managed-by': 'sandbox-kit-foundation-test'}
CLAIMS = {'rwo': ('nfs-csi', 'ReadWriteOnce'), 'rwx': ('nfs-csi', 'ReadWriteMany'),
          'activemq': ('nfs-csi-activemq', 'ReadWriteOnce')}


def fixtures(image, server, password, mode, observation=False):
    namespace = NAMESPACE + '-observ' if observation else NAMESPACE
    claims = {key: value for key, value in CLAIMS.items() if not observation or key != 'activemq'}
    objects = [{'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': namespace, 'labels': LABELS}}]
    for name, (storage, access) in claims.items():
        objects.append({'apiVersion': 'v1', 'kind': 'PersistentVolumeClaim',
                        'metadata': {'name': name, 'namespace': namespace, 'labels': LABELS},
                        'spec': {'storageClassName': storage, 'accessModes': [access],
                                 'resources': {'requests': {'storage': '1Gi'}}}})
    if not observation:
        objects.append({'apiVersion': 'v1', 'kind': 'Secret',
                    'metadata': {'name': 'postgres-probe', 'namespace': namespace, 'labels': LABELS},
                    'type': 'Opaque', 'data': {'password': base64.b64encode(password).decode()}})
    script = 'set -eu\n'
    for name in claims:
        data = 'sandboxkit-foundation-v1:' + name
        digest = hashlib.sha256(data.encode()).hexdigest()
        script += f'if [ "$MODE" = write ] && [ ! -e /{name}/proof ]; then printf %s {data} > /{name}/proof; fi\n'
        script += f'printf "%s  %s\\n" {digest} /{name}/proof | sha256sum --check --status\n'
    postgres_script = '''if [ "$MODE" = write ]; then
psql -X -v ON_ERROR_STOP=1 -q <<'SQL'
CREATE SCHEMA IF NOT EXISTS kit_foundation_probe;
CREATE TABLE IF NOT EXISTS kit_foundation_probe.persistence (id integer PRIMARY KEY, marker text NOT NULL);
INSERT INTO kit_foundation_probe.persistence VALUES (1, 'sandboxkit-foundation-v1') ON CONFLICT DO NOTHING;
SQL
fi
test "$(psql -XAt -v ON_ERROR_STOP=1 -c "SELECT marker FROM kit_foundation_probe.persistence WHERE id=1")" = sandboxkit-foundation-v1
test "$(psql -XAt -v ON_ERROR_STOP=1 -c 'SHOW data_directory')" = /srv/postgres/postgresql/15/main
version=$(psql -XAt -v ON_ERROR_STOP=1 -c 'SHOW server_version_num')
test "$version" -ge 150000 && test "$version" -lt 160000
printf '%s\\n' '{"nfs_file_hashes":true,"postgres_row":true,"postgres_major":15,"postgres_data_directory":true}'
'''
    script += "printf '%s\\n' '{\"nfs_file_hashes\":true}'\n" if observation else postgres_script
    env = [{'name': 'MODE', 'value': mode}]
    if not observation:
        env += [{'name': 'PGHOST', 'value': server}, {'name': 'PGPORT', 'value': '5433'},
                {'name': 'PGDATABASE', 'value': 'postgres'}, {'name': 'PGUSER', 'value': 'postgres'},
                {'name': 'PGPASSWORD', 'valueFrom': {'secretKeyRef': {'name': 'postgres-probe', 'key': 'password'}}}]
    objects.append({'apiVersion': 'v1', 'kind': 'Pod',
                    'metadata': {'name': 'probe', 'namespace': namespace, 'labels': LABELS},
                    'spec': {'restartPolicy': 'Never',
                             'securityContext': {'runAsUser': 1001, 'runAsGroup': 1001, 'runAsNonRoot': True},
                             'containers': [{'name': 'probe', 'image': image, 'command': ['/bin/sh', '-c', script],
                                             'env': env,
                                             'volumeMounts': [{'name': name, 'mountPath': '/' + name} for name in claims]}],
                             'volumes': [{'name': name, 'persistentVolumeClaim': {'claimName': name}} for name in claims]}})
    return objects


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lock', required=True, type=Path)
    parser.add_argument('--kubectl', default='/var/lib/rancher/rke2/bin/kubectl')
    parser.add_argument('--kubeconfig', default='/etc/rancher/rke2/rke2.yaml')
    parser.add_argument('--server', required=True)
    parser.add_argument('--password-file', type=Path)
    parser.add_argument('--mode', choices=['write', 'assert', 'cleanup'], required=True)
    parser.add_argument('--cluster', choices=['main', 'observ'], default='main')
    parser.add_argument('--environment', help='registered environment id; required for the observation cluster')
    parser.add_argument('--domain', help='registered environment domain, which names the NFS export')
    parser.add_argument('--execute-reviewed-test', action='store_true')
    args = parser.parse_args()
    observation = args.cluster == 'observ'
    namespace = NAMESPACE + '-observ' if observation else NAMESPACE
    claims = {key: value for key, value in CLAIMS.items() if not observation or key != 'activemq'}
    lock = json.loads(args.lock.read_bytes())
    image = next(row for row in lock['reference_image_manifests'] if '/postgres-init:' in row['image'])
    locator = image['registry'] + '/' + image['repository'] + '@' + image['linux_amd64_digest']
    if not args.execute_reviewed_test:
        print(json.dumps({'mode': args.mode, 'cluster': args.cluster, 'executed': False, 'claims': list(claims), 'image': locator}))
        return

    def kubectl(*argv, obj=None):
        result = subprocess.run([args.kubectl, '--kubeconfig=' + args.kubeconfig] + list(argv),
                                input=json.dumps(obj) if obj is not None else None,
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError('Foundation kubectl operation failed; inspect protected node logs')
        return result.stdout

    if args.mode == 'cleanup':
        kubectl('-n', namespace, 'delete', 'pod/probe', 'secret/postgres-probe', '--ignore-not-found=true', '--wait=true')
        print(json.dumps({'fixture_pod_secret_removed': True, 'claims_pvs_disks_retained': True}))
        return
    if not observation and (not args.password_file or args.password_file.stat().st_mode & 0o077):
        raise ValueError('Protected PG password file required')
    password = b'' if observation else args.password_file.read_bytes().strip()
    if not observation and (len(password) != 64 or any(c not in b'0123456789abcdef' for c in password)):
        raise ValueError('Unexpected retained password format')
    if args.mode == 'assert':
        for name in claims:
            current = json.loads(kubectl('-n', namespace, 'get', 'pvc', name, '-o', 'json'))
            if current['status']['phase'] != 'Bound':
                raise ValueError('Missing bound original PVC; persistence cannot pass')
    docs = fixtures(locator, args.server, password, args.mode, observation)
    if args.environment or observation:
        if not (args.environment and args.domain) or not re.fullmatch(r'[a-z][a-z0-9-]{0,38}[a-z0-9]', args.environment):
            raise ValueError('A registered environment id and domain are required for the ownership check')
        from pin_manifest_images import mark_ownership
        mark_ownership(docs, args.environment)
    if args.mode == 'write':
        kubectl('apply', '-f', '-', obj={'apiVersion': 'v1', 'kind': 'List', 'items': docs[:-1]})
    elif not observation:
        kubectl('apply', '-f', '-', obj=docs[-2])  # refresh only the test credential, never claims/data
    kubectl('-n', namespace, 'delete', 'pod/probe', '--ignore-not-found=true', '--wait=true')
    kubectl('apply', '-f', '-', obj=docs[-1])
    kubectl('-n', namespace, 'wait', '--for=jsonpath={.status.phase}=Succeeded', 'pod/probe', '--timeout=600s')
    result = json.loads(kubectl('-n', namespace, 'logs', 'probe').strip().splitlines()[-1])
    expected = {'nfs_file_hashes': True} if observation else {'nfs_file_hashes': True, 'postgres_row': True, 'postgres_major': 15, 'postgres_data_directory': True}
    if result != expected:
        raise ValueError('Probe did not establish every required persistence assertion')
    handles = []
    for name in claims:
        pvc = json.loads(kubectl('-n', namespace, 'get', 'pvc', name, '-o', 'json'))
        pv = json.loads(kubectl('get', 'pv', pvc['spec']['volumeName'], '-o', 'json'))
        if pv['spec']['persistentVolumeReclaimPolicy'] != 'Retain' or pv['spec']['csi']['driver'] != 'nfs.csi.k8s.io':
            raise ValueError('Unexpected PV owner/retention')
        if args.environment or observation:
            attributes = pv['spec']['csi'].get('volumeAttributes', {})
            share = '/srv/activemq' if name == 'activemq' else '/srv/nfs/mosip/' + args.domain
            if (pvc['spec'].get('storageClassName') != claims[name][0]
                    or attributes.get('server') != args.server or attributes.get('share') != share):
                raise ValueError('Persistence volume does not belong to the reviewed cluster support export')
        handles.append(pv['spec']['csi']['volumeHandle'])
    if len(set(handles)) != len(claims):
        raise ValueError('Claims unexpectedly alias a single backing directory')
    result.update(mode=args.mode, distinct_nfs_volumes=len(handles), full_mosip_acceptance=False)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
