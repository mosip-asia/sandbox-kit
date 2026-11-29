"""One guarded continuation of the pinned, partially completed MISP onboarder."""
import base64
import copy
import json
import os
import re
import time

from esignet_misp import contract
from reference_first_run import InitializationRecord
from reference_runtime import next_read_phase

JOB = 'kit-esignet-partner-resume'
NATIVE_JOB = 'esignet-partner-onboarder-esignet'
SCRIPT = r'''set -eu
cd /home/mosip
trap 'rm -f /tmp/kit-partner-auth.json /tmp/kit-partner-resume.json' EXIT
URL="https://$(printenv mosip-api-internal-host)"
EXTERNAL_URL="https://$(printenv mosip-esignet-host)"
KEYCLOAK_URL="$(printenv keycloak-external-url)"
KEYCLOAK_PASSWORD="$(printenv admin-password)"
PARTNER_PASSWORD="$(sed -n 's/^[[:space:]]*--env-var partner-manager-password=\([^[:space:]\\]*\).*/\1/p' default.sh | head -n 1)"
test -n "$PARTNER_PASSWORD"
DATE="$(date -u +%FT%T.%3NZ)"
set -- --delay-request 2000 --bail \
 --env-var url="$URL" --env-var external-url="$EXTERNAL_URL" --env-var request-time="$DATE" \
 --env-var partner-manager-username=esignet-kc-mockusername --env-var partner-manager-password="$PARTNER_PASSWORD" \
 --env-var application-id=partner --env-var module-clientid=mosip-pms-client --env-var module-secretkey="$mosip_pms_client_secret" \
 --env-var policy-group-name=mpolicygroup-default-esignet --env-var policy-name=mpolicy-default-esignet \
 --env-var partner-kc-username=mpartner-default-esignet --env-var partner-organization-name=IITB \
 --env-var partner-type=Misp_Partner --env-var partner-domain=MISP --env-var keycloak-url="$KEYCLOAK_URL" \
 --env-var keycloak-admin-password="$KEYCLOAK_PASSWORD" --env-var keycloak-admin-username="$KEYCLOAK_ADMIN_USER"
newman run onboarding.postman_collection.json -e onboarding.postman_environment.json "$@" \
 --folder login-to-keycloak-as-admin --folder get-user-details --folder authenticate-to-upload-certs \
 --export-environment /tmp/kit-partner-auth.json -r cli
newman run onboarding.postman_collection.json -e /tmp/kit-partner-auth.json "$@" \
 --folder download-esignet-root-certificate --folder download-esignet-leaf-certificate --folder download-esignet-partner-certificate \
 --folder authenticate-to-upload-certs --folder upload-ca-certificate --folder upload-intermediate-ca-certificate \
 --folder upload-leaf-certificate --folder activate-partner --folder upload-signed-esignet-certificate \
 --folder partner_request_mapping_to_policyname --folder approve-partner-mapping-to-policy \
 --folder create-the-MISP-license-key-for-partner --export-environment /tmp/kit-partner-resume.json \
 -d ./default-esignet-misp-policy.json -r cli
MISP_LICENSE_KEY="$(jq -er '.values[] | select(.key == "mpartner-default-esignet-misp-license-key") | .value | select(type == "string" and length > 0 and . != "null")' /tmp/kit-partner-resume.json)"
kubectl create secret generic esignet-misp-onboarder-key -n "$ns_esignet" --from-literal=mosip-esignet-misp-key="$MISP_LICENSE_KEY" --dry-run=client -o yaml | kubectl apply -f - >/dev/null
newman run onboarding.postman_collection.json --delay-request 2000 -e /tmp/kit-partner-resume.json --bail \
 --env-var keycloak-url="$KEYCLOAK_URL" --env-var keycloak-admin-password="$KEYCLOAK_PASSWORD" \
 --env-var keycloak-admin-username="$KEYCLOAK_ADMIN_USER" --env-var partner-manager-username=esignet-kc-mockusername \
 --folder login-to-keycloak-as-admin --folder get-user-details --folder delete-user -r cli
'''


def assert_partial(pms, core, iam, kube, expected_uid):
    """Require the exact observed interruption; reject any progressed destination."""
    c = contract()
    sql = """SELECT json_build_object(
      'policy', (SELECT count(*) FROM pms.auth_policy WHERE name='{policy_name}'),
      'policy_active', (SELECT count(*) FROM pms.auth_policy WHERE name='{policy_name}' AND is_active=true),
      'group', (SELECT count(*) FROM pms.policy_group WHERE name='{policy_group_name}'),
      'group_active', (SELECT count(*) FROM pms.policy_group WHERE name='{policy_group_name}' AND is_active=true),
      'partner', (SELECT count(*) FROM pms.partner WHERE id='{partner_id}' AND is_active=false AND approval_status='InProgress' AND certificate_alias IS NULL),
      'misp', (SELECT count(*) FROM pms.misp WHERE id='{partner_id}' OR user_id='{partner_id}'),
      'requests', (SELECT count(*) FROM pms.partner_policy_request WHERE part_id='{partner_id}'),
      'mappings', (SELECT count(*) FROM pms.partner_policy WHERE part_id='{partner_id}'),
      'licences', (SELECT count(*) FROM pms.misp_license WHERE misp_id='{partner_id}'));""".format(**c)
    expected = {'policy': 1, 'policy_active': 1, 'group': 1, 'group_active': 1, 'partner': 1,
                'misp': 0, 'requests': 0, 'mappings': 0, 'licences': 0}
    if pms._query(sql) != expected:
        raise ValueError('Partner state does not match the reviewed interruption')
    if core._query("SELECT json_build_object('signed', count(*)) FROM keymgr.partner_cert_store WHERE partner_domain='MISP' AND NOT COALESCE(is_deleted,false);") != {'signed': 0}:
        raise ValueError('MISP certificate state changed before continuation')
    users = iam._get('realms/mosip/users?username=esignet-kc-mockusername&exact=true&first=0&max=2')
    if (not isinstance(users, list) or len(users) != 1 or users[0].get('username') != c['temporary_iam_user'] or
            users[0].get('enabled') is not True):
        raise ValueError('Expected exactly one native temporary IAM user')
    secret = kube.obj('main', ['get', 'secret', c['secret_name'], '-n', c['namespace']])
    meta = secret.get('metadata', {})
    if (not expected_uid or meta.get('uid') != expected_uid or meta.get('name') != c['secret_name'] or
            meta.get('namespace') != c['namespace'] or set(secret.get('data', {})) != {c['secret_key']} or
            base64.b64decode(secret['data'][c['secret_key']], validate=True)):
        raise ValueError('The reviewed MISP Secret is no longer empty and retained')


def recovery_job(native, domain, name=JOB, script=SCRIPT, extra_env=()):
    """Reuse only the exact pinned Job image and references, without its entrypoint."""
    if not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*', domain):
        raise ValueError('Invalid reviewed eSignet domain')
    meta = native.get('metadata', {})
    template = native.get('spec', {}).get('template', {})
    spec = template.get('spec', {})
    containers = spec.get('containers', [])
    expected_image = 'docker.io/mosipid/partner-onboarder@' + contract()['linux_amd64_digest']
    if (meta.get('name') != NATIVE_JOB or meta.get('namespace') != 'esignet' or
            native.get('status', {}).get('succeeded') != 1 or len(containers) != 1 or
            containers[0].get('name') != NATIVE_JOB or containers[0].get('image') != expected_image or
            spec.get('serviceAccountName') != 'esignet-partner-onboarder' or
            template.get('metadata', {}).get('annotations', {}).get('sidecar.istio.io/inject') != 'false'):
        raise ValueError('Native onboarding Job differs from the pinned interruption')
    sources = containers[0].get('envFrom', [])
    expected_sources = [('configMapRef', 'onboarder-namespace'), ('configMapRef', 's3'),
                        ('secretRef', 's3'), ('secretRef', 'keycloak'), ('secretRef', 'keycloak-client-secrets'),
                        ('configMapRef', 'global'), ('configMapRef', 'keycloak-env-vars'), ('configMapRef', 'keycloak-host')]
    if [(next(iter(x)), next(iter(x.values())).get('name')) for x in sources] != expected_sources:
        raise ValueError('Native onboarding environment references differ')
    c = {'name': 'partner-resume', 'image': expected_image, 'imagePullPolicy': containers[0].get('imagePullPolicy', 'IfNotPresent'),
         'envFrom': copy.deepcopy(sources), 'command': ['/bin/sh', '-c', script],
         'env': [{'name': 'mosip-esignet-host', 'value': 'esignet.' + domain}, *copy.deepcopy(list(extra_env))]}
    return {'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': {'name': name, 'namespace': 'esignet'},
            'spec': {'backoffLimit': 0, 'activeDeadlineSeconds': 900,
                     'template': {'metadata': {'annotations': {'sidecar.istio.io/inject': 'false'}},
                                  'spec': {'restartPolicy': 'Never', 'serviceAccountName': 'esignet-partner-onboarder',
                                           'containers': [c]}}}}


def resume(operation):
    """Execute at most one scoped continuation, retaining protected output."""
    if operation.config.get('partner_resume_allowed') is not True:
        raise ValueError('Partner continuation must be explicitly bound to the review')
    expected_uid = operation.state_owners.get(('kubernetes_secret_v1', contract()['secret_name']))
    assert_partial(operation.partner_database, operation.certificate_database, operation.iam_collector(), operation.kube, expected_uid)
    native = operation.kube.obj('main', ['get', 'job', NATIVE_JOB, '-n', 'esignet'])
    job = recovery_job(native, operation.lock['esignet']['domain'])
    existing = operation.kube.call('main', ['get', 'job', JOB, '-n', 'esignet', '--ignore-not-found', '-o', 'json'])
    if existing.strip():
        raise ValueError('A partner continuation Job already exists; inspect it before any retry')
    marker = InitializationRecord(operation.commands, 'esignet-partner-recovery', operation.generation)
    marker.restore()
    if marker.path.exists():
        raise ValueError('Partner continuation already attempted; inspect its outcome')
    with open(marker.path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
        json.dump({'status': 'started', 'binding': {'environment': operation.commands.environment,
                   'inputs_sha256': operation.config['initializer_input']['sha256']}}, stream)
        stream.flush(); os.fsync(stream.fileno())
    marker.publish()
    record = operation.config['guard']['clusters']['main']['kubeconfig']
    from reference_runtime import read_bound
    read_bound(record['path'], record['sha256'])
    base = [operation.kube.kubectl, '--kubeconfig=' + record['path'], '--request-timeout=30s']
    created = False
    created_uid = None
    try:
        raw = operation.commands.invoke('esignet-partner-resume-create', base + ['create', '-f', '-', '-o', 'json'],
                                        timeout=60, input=json.dumps(job).encode())
        created = True
        created_uid = json.loads(raw).get('metadata', {}).get('uid')
        if not created_uid:
            raise ValueError('Partner continuation Job UID was not returned')
        deadline = min(time.monotonic() + 660, time.monotonic() + (operation.commands.expiry - operation.commands.now()).total_seconds() - 20)
        while time.monotonic() < deadline:
            status = operation.kube.obj('main', ['get', 'job', JOB, '-n', 'esignet']).get('status', {})
            if status.get('succeeded') == 1:
                break
            if status.get('failed', 0) or any(x.get('type') == 'Failed' and x.get('status') == 'True' for x in status.get('conditions', [])):
                raise ValueError('Partner continuation Job failed; inspect protected output before any retry')
            time.sleep(5)
        else:
            raise ValueError('Partner continuation timed out; inspect protected output before any retry')
    finally:
        if created:
            current = operation.kube.obj('main', ['get', 'job', JOB, '-n', 'esignet'])
            if not created_uid or current.get('metadata', {}).get('uid') != created_uid:
                raise ValueError('Partner continuation Job identity changed; manual inspection required')
            try:
                operation.commands.invoke('esignet-partner-resume-logs', base + ['logs', 'job/' + JOB, '-n', 'esignet', '--all-containers=true'], timeout=60)
            finally:
                operation.commands.invoke('esignet-partner-resume-delete', base + ['delete', 'job', JOB, '-n', 'esignet', '--wait=true', '--timeout=60s'], timeout=75)
