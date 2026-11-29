#!/usr/bin/env python3
"""Thin SAML adapter using unchanged classes from pinned MOSIP Infra source.

No environment-file loading, certificate rotation, cloud creation or implicit
retry. The future guarded runner supplies its verified HTTP consumer and retained
protected credentials/signing material. Browser SSO acceptance remains separate.
"""
import ast
import contextlib
import hashlib
import json
import os
import re
import sys
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-observation'
UPSTREAM = 'Rancher-keycloak-integration/automation_script.py'
sys.path.insert(0, str(KIT / 'scripts/implementation'))
from kit_environments import reference_identity

REF = reference_identity()
HOST = 'https://' + REF['hosts']['rancher']
IAM = 'https://' + REF['hosts']['iam-observ']
SAML = {'display_name_field': 'givenName', 'username_field': 'email', 'uid_field': 'username',
        'groups_field': 'member', 'access_mode': 'unrestricted'}


def upstream_classes(http, root=SOURCE):
    manifest = json.loads((root / 'source-manifest.json').read_bytes())
    rows = [row for row in manifest['files'] if row['path'] == UPSTREAM and row['commit'] == '9b708fefbda9af5dd0b566317a2ce3b25d76dfe9']
    raw = (root / UPSTREAM).read_bytes()
    if len(rows) != 1 or hashlib.sha256(raw).hexdigest() != rows[0]['sha256']:
        raise ValueError('Pinned Rancher integration source changed')
    tree = ast.parse(raw, filename=UPSTREAM)
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef) and node.name in ['KeycloakAPI', 'RancherAPI']]
    if [node.name for node in classes] != ['KeycloakAPI', 'RancherAPI']:
        raise ValueError('Pinned integration API classes are missing or ambiguous')
    # Execute the exact two class definitions. The upstream dotenv loader, main,
    # certificate generator and environment defaults are intentionally not run.
    namespace = {'requests': http, '__name__': 'kit_pinned_infra_saml'}
    exec(compile(ast.Module(body=classes, type_ignores=[]), UPSTREAM, 'exec'), namespace)
    return namespace['KeycloakAPI'], namespace['RancherAPI']


def protected_text(path):
    if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError('Retained private regular file required')
    return path.read_text()



def bind_runtime_configuration(commands, identity_path, identity_sha256, token_path, token_sha256):
    """Bind pre-deploy admin identity to a separately reviewed live Rancher token.

    A fresh Rancher token is a post-OBS handoff. Never require a fabricated token
    before the server exists, or silently reuse another environment's token.
    """
    from reference_runtime import read_bound
    if os.environ.get('KIT_OPERATION_GUARD')!='environment/'+commands.environment or commands.environment!=REF['id'] or commands.now()>=commands.expiry:
        raise ValueError('Live reference guard and deadline required')
    def unique(pairs):
        value={}
        for k,v in pairs:
            if k in value:raise ValueError('Duplicate retained admin identity field')
            value[k]=v
        return value
    raw=read_bound(identity_path,identity_sha256)
    if len(raw)>1024*1024:raise ValueError('Oversized admin identity input')
    identity=json.loads(raw,object_pairs_hook=unique)
    fields={'keycloak_admin_user','keycloak_admin_password','admin_email','admin_firstname'}
    if not isinstance(identity,dict) or set(identity)!=fields or any(not isinstance(v,str) or not v.strip() for v in identity.values()) or len(identity['keycloak_admin_password'])<32 or '@' not in identity['admin_email']:
        raise ValueError('Explicit retained admin identity required')
    token=read_bound(token_path,token_sha256).decode().strip()
    if not token or len(token)>4096 or any(c.isspace() for c in token) or token.count(':')!=1 or not all(token.split(':')):
        raise ValueError('Actual reviewed Rancher API token handoff required')
    return {**identity,'rancher_token':token}


def reconcile(http, configuration, signing_key, signing_certificate, work):
    """Reconcile with a caller-verified HTTP consumer, never logging raw output publicly.

    The caller must hold the environment operation guard and bind all source,
    HTTP-consumer and private input hashes to the approved execution review.
    """
    fields = {'keycloak_admin_user', 'keycloak_admin_password', 'admin_email', 'admin_firstname', 'rancher_token'}
    if set(configuration) != fields or any(not isinstance(v, str) or not v for v in configuration.values()):
        raise ValueError('Explicit retained integration credentials and admin identity required')
    if len(configuration['keycloak_admin_password']) < 32 or '@' not in configuration['admin_email']:
        raise ValueError('Protected admin credential and explicit email required')
    private_key = protected_text(signing_key)
    certificate = protected_text(signing_certificate)
    if 'PRIVATE KEY-----' not in private_key or 'BEGIN CERTIFICATE-----' not in certificate:
        raise ValueError('Retained SAML signing key and certificate required')
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    if work.is_symlink() or work.stat().st_mode & 0o077:
        raise ValueError('Private integration work directory required')
    keycloak_type, rancher_type = upstream_classes(http)
    descriptor = work / 'saml-descriptor.xml'
    if descriptor.exists() and (descriptor.is_symlink() or descriptor.stat().st_mode & 0o077):
        raise ValueError('Private retained descriptor path required')
    # Source API diagnostics can contain response bodies. Capture all diagnostics
    # in an exclusive private log; callers only receive the sanitized result.
    log = work / 'integration.log'
    with open(log, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            keycloak = keycloak_type({'host': IAM, 'realm': 'master', 'admin_user': configuration['keycloak_admin_user'],
                                     'admin_password': configuration['keycloak_admin_password'], 'base_path': '/auth'})
            keycloak.get_token()
            keycloak.update_admin_user(configuration['admin_email'], configuration['admin_firstname'])
            client_id = keycloak.create_saml_client(HOST)
            keycloak.create_protocol_mappers(client_id, SAML)
            # Reserve with mode 0600 before the upstream method opens it for write.
            if not descriptor.exists():
                with open(descriptor, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)):
                    pass
            metadata = keycloak.download_saml_descriptor(str(descriptor))
            rancher = rancher_type({'host': HOST, 'token': configuration['rancher_token']})
            rancher.configure_keycloak_saml(metadata, private_key, certificate, SAML)
            response = http.get(HOST + '/v3/keyCloakConfigs/keycloak', headers=rancher.get_headers(), timeout=30)
            response.raise_for_status()
            actual = response.json()
            if actual.get('enabled') is not True or actual.get('rancherApiHost') != HOST or actual.get('idpMetadataContent') != metadata:
                raise RuntimeError('Rancher did not retain the requested SAML configuration')
    return {'saml_configuration_verified': True, 'signing_certificate_sha256': hashlib.sha256(certificate.encode()).hexdigest(),
            'browser_sso_accepted': False, 'main_cluster_import_accepted': False}


def validate_managed_agent(agent):
    metadata = agent.get('metadata', {})
    labels = metadata.get('labels') or {}
    containers = agent.get('spec', {}).get('template', {}).get('spec', {}).get('containers', [])
    env = {e.get('name'): e.get('value') for e in (containers[0].get('env', []) if len(containers) == 1 else [])}
    kit_owned = labels.get('created-by-sandbox-kit') == 'true' and labels.get('sandbox-kit-environment') == REF['label']
    # After import Rancher replaces the agent with its own reconciled Deployment,
    # which carries no labels; accept only that exact Rancher-managed form.
    rancher_reconciled = not labels and env.get('CATTLE_K8S_MANAGED') == 'true' and env.get('CATTLE_CLUSTER') == 'true'
    if (agent.get('kind') != 'Deployment' or metadata.get('name') != 'cattle-cluster-agent'
            or metadata.get('namespace') != 'cattle-system' or not (kit_owned or rancher_reconciled)):
        raise ValueError('Existing Rancher agent is not the owned Main deployment')
    if len(containers) != 1 or not any(e.get('name') == 'CATTLE_SERVER' and e.get('value') == HOST for e in containers[0].get('env', [])):
        raise ValueError('Existing Rancher agent targets another server')


def agent_management_enabled(agent):
    for container in agent.get('spec', {}).get('template', {}).get('spec', {}).get('containers', []):
        for env in container.get('env', []):
            if env.get('name') == 'CATTLE_FEATURES':
                return 'multi-cluster-management-agent=true' in env.get('value', '').split(',')
    return False


def recover_agent_features(http, token, registration, agent, expected_uid, patch_agent):
    """Restore only the feature env from Rancher's recorded controller values."""
    validate_managed_agent(agent)
    if not expected_uid or agent.get('metadata', {}).get('uid') != expected_uid:
        raise ValueError('Reviewed Rancher agent deployment identity changed')
    if agent_management_enabled(agent):
        raise ValueError('Agent management is enabled; this recovery does not match the failure')
    cluster_id = registration['cluster_id']
    if not re.fullmatch(r'c-[a-z0-9-]{3,64}', cluster_id) or registration['cluster_name'] != REF['id']:
        raise ValueError('Real reviewed Main cluster identity required')
    headers = {'Authorization': 'Bearer ' + token}
    url = HOST + '/v3/clusters/' + cluster_id
    response = http.get(url, headers=headers, timeout=30, allow_redirects=False)
    response.raise_for_status()
    cluster = response.json()
    if (cluster.get('id') != cluster_id or cluster.get('name') != REF['id']
            or cluster.get('labels', {}).get('created-by-sandbox-kit') != 'true'
            or cluster.get('labels', {}).get('sandbox-kit-environment') != REF['label']
            or cluster.get('agentFeatures', {}).get('multi-cluster-management-agent') is not True):
        raise ValueError('Rancher does not confirm the owned controller-managed agent features')
    features = cluster['agentFeatures']
    if any(not re.fullmatch(r'[a-z][a-z0-9-]*', k) or type(v) is not bool for k, v in features.items()):
        raise ValueError('Rancher controller feature values are invalid')
    value = ','.join(k + '=' + str(v).lower() for k, v in sorted(features.items()))
    env = agent['spec']['template']['spec']['containers'][0]['env']
    indexes = [i for i, e in enumerate(env) if e.get('name') == 'CATTLE_FEATURES']
    if len(indexes) > 1: raise ValueError('Ambiguous Rancher agent features')
    path = '/spec/template/spec/containers/0/env'
    # UID and complete old env tests reject replacement or concurrent changes.
    operations = [{'op': 'test', 'path': '/metadata/uid', 'value': expected_uid},
                  {'op': 'test', 'path': path, 'value': env}]
    if indexes:
        operations.append({'op': 'replace', 'path': path + '/' + str(indexes[0]),
                           'value': {'name': 'CATTLE_FEATURES', 'value': value}})
    else:
        operations.append({'op': 'add', 'path': path + '/-',
                           'value': {'name': 'CATTLE_FEATURES', 'value': value}})
    patch_agent(operations)
    return {'controller_agent_features_restored': True}


def reconcile_import(http, token, registration, lock, apply_resources, rollout_agent, read_documents, observe_cluster=None, read_agent=None):
    """Adapt pinned RKE2's kubectl apply import recipe with explicit assertions.

    The protected review binds the generated registration manifest hash and real
    Rancher cluster ID. Bootstrap is applied only when the agent is absent; later
    calls preserve the controller-managed deployment. Namespace existence is not a
    success signal. Callbacks target the reviewed main kubeconfig, never OBS.
    """
    import time
    from pin_manifest_images import mark_ownership, pin_images
    if set(registration) != {'cluster_id', 'cluster_name', 'import_url', 'manifest_sha256'}:
        raise ValueError('Reviewed Rancher registration identity and manifest hash required')
    cluster_id = registration['cluster_id']
    if not re.fullmatch(r'c-[a-z0-9-]{3,64}', cluster_id) or registration['cluster_name'] != REF['id']:
        raise ValueError('Real reviewed Rancher cluster identity for the registered environment required')
    if not re.fullmatch(HOST.replace('.', r'\.') + r'/v3/import/[A-Za-z0-9_-]+\.yaml', registration['import_url']):
        raise ValueError('Only the reviewed Rancher origin/import path is allowed')
    if not re.fullmatch('[0-9a-f]{64}', registration['manifest_sha256']) or not isinstance(token, str) or not token:
        raise ValueError('Protected Rancher token and explicit manifest digest required')
    headers = {'Authorization': 'Bearer ' + token}
    cluster_url = HOST + '/v3/clusters/' + cluster_id
    def cluster_record():
        response = http.get(cluster_url, headers=headers, timeout=30, allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError('Rancher cluster identity lookup failed')
        value = response.json()
        if value.get('id') != cluster_id or value.get('name') != registration['cluster_name']:
            raise ValueError('Rancher cluster differs from the protected registration review')
        if observe_cluster is not None: observe_cluster(value)
        return value
    if not callable(read_agent): raise ValueError('Live Main agent observer required before import')
    actual = cluster_record()
    existing_agent = read_agent()
    response = http.get(registration['import_url'], headers=headers, timeout=30, allow_redirects=False)
    if response.status_code != 200 or len(response.content) > 2 * 1024 * 1024 or hashlib.sha256(response.content).hexdigest() != registration['manifest_sha256']:
        raise ValueError('Rancher registration manifest differs from its reviewed bytes')
    objects = read_documents(response.content)
    if not objects or any(obj.get('metadata', {}).get('namespace', 'cattle-system') != 'cattle-system' or (obj.get('kind') == 'Namespace' and obj.get('metadata', {}).get('name') != 'cattle-system') for obj in objects):
        raise ValueError('Import must remain in its declared cattle-system namespace')
    pin_images(objects, lock)
    mark_ownership(objects, REF['id'])
    # The import URL is a bootstrap template, not Rancher's reconciled agent.
    # Reapplying it removes controller-generated CATTLE_FEATURES and disables MCM.
    if existing_agent:
        validate_managed_agent(existing_agent)
        if actual.get('agentFeatures', {}).get('multi-cluster-management-agent') is True and not agent_management_enabled(existing_agent):
            raise ValueError('Rancher-managed agent features were removed; use scoped agent feature recovery')
    else:
        if actual.get('agentFeatures', {}).get('multi-cluster-management-agent') is True:
            raise ValueError('Previously managed Rancher agent is absent; inspect before recovery')
        apply_resources(objects)
    rollout_agent('cattle-system', 'cattle-cluster-agent', 600)
    for attempt in range(60):
        actual = cluster_record()
        if actual.get('state') == 'active': break
        if attempt < 59: time.sleep(2)
    if actual.get('state') != 'active':
        raise RuntimeError('Rancher import did not become active within 120s; inspect protected cluster status')
    return {'cluster_id': cluster_id, 'registration_reconciled': True, 'agent_rollout_verified': True,
            'rancher_cluster_active': True, 'full_mosip_compatibility_accepted': False}
