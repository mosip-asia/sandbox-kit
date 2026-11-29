"""Read-only native MISP onboarding checks. Never issue or copy licence values.

The native image's entrypoint can mask a failed Newman invocation. A successful
Job is therefore insufficient: check PMS, its generated Secret, certificate
exchange and cleanup of the temporary IAM user independently.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.parse import quote
from reference_runtime import next_read_phase

CONTRACT = Path(__file__).resolve().parents[2]/'terraform/upstream/infra-esignet/onboarder-contract.json'


def contract():
    return json.loads(CONTRACT.read_bytes())


def temporary_user_absent(iam):
    name = contract()['temporary_iam_user']
    rows = iam._get('realms/mosip/users?username='+quote(name, safe='')+'&exact=true&first=0&max=2')
    if not isinstance(rows, list) or rows:
        raise ValueError('Native temporary onboarding IAM user exists; reconcile before proceeding')
    return True


def fresh(pms, iam):
    c = contract()
    result = pms._query("SELECT json_build_object('misp', EXISTS(SELECT 1 FROM pms.misp WHERE id='{partner_id}' OR user_id='{partner_id}'), 'policy', EXISTS(SELECT 1 FROM pms.auth_policy WHERE name='{policy_name}'), 'policy_group', EXISTS(SELECT 1 FROM pms.policy_group WHERE name='{policy_group_name}'));".format(**c))
    temporary_user_absent(iam)
    return result == {'misp': False, 'policy': False, 'policy_group': False}


def licence_proof(secret, pms_rows, environment, expected_uid):
    """Compare only hashes in reports. Empty/unissued/foreign keys never pass."""
    c = contract(); meta = secret.get('metadata', {})
    labels = {'created-by-sandbox-kit': 'true', 'sandbox-kit-environment': environment+'-sandbox-kit'}
    if (not expected_uid or meta.get('uid') != expected_uid or meta.get('namespace') != c['namespace'] or
            meta.get('name') != c['secret_name'] or any(meta.get('labels', {}).get(k) != v for k, v in labels.items()) or
            set(secret.get('data', {})) != {c['secret_key']}):
        raise ValueError('Native MISP output must retain its exact Terraform-owned Secret UID and labels')
    try:
        value = base64.b64decode(secret['data'][c['secret_key']], validate=True).decode('utf-8')
    except (ValueError, UnicodeError) as exc:
        raise ValueError('Malformed native MISP output') from exc
    if (not value or len(value) > 128 or value.lower() in ('null', 'undefined', 'none') or
            any(ch.isspace() or ord(ch) < 32 for ch in value)):
        raise ValueError('Native MISP key is empty or unissued')
    rows = pms_rows.get('licences')
    hashed = hashlib.sha256(value.encode()).hexdigest()
    if not isinstance(rows, list) or len(rows) != 1 or rows[0] != {
            'partner_id': c['partner_id'], 'policy_name': c['policy_name'],
            'policy_group_name': c['policy_group_name'], 'key_sha256': hashed}:
        raise ValueError('Actual active PMS partner/licence/policy differs from native Secret')
    return {'partner_id': c['partner_id'], 'secret_uid': expected_uid, 'key_sha256': hashed}


def certificate_proof(commands, esignet, core):
    """Verify the installed OIDC_PARTNER cert equals Core's signed MISP cert."""
    prefix = next_read_phase(commands, 'esignet-certificate')
    def write(name, pem):
        if not isinstance(pem, str) or not pem.strip() or len(pem) > 128*1024:
            raise ValueError('Bounded public certificate evidence required')
        path = commands.work/(prefix+'-'+name)
        with open(path, 'x', opener=lambda p,f: os.open(p,f,0o600)) as stream: stream.write(pem)
        return str(path)
    # eSignet's and Core's signing keys are HSM-held, so neither database stores their
    # certificates. Prove the exchange from what each side does record: the installed
    # thumbprint, Core's re-signed certificate and the partner's uploaded CA chain.
    installed = esignet.get('thumbprints'); rows = core.get('certificates'); trusted = core.get('trusted')
    if not isinstance(installed, list) or len(installed) != 1 or not isinstance(rows, list) or not rows or not trusted:
        raise ValueError('Native signed certificate exchange has not converged')
    def der(path, label):
        return commands.invoke(prefix+'-'+label, ['openssl', 'x509', '-in', path, '-outform', 'DER'], timeout=15)
    def public_key(path, label):
        return commands.invoke(prefix+'-'+label, ['openssl', 'x509', '-in', path, '-noout', '-pubkey'], timeout=15)
    matches = []
    for i, row in enumerate(rows):
        candidate = write('esignet-core-signed-'+str(i)+'.pem', row.get('signed')); data = der(candidate, 'signed-'+str(i))
        if hashlib.sha256(data).hexdigest() == installed[0]:
            matches.append((candidate, data, row))
    if len(matches) != 1:
        raise ValueError('Installed eSignet certificate differs from Core signed MISP certificate')
    signed, raw, row = matches[0]
    path = write('esignet-core-uploaded.pem', row.get('uploaded'))
    if public_key(signed, 'signed-key') != public_key(path, 'uploaded-key'):
        raise ValueError('Core signed a different key than the partner uploaded')
    ca = write('esignet-core-ca.pem', '\n'.join(trusted))
    commands.invoke(prefix+'-trust', ['openssl', 'verify', '-no-CAfile', '-no-CApath', '-no-CAstore',
        '-trusted', ca, '-partial_chain', '-purpose', 'any', path], timeout=15)
    return hashlib.sha256(raw).hexdigest()


def issued_licence(pms, kube, commands, expected_uid):
    """The retained Secret holds a key matching exactly one active, valid PMS licence."""
    c = contract()
    rows = pms._query("""SELECT json_build_object('licences', COALESCE(json_agg(json_build_object(
        'partner_id', m.id, 'policy_name', p.name, 'policy_group_name', g.name,
        'key_sha256', encode(sha256(convert_to(l.license_key,'UTF8')),'hex'))), '[]'::json))
        FROM pms.partner m JOIN pms.misp_license l ON l.misp_id=m.id
        JOIN pms.auth_policy p ON p.id=l.policy_id JOIN pms.policy_group g ON g.id=p.policy_group_id
        WHERE m.id='{partner_id}' AND m.is_active AND m.approval_status='approved'
        AND NOT COALESCE(m.is_deleted,false) AND l.is_active AND NOT COALESCE(l.is_deleted,false)
        AND l.valid_from_date <= CURRENT_TIMESTAMP AND l.valid_to_date > CURRENT_TIMESTAMP
        AND p.name='{policy_name}' AND p.is_active AND NOT COALESCE(p.is_deleted,false)
        AND g.name='{policy_group_name}' AND g.is_active AND NOT COALESCE(g.is_deleted,false);""".format(**c))
    secret = kube.obj('main', ['get', 'secret', c['secret_name'], '-n', c['namespace']])
    return licence_proof(secret, rows, commands.environment, expected_uid)


def verify(pms, esignet, core, kube, iam, commands, expected_uid, version):
    proof = issued_licence(pms, kube, commands, expected_uid)
    cert = esignet._query("""SELECT json_build_object('thumbprints', COALESCE(json_agg(lower(a.cert_thumbprint)), '[]'::json))
        FROM esignet.key_alias a WHERE a.app_id='OIDC_PARTNER' AND COALESCE(a.ref_id,'')='' AND NOT COALESCE(a.is_deleted,false)
        AND a.cert_thumbprint IS NOT NULL AND a.key_gen_dtimes <= CURRENT_TIMESTAMP AND a.key_expire_dtimes > CURRENT_TIMESTAMP;""")
    trust = core._query("""SELECT json_build_object('certificates', (SELECT COALESCE(json_agg(json_build_object('signed', signed_cert_data, 'uploaded', cert_data)),'[]'::json)
        FROM keymgr.partner_cert_store WHERE partner_domain='MISP' AND NOT COALESCE(is_deleted,false)
        AND cert_not_before <= CURRENT_TIMESTAMP AND cert_not_after > CURRENT_TIMESTAMP),
        'trusted', (SELECT COALESCE(json_agg(cert_data),'[]'::json) FROM keymgr.ca_cert_store WHERE partner_domain='MISP'
        AND NOT COALESCE(is_deleted,false) AND cert_not_before <= CURRENT_TIMESTAMP AND cert_not_after > CURRENT_TIMESTAMP));""")
    proof['certificate_sha256'] = certificate_proof(commands, cert, trust)
    temporary_user_absent(iam)
    return json.dumps(dict(proof, status='verified', applied_version=version,
        temporary_iam_user_absent=True, functional_login_accepted=False), sort_keys=True).encode()


def validate_handoff(value):
    c = contract()
    if (not isinstance(value, dict) or value.get('status') != 'verified' or value.get('partner_id') != c['partner_id'] or
            not isinstance(value.get('secret_uid'), str) or not value['secret_uid'] or
            value.get('temporary_iam_user_absent') is not True or
            any(not re.fullmatch('[0-9a-f]{64}', value.get(k, '')) for k in ('key_sha256','certificate_sha256'))):
        raise ValueError('A collected native MISP licence and certificate handoff is required')
    return value


def diagnose(pms, esignet, core, kube, iam, expected_uid):
    """Report counts and booleans for an interrupted onboarding. Never returns a licence value or hash."""
    c = contract()
    report = pms._query("""SELECT json_build_object(
      'misp_by_id', (SELECT count(*) FROM pms.misp WHERE id='{partner_id}'),
      'misp_by_user_id', (SELECT count(*) FROM pms.misp WHERE user_id='{partner_id}'),
      'misp_active', (SELECT count(*) FROM pms.misp WHERE (id='{partner_id}' OR user_id='{partner_id}') AND is_active AND NOT COALESCE(is_deleted,false)),
      'partner_active', (SELECT count(*) FROM pms.partner WHERE id='{partner_id}' AND is_active),
      'partner_status', (SELECT max(approval_status) FROM pms.partner WHERE id='{partner_id}'),
      'policy_requests', (SELECT count(*) FROM pms.partner_policy_request WHERE part_id='{partner_id}'),
      'policy_mappings', (SELECT count(*) FROM pms.partner_policy WHERE part_id='{partner_id}'),
      'licences_total', (SELECT count(*) FROM pms.misp_license),
      'licences', (SELECT COALESCE(json_agg(json_build_object(
        'misp_id_is_partner', l.misp_id='{partner_id}',
        'active', l.is_active, 'deleted', COALESCE(l.is_deleted,false),
        'has_policy', l.policy_id IS NOT NULL, 'policy_matches', COALESCE(p.name='{policy_name}',false),
        'group_matches', COALESCE(g.name='{policy_group_name}',false),
        'policy_active', COALESCE(p.is_active AND NOT COALESCE(p.is_deleted,false),false),
        'group_active', COALESCE(g.is_active AND NOT COALESCE(g.is_deleted,false),false),
        'starts_before_now', l.valid_from_date <= CURRENT_TIMESTAMP, 'ends_after_now', l.valid_to_date > CURRENT_TIMESTAMP,
        'key_sha256', encode(sha256(convert_to(l.license_key,'UTF8')),'hex'))), '[]'::json)
        FROM pms.misp_license l LEFT JOIN pms.auth_policy p ON p.id=l.policy_id LEFT JOIN pms.policy_group g ON g.id=p.policy_group_id
        WHERE l.misp_id='{partner_id}' OR l.misp_id IN (SELECT id FROM pms.misp WHERE id='{partner_id}' OR user_id='{partner_id}')));""".format(**c))
    secret = kube.obj('main', ['get', 'secret', c['secret_name'], '-n', c['namespace']])
    meta = secret.get('metadata', {})
    value = base64.b64decode(secret.get('data', {}).get(c['secret_key'], ''), validate=True).decode('utf-8', 'replace')
    hashed = hashlib.sha256(value.encode()).hexdigest()
    report['secret_uid_retained'] = bool(expected_uid) and meta.get('uid') == expected_uid
    report['secret_non_empty'] = bool(value)
    for row in report.get('licences', []):
        row['hash_matches_secret'] = row.pop('key_sha256', None) == hashed
    users = iam._get('realms/mosip/users?username='+quote(c['temporary_iam_user'], safe='')+'&exact=true&first=0&max=2')
    report['temporary_iam_users'] = len(users) if isinstance(users, list) else -1
    signed = core._query("""SELECT json_build_object('signed', (SELECT COALESCE(json_agg(signed_cert_data),'[]'::json) FROM keymgr.partner_cert_store
        WHERE partner_domain='MISP' AND NOT COALESCE(is_deleted,false)));""")['signed']
    report['signed_misp_certs'] = len(signed)
    report.update(core._query("""SELECT json_build_object(
        'trusted_certs_via_key_store', (SELECT count(*) FROM keymgr.key_alias a JOIN keymgr.key_store s ON s.id=a.id
          WHERE (a.app_id='ROOT' OR (a.app_id='PARTNER' AND a.ref_id='MISP')) AND NOT COALESCE(a.is_deleted,false) AND NOT COALESCE(s.is_deleted,false)
          AND a.key_gen_dtimes <= CURRENT_TIMESTAMP AND a.key_expire_dtimes > CURRENT_TIMESTAMP),
        'keymgr_key_store_total', (SELECT count(*) FROM keymgr.key_store),
        'keymgr_root_aliases', (SELECT count(*) FROM keymgr.key_alias WHERE app_id='ROOT' AND NOT COALESCE(is_deleted,false)),
        'keymgr_partner_misp_aliases', (SELECT count(*) FROM keymgr.key_alias WHERE app_id='PARTNER' AND ref_id='MISP' AND NOT COALESCE(is_deleted,false)),
        'keymgr_pms_misp_aliases', (SELECT count(*) FROM keymgr.key_alias WHERE app_id='PMS' AND ref_id='MISP' AND NOT COALESCE(is_deleted,false)),
        'keymgr_pms_aliases', (SELECT count(*) FROM keymgr.key_alias WHERE app_id='PMS' AND NOT COALESCE(is_deleted,false)),
        'ca_cert_store_exists', to_regclass('keymgr.ca_cert_store') IS NOT NULL);"""))
    installed = esignet._query("""SELECT json_build_object(
        'installed_partner_certs', (SELECT count(*) FROM esignet.key_alias a JOIN esignet.key_store s ON s.id=a.id WHERE a.app_id='OIDC_PARTNER'
          AND COALESCE(a.ref_id,'')='' AND NOT COALESCE(a.is_deleted,false) AND NOT COALESCE(s.is_deleted,false)),
        'oidc_partner_aliases', (SELECT count(*) FROM esignet.key_alias WHERE app_id='OIDC_PARTNER' AND COALESCE(ref_id,'')=''),
        'oidc_partner_aliases_current', (SELECT count(*) FROM esignet.key_alias WHERE app_id='OIDC_PARTNER' AND COALESCE(ref_id,'')=''
          AND NOT COALESCE(is_deleted,false) AND key_gen_dtimes <= CURRENT_TIMESTAMP AND key_expire_dtimes > CURRENT_TIMESTAMP),
        'key_store_total', (SELECT count(*) FROM esignet.key_store),
        'thumbprints', (SELECT COALESCE(json_agg(lower(cert_thumbprint)),'[]'::json) FROM esignet.key_alias WHERE app_id='OIDC_PARTNER'
          AND COALESCE(ref_id,'')='' AND NOT COALESCE(is_deleted,false) AND cert_thumbprint IS NOT NULL));""")
    thumbprints = installed.pop('thumbprints')
    report.update(installed)
    def der(pem):
        return base64.b64decode(''.join(line for line in pem.strip().splitlines() if not line.startswith('-----')))
    report['alias_thumbprints'] = len(thumbprints)
    report['thumbprint_matches_signed_sha256'] = any(hashlib.sha256(der(p)).hexdigest() in thumbprints for p in signed)
    report['thumbprint_matches_signed_sha1'] = any(hashlib.sha1(der(p)).hexdigest() in thumbprints for p in signed)
    return report
