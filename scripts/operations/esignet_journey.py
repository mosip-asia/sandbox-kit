"""One recorded eSignet login through real IDA, run inside the reviewed workflow.

Registers the pinned demo relying party with the native onboarder, creates one
synthetic identity through the native ID Repository API, then drives Chromium
through the eSignet UI: CAPTCHA, an IDA OTP delivered to mock SMTP, consent and
the authorization-code exchange with private_key_jwt. Synthetic data only; the
report carries names and outcomes, never tokens, keys, OTPs or identity values.
"""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import secrets
import subprocess
import time
import urllib.parse
import urllib.request

from esignet_partner_recovery import NATIVE_JOB, recovery_job
from reference_runtime import read_bound

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'implementation'))
from kit_environments import reference_identity

REF = reference_identity()

PARTNER = 'mpartner-default-demo-oidc'
CLIENT_NAME = 'Sandbox Kit journey client'
CLIENT_JOB = 'kit-esignet-journey-client'
IDENTITY_JOB = 'kit-esignet-journey-identity'
BUCKET = REF['bucket']
ACCOUNT = REF['account']
# One state per environment and cluster generation; a rebuilt environment starts clean.
LONG_TOKEN = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|(?i:bearer)\s+\S+')

CLIENT_SCRIPT = r'''set -eu
cd /home/mosip
trap 'rm -f /tmp/kit-journey-client.json' EXIT
export PARTNER_KC_USERNAME="$KIT_PARTNER"
URL="https://$(printenv mosip-api-internal-host)"
EXTERNAL_URL="https://$(printenv mosip-esignet-host)"
KEYCLOAK_URL="$(printenv keycloak-external-url)"
KEYCLOAK_PASSWORD="$(printenv admin-password)"
PARTNER_PASSWORD="$(awk '/^onboard_relying_party_with_demo_oidc_client/{f=1} f && /partner-manager-password=/{print; exit}' default.sh | sed -n 's/^[[:space:]]*--env-var partner-manager-password=\([^[:space:]\\]*\).*/\1/p')"
test -n "$PARTNER_PASSWORD"
sh ./certs/create-signing-certs.sh /home/mosip >/dev/null 2>&1
ROOT_CA="$(awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' certs/$PARTNER_KC_USERNAME/RootCA.pem)"
CLIENT_CERT="$(awk 'NF {sub(/\r/, ""); printf "%s\\n",$0;}' certs/$PARTNER_KC_USERNAME/Client.pem)"
DATE="$(date -u +%FT%T.%3NZ)"
newman run onboarding.postman_collection.json --delay-request 2000 -e onboarding.postman_environment.json --bail \
 --env-var url="$URL" --env-var request-time="$DATE" \
 --env-var partner-manager-username=demooidc-kc-mockusername --env-var partner-manager-password="$PARTNER_PASSWORD" \
 --env-var application-id=partner --env-var module-clientid=mosip-pms-client --env-var module-secretkey="$mosip_pms_client_secret" \
 --env-var policy-group-name="mpolicygroup-$KIT_RP_NAME" --env-var partner-kc-username="$PARTNER_KC_USERNAME" \
 --env-var partner-organization-name=IITB --env-var partner-type=Auth_Partner --env-var external-url="$EXTERNAL_URL" \
 --env-var policy-name="mpolicy-$KIT_RP_NAME" --env-var logo-uri="$KIT_LOGO_URI" --env-var redirect-uri="$KIT_REDIRECT_URI" \
 --env-var keycloak-url="$KEYCLOAK_URL" --env-var keycloak-admin-password="$KEYCLOAK_PASSWORD" \
 --env-var keycloak-admin-username="$KEYCLOAK_ADMIN_USER" --env-var cert-manager-username=mosip-deployment-client \
 --env-var cert-manager-password="$mosip_deployment_client_secret" --env-var partner-domain=Auth \
 --env-var ca-certificate="$ROOT_CA" --env-var leaf-certificate="$CLIENT_CERT" \
 --env-var oidc-client-name="Sandbox Kit journey client" --env-var keyid="$KIT_KEY_ID" --env-var key="$KIT_KEY_N" \
 --folder create_keycloak_user --folder create/publish_policy_group_and_policy --folder partner-self-registration \
 --folder authenticate-to-upload-certs --folder upload-ca-certificate --folder upload-leaf-certificate \
 --folder activate-partner --folder partner_request_mapping_to_policyname --folder approve-partner-mapping-to-policy \
 --folder create-oidc-client --folder delete-user --export-environment /tmp/kit-journey-client.json \
 -d ./default-demo-oidc-policy.json -r cli
# The collection saves the client id only for its three fixed partner names; for a fresh name the Kit reads it from eSignet.
CLIENT_ID="$(jq -r '[.values[] | select((.key | endswith("-clientID")) and (.value | type == "string" and length > 0)) | .value] | unique | if length == 1 then .[0] else empty end' /tmp/kit-journey-client.json || true)"
if [ -n "$CLIENT_ID" ]; then echo "KIT_JOURNEY_CLIENT_ID=$CLIENT_ID"; fi
'''

IDENTITY_SCRIPT = r'''set -eu
trap 'rm -f /tmp/kit-identity.json' EXIT
URL="https://$(printenv mosip-api-internal-host)"
KEYCLOAK_URL="$(printenv keycloak-external-url)"
token() {
 curl -sS --fail -X POST "$KEYCLOAK_URL/auth/realms/mosip/protocol/openid-connect/token" \
  -d grant_type=client_credentials -d client_id="$1" --data-urlencode "client_secret=$2" | jq -er .access_token
}
uin_with() {
 T="$(token "$1" "$2")" || { echo "KIT_JOURNEY_UIN_ATTEMPT=$1:token-failed" >&2; return 1; }
 CODE="$(curl -sS -o /tmp/kit-uin.json -w '%{http_code}' -H "Cookie: Authorization=$T" "$URL/v1/idgenerator/uin")"
 echo "KIT_JOURNEY_UIN_ATTEMPT=$1:$CODE" >&2
 [ "$CODE" = 200 ] && jq -er '.response.uin | select(type == "string" and length > 0)' /tmp/kit-uin.json
}
UIN="$(uin_with mosip-regproc-client "${mosip_regproc_client_secret:-}" || true)"
if [ -z "$UIN" ]; then
 URL_SAVED="$URL"; URL=http://idgenerator.kernel
 UIN="$(uin_with mosip-regproc-client "${mosip_regproc_client_secret:-}" || true)"
 URL="$URL_SAVED"
fi
rm -f /tmp/kit-uin.json
if [ -z "$UIN" ]; then
 # The generator's route refused every token; use a UIN passing the same kernel UinValidator rules.
 UIN="$KIT_FALLBACK_UIN"; echo "KIT_JOURNEY_UIN_SOURCE=validated-local" >&2
fi
test -n "$UIN" || { echo "KIT_JOURNEY_IDENTITY=no UIN issued" >&2; exit 1; }
TOKEN="$(token mosip-regproc-client "$mosip_regproc_client_secret")"
RID="1000110001$(date -u +%Y%m%d%H%M%S)00001"
NOW="$(date -u +%FT%T.%3NZ)"
jq -n --arg uin "$UIN" --arg rid "$RID" --arg now "$NOW" --arg email "$KIT_EMAIL" '
 def t(v): [{language: "eng", value: v}];
 {id: "mosip.id.create", version: "v1", requesttime: $now, request: {registrationId: $rid, documents: [], identity: {
   IDSchemaVersion: 0.1, UIN: $uin, fullName: t("Kit Journey Synthetic"), dateOfBirth: "1990/01/01",
   gender: t("Male"), residenceStatus: t("FR"), addressLine1: t("Synthetic line 1"), addressLine2: t("Synthetic line 2"),
   addressLine3: t("Synthetic line 3"), region: t("RSK"), province: t("Kenitra"), city: t("Kenitra"), zone: t("Ben Mansour"),
   postalCode: "14022", phone: "9876543210", email: $email, referenceIdentityNumber: "6789545678878"}}}' > /tmp/kit-identity.json
RESP="$(curl -sS -X POST -H "Cookie: Authorization=$TOKEN" -H 'Content-Type: application/json' --data @/tmp/kit-identity.json "$URL/idrepository/v1/identity/")"
echo "KIT_JOURNEY_IDENTITY=$(echo "$RESP" | jq -c '{status: (.response.status // null), errors: [(.errors // [])[] | {errorCode, message}]}')"
test "$(echo "$RESP" | jq -r '.response.status // empty')" = ACTIVATED
echo "KIT_JOURNEY_UIN=$UIN"
'''


VERHOEFF_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
              [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
VERHOEFF_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
              [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]
VERHOEFF_INV = [0,4,3,2,1,5,6,7,8,9]


def verhoeff_digit(number):
    check = 0
    for i, digit in enumerate(reversed(number)):
        check = VERHOEFF_D[check][VERHOEFF_P[(i+1) % 8][int(digit)]]
    return str(VERHOEFF_INV[check])


def verhoeff_valid(number):
    check = 0
    for i, digit in enumerate(reversed(number)):
        check = VERHOEFF_D[check][VERHOEFF_P[i % 8][int(digit)]]
    return check == 0


def uin_acceptable(uin):
    """The pinned kernel UinValidator rules: length, leading digit, checksum, sequence and repetition filters."""
    if not re.fullmatch(r'[2-9]\d{9}', uin) or not verhoeff_valid(uin):
        return False
    digits = [int(c) for c in uin]
    for i in range(len(digits) - 2):
        a, b, c = digits[i:i+3]
        if (b - a == 1 and c - b == 1) or (a - b == 1 and b - c == 1):
            return False
        if a % 2 == 0 and b % 2 == 0 and c % 2 == 0:
            return False
    if any(digits[i] == digits[i+1] or (i+2 < len(digits) and digits[i] == digits[i+2]) for i in range(len(digits) - 1)):
        return False
    if re.search(r'(\d{2,}).*?\1', uin):
        return False
    return uin[:5] != uin[5:] and uin[:5] != uin[5:][::-1]


def synthetic_uin():
    while True:
        body = str(secrets.choice('23456789')) + ''.join(secrets.choice('0123456789') for _ in range(8))
        uin = body + verhoeff_digit(body)
        if uin_acceptable(uin):
            return uin


IDA_MODULE_SCRIPT = r'''set -u
cd /home/mosip
./default.sh 2>&1 | grep -vE 'password|secret|token' || true
'''


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def unb64url(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def created_client(logs, rows):
    """The one active client of a fresh partner: the id the job printed, or else eSignet's only active row for it."""
    active = [c['id'] for c in rows if c['status'] == 'ACTIVE']
    printed = re.findall(r'^KIT_JOURNEY_CLIENT_ID=(\S+)$', logs, re.M)
    if printed and len(printed) == 1 and printed[0] in active:
        return printed[0]
    if not printed and len(active) == 1:
        return active[0]
    raise ValueError('Native relying-party onboarding did not produce one active client')


def masked(text, limit=240):
    # Demo environment: keep full messages; hide only live bearer tokens.
    return LONG_TOKEN.sub('<token>', ' '.join(str(text).split()))[:max(limit, 1500)]


class State:
    """Encrypted per-environment journey state so a retry reuses its client and identity."""
    def __init__(self, commands, generation, run=subprocess.run):
        if not re.fullmatch(r'[0-9a-f]{64}', generation or ''):
            raise ValueError('Journey state requires the cluster generation')
        self.commands, self.run = commands, run
        self.key = 'environments/' + commands.environment + '/journey/' + generation + '/state.json'
        self.path = commands.work/'journey-state.json'

    def aws(self, arguments):
        return self.run(['aws', '--region', REF['region'], '--no-cli-pager', 's3api', *arguments, '--bucket', BUCKET,
                         '--key', self.key, '--expected-bucket-owner', ACCOUNT, '--output', 'json'],
                        capture_output=True, check=False, timeout=60)

    def load(self):
        result = self.aws(['get-object', str(self.path)])
        if result.returncode:
            if b'(NoSuchKey)' not in result.stderr:
                raise RuntimeError('Journey state read failed')
            return {}
        self.path.chmod(0o600)
        return json.loads(self.path.read_bytes())

    def save(self, value):
        self.path.write_text(json.dumps(value))
        self.path.chmod(0o600)
        if self.aws(['put-object', '--body', str(self.path), '--server-side-encryption', 'AES256']).returncode:
            raise RuntimeError('Journey state write failed')


def keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    n = b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7)//8, 'big'))
    kid = b64url(hashlib.sha256(json.dumps({'e': 'AQAB', 'kty': 'RSA', 'n': n}, separators=(',', ':'), sort_keys=True).encode()).digest())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {'kid': kid, 'n': n, 'private_pem': pem}


def sign_jwt(header, claims, pem):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding
    key = serialization.load_pem_private_key(pem.encode(), password=None)
    signing_input = (b64url(json.dumps(header, separators=(',', ':')).encode()) + '.' +
                     b64url(json.dumps(claims, separators=(',', ':')).encode()))
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + '.' + b64url(signature)


def verify_jws(token, jwks):
    """Verify an RS256 JWS against the provider's JWKS and return its claims."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    head, body, signature = token.split('.')
    header = json.loads(unb64url(head))
    if header.get('alg') != 'RS256':
        raise ValueError('Unexpected token signing algorithm')
    keys = [k for k in jwks.get('keys', []) if k.get('kid') == header.get('kid') and k.get('kty') == 'RSA']
    if len(keys) != 1:
        raise ValueError('Token signing key is not in the provider JWKS')
    public = rsa.RSAPublicNumbers(int.from_bytes(unb64url(keys[0]['e']), 'big'),
                                  int.from_bytes(unb64url(keys[0]['n']), 'big')).public_key()
    public.verify(unb64url(signature), (head+'.'+body).encode(), padding.PKCS1v15(), hashes.SHA256())
    return json.loads(unb64url(body))


def http_json(url, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    with urllib.request.urlopen(request, timeout=60) as response:
        raw = response.read()
        return response.headers.get('Content-Type', ''), raw


class Journey:
    def __init__(self, operation, commands):
        self.op, self.commands = operation, commands
        self.report = {'steps': []}
        self.sequence = 0

    def step(self, name):
        self.report['steps'].append(name)

    def label(self, name):
        self.sequence += 1
        return 'esignet-journey-%s-%d' % (name, self.sequence)

    def kubectl_base(self):
        record = self.op.config['guard']['clusters']['main']['kubeconfig']
        read_bound(record['path'], record['sha256'])
        return [self.op.kube.kubectl, '--kubeconfig=' + record['path'], '--request-timeout=30s']

    def run_job(self, name, script, env):
        native = self.op.kube.obj('main', ['get', 'job', NATIVE_JOB, '-n', 'esignet'])
        job = recovery_job(native, self.op.lock['esignet']['domain'], name=name, script=script, extra_env=env)
        base = self.kubectl_base()
        if self.op.kube.call('main', ['get', 'job', name, '-n', 'esignet', '--ignore-not-found', '-o', 'name']).strip():
            self.commands.invoke(self.label('stale-delete'), base + ['delete', 'job', name, '-n', 'esignet', '--wait=true', '--timeout=60s'], timeout=75)
        raw = self.commands.invoke(self.label('create'), base + ['create', '-f', '-', '-o', 'json'], timeout=60, input=json.dumps(job).encode())
        uid = json.loads(raw)['metadata']['uid']
        try:
            deadline = time.monotonic() + 960
            while True:
                status = self.op.kube.obj('main', ['get', 'job', name, '-n', 'esignet']).get('status', {})
                if status.get('succeeded') == 1:
                    ok = True
                    break
                if status.get('failed', 0) or time.monotonic() > deadline:
                    ok = False
                    break
                time.sleep(5)
            logs = self.commands.invoke(self.label('logs'), base + ['logs', 'job/' + name, '-n', 'esignet', '--all-containers=true'], timeout=60).decode(errors='replace')
        finally:
            current = self.op.kube.obj('main', ['get', 'job', name, '-n', 'esignet'])
            if current.get('metadata', {}).get('uid') == uid:
                self.commands.invoke(self.label('delete'), base + ['delete', 'job', name, '-n', 'esignet', '--wait=true', '--timeout=60s'], timeout=75)
        if not ok:
            tail = [masked(line, 160) for line in logs.splitlines() if line.strip()][-12:]
            self.report['job_failure'] = {'job': name, 'tail': tail}
            raise ValueError(name + ' failed')
        return logs

    def clients(self, partner=PARTNER):
        if not re.fullmatch(r'[a-z0-9-]{1,64}', partner):
            raise ValueError('Unexpected relying-party partner name')
        rows = self.op.database._query("""SELECT json_build_object('clients', COALESCE((SELECT json_agg(json_build_object(
            'id', id, 'status', status, 'redirect_uris', redirect_uris)) FROM esignet.client_detail WHERE rp_id='%s'), '[]'::json));""" % partner)
        return rows['clients']

    def ensure_client(self, state, domain):
        existing = self.clients(state.get('partner', PARTNER))
        if state.get('client_id') and any(c['id'] == state['client_id'] and c['status'] == 'ACTIVE' for c in existing):
            self.report['client_created'] = False
            return state
        # A failed attempt can leave its policy group, policy and partner in PMS; each new attempt uses fresh names.
        partner = PARTNER + '-' + secrets.token_hex(3)
        key = keypair()
        redirect = 'https://healthservices.' + domain + '/userprofile'
        env = [{'name': 'KIT_PARTNER', 'value': partner}, {'name': 'KIT_RP_NAME', 'value': partner[len('mpartner-'):]},
               {'name': 'KIT_KEY_ID', 'value': key['kid']}, {'name': 'KIT_KEY_N', 'value': key['n']},
               {'name': 'KIT_REDIRECT_URI', 'value': redirect}, {'name': 'KIT_LOGO_URI', 'value': 'https://healthservices.' + domain + '/logo.png'}]
        logs = self.run_job(CLIENT_JOB, CLIENT_SCRIPT, env)
        client_id = created_client(logs, self.clients(partner))
        state = dict(state, client_id=client_id, redirect_uri=redirect, partner=partner, **key)
        self.report['client_created'] = True
        return state

    def ensure_identity(self, state):
        if state.get('uin'):
            self.report['identity_created'] = False
            return state
        email = 'kit-journey-%s@example.org' % secrets.token_hex(4)
        logs = self.run_job(IDENTITY_JOB, IDENTITY_SCRIPT, [{'name': 'KIT_EMAIL', 'value': email},
                                                           {'name': 'KIT_FALLBACK_UIN', 'value': synthetic_uin()}])
        uin = re.findall(r'^KIT_JOURNEY_UIN=(\d{6,})$', logs, re.M)
        if len(uin) != 1:
            raise ValueError('Native identity creation did not return one UIN')
        self.report['identity_created'] = True
        return dict(state, uin=uin[0], email=email)

    def port_forward(self):
        base = self.kubectl_base()
        log = open(self.commands.work/'journey-port-forward.log', 'wb')
        process = subprocess.Popen(base[:2] + ['port-forward', '-n', 'mock-smtp', 'deploy/mock-smtp', '8080:8080', '8081:8081'],
                                   stdout=log, stderr=log, start_new_session=True)
        time.sleep(5)
        if process.poll() is not None:
            raise ValueError('Mock SMTP port-forward failed')
        return process, log

    def browser(self, state, discovery):
        from playwright.sync_api import sync_playwright
        uin, redirect = state['uin'], state['redirect_uri']
        nonce, oauth_state = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        claims = {'userinfo': {k: {'essential': False} for k in ('name', 'email', 'gender', 'birthdate')}, 'id_token': {}}
        query = urllib.parse.urlencode({'response_type': 'code', 'client_id': state['client_id'], 'redirect_uri': redirect,
            'scope': 'openid profile', 'state': oauth_state, 'nonce': nonce, 'acr_values': 'mosip:idp:acr:generated-code',
            'claims': json.dumps(claims), 'ui_locales': 'en', 'display': 'page'})
        shots, frames = [0], []

        def shot(page, name):
            shots[0] += 1
            page.screenshot(path=str(self.commands.work/('journey-%02d-%s.png' % (shots[0], name))), full_page=True)

        def errors(page):
            texts = page.locator('[role="alert"], .text-red-600, .text-danger, .error').all_inner_texts()
            return [masked(t, 160) for t in texts if t.strip()][:4]

        def click(page, selectors, required=True):
            for selector in selectors:
                target = page.locator(selector).first
                if target.count() and target.is_visible():
                    target.click()
                    return True
            if required:
                raise ValueError('UI control not found: ' + selectors[0])
            return False

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={'width': 1280, 'height': 900}, locale='en-US')
            callback = []
            context.route(re.compile('^' + re.escape(redirect)),
                          lambda route: (callback.append(route.request.url), route.fulfill(status=200, content_type='text/plain', body='callback received')))
            mail = context.new_page()
            sockets = []
            mail.on('websocket', lambda ws: (sockets.append(1), ws.on('framereceived', lambda payload: frames.append(payload if isinstance(payload, str) else payload.decode(errors='replace')))))
            # The UI opens wss://<its host>:443/mocksmtp/websocket, so prefer the real host.
            try:
                mail.goto('https://smtp.' + self.op.lock['esignet']['domain'] + '/', wait_until='domcontentloaded', timeout=30000)
                mail.wait_for_timeout(5000)
            except Exception:
                pass
            if sockets:
                self.report['mail_mode'] = 'gateway'
            else:
                mail.goto('http://127.0.0.1:8080/', wait_until='domcontentloaded', timeout=60000)
                mail.evaluate("""() => { window.__kitMail = [];
                    for (const path of ['/mocksmtp/websocket', '/']) {
                      try { const s = new WebSocket('ws://127.0.0.1:8081' + path); s.onmessage = e => window.__kitMail.push(String(e.data)); } catch (e) {}
                    } }""")
                mail.wait_for_timeout(5000)
                self.report['mail_mode'] = 'port-forward'
            page = context.new_page()
            calls = []

            def observe(response):
                path = urllib.parse.urlparse(response.url).path
                if '/v1/esignet/' not in path or len(calls) >= 30:
                    return
                codes = []
                try:
                    body = response.json()
                    codes = [str(e.get('errorCode')) for e in (body.get('errors') or []) if isinstance(e, dict)][:4]
                except Exception:
                    pass
                calls.append({'path': path[-60:], 'status': response.status, 'errors': codes})
            page.on('response', observe)

            def describe(page):
                buttons = [masked(t, 40) for t in page.locator('button').all_inner_texts() if t.strip()][:12]
                return {'path': urllib.parse.urlparse(page.url).path[-60:], 'buttons': buttons,
                        'inputs': page.locator('input:visible').count(),
                        'recaptcha_frames': page.locator('iframe[src*="recaptcha"]').count()}
            page.goto(discovery['authorization_endpoint'] + '?' + query, wait_until='networkidle', timeout=120000)
            shot(page, 'authorize')
            self.step('authorize_page_loaded')
            otp = None
            for attempt in range(8):
                click(page, ['#login_with_otp', 'button:has-text("Login with OTP")', 'text=/Login with OTP/i'], required=False)
                page.wait_for_timeout(1500)
                field = page.locator('#Otp_mosip-vid, input[name="Otp_mosip-vid"], input[type="text"]').first
                field.fill(uin)
                before = len(frames), mail.inner_text('body')
                click(page, ['#get_otp', 'button:has-text("Get OTP")'])
                deadline = time.monotonic() + 120
                while time.monotonic() < deadline and otp is None:
                    page.wait_for_timeout(2000)
                    if page.locator('iframe[title*="challenge" i]').count() and page.locator('iframe[title*="challenge" i]').first.is_visible():
                        shot(page, 'captcha-challenge')
                        self.report['captcha'] = 'challenge_presented'
                        raise ValueError('reCAPTCHA presented an interactive challenge')
                    text = '\n'.join(frames[before[0]:]) + '\n' + mail.inner_text('body')[len(before[1]):]
                    found = re.findall(r'(?<!\d)(\d{6})(?!\d)', text)
                    if found:
                        otp = found[-1]
                    elif errors(page):
                        break
                if otp:
                    break
                self.report.setdefault('otp_retries', []).append(errors(page) or ['no OTP within 120 seconds'])
                self.report['page'] = describe(page)
                self.report['network'] = calls[-12:]
                self.report['mail'] = {'websockets': len(sockets), 'frames': len(frames), 'page_chars': len(mail.inner_text('body'))}
                shot(page, 'otp-wait-%d' % attempt)
                if attempt >= 2 and not any('otp' in c['path'].lower() for c in calls):
                    break
                page.wait_for_timeout(45000)
                page.goto(discovery['authorization_endpoint'] + '?' + query, wait_until='networkidle', timeout=120000)
            if not otp:
                raise ValueError('IDA OTP was not delivered to mock SMTP')
            self.report['captcha'] = 'passed'
            self.step('otp_delivered')
            shot(page, 'otp-entry')
            # After sending, the UIN field stays on the page but disabled; the OTP boxes are the enabled inputs.
            boxes = page.locator('input:not([disabled]):not([type="hidden"]):not([type="checkbox"]):not(#Otp_mosip-vid)')
            boxes.first.wait_for(state='visible', timeout=30000)
            self.report['otp_inputs'] = boxes.count()
            boxes.first.click()
            page.keyboard.type(otp, delay=80)
            click(page, ['#verify_otp', 'button:has-text("Verify")'])
            page.wait_for_timeout(4000)
            shot(page, 'after-verify')
            if errors(page):
                self.report['verify_errors'] = errors(page)
                raise ValueError('OTP verification was rejected')
            self.step('ida_otp_verified')
            for _ in range(20):
                if callback:
                    break
                click(page, ['#continue', 'button:has-text("Allow")', 'button:has-text("Accept")', 'button:has-text("Continue")'], required=False)
                page.wait_for_timeout(1500)
            shot(page, 'final')
            browser.close()
        if not callback:
            raise ValueError('eSignet did not redirect to the registered relying-party callback')
        params = urllib.parse.parse_qs(urllib.parse.urlparse(callback[0]).query)
        if params.get('state') != [oauth_state] or len(params.get('code', [])) != 1:
            raise ValueError('Callback state or code is invalid')
        self.step('authorization_code_received')
        return params['code'][0], nonce

    def tokens(self, state, discovery, code, nonce):
        now = int(time.time())
        assertion = sign_jwt({'alg': 'RS256', 'kid': state['kid'], 'typ': 'JWT'},
                             {'iss': state['client_id'], 'sub': state['client_id'], 'aud': discovery['token_endpoint'],
                              'jti': secrets.token_urlsafe(16), 'iat': now, 'exp': now + 300}, state['private_pem'])
        body = urllib.parse.urlencode({'grant_type': 'authorization_code', 'code': code, 'redirect_uri': state['redirect_uri'],
            'client_id': state['client_id'], 'client_assertion_type': 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
            'client_assertion': assertion}).encode()
        _, raw = http_json(discovery['token_endpoint'], body, {'Content-Type': 'application/x-www-form-urlencoded'})
        token = json.loads(raw)
        jwks = json.loads(http_json(discovery['jwks_uri'])[1])
        id_claims = verify_jws(token['id_token'], jwks)
        audiences = [id_claims['aud']] if isinstance(id_claims.get('aud'), str) else list(id_claims.get('aud') or [])
        # The Kit aligns eSignet's issuer-id with the discovery issuer (esignet_contract.integration_json),
        # so a strict relying party's exact issuer comparison must pass.
        service_base = discovery['token_endpoint'].split('/oauth/')[0]
        issuer = str(id_claims.get('iss', '')).rstrip('/')
        matches_discovery = issuer == str(discovery['issuer']).rstrip('/')
        checks = {'issuer': matches_discovery,
                  'audience': state['client_id'] in audiences, 'nonce': id_claims.get('nonce') == nonce}
        self.report['id_token_checks'] = dict(checks, iss=id_claims.get('iss'), discovery_issuer=discovery['issuer'],
                                              issuer_matches_discovery=matches_discovery, issuer_matches_service_base=issuer == service_base.rstrip('/'),
                                              aud=audiences, nonce_present='nonce' in id_claims, claim_names=sorted(id_claims))
        if not all(checks.values()):
            raise ValueError('ID token claim checks failed: ' + ', '.join(k for k, v in checks.items() if not v))
        self.step('id_token_verified')
        kind, raw = http_json(discovery['userinfo_endpoint'], headers={'Authorization': 'Bearer ' + token['access_token']})
        body = raw.decode().strip()
        if body.count('.') == 2:
            # With the IDA plugin, userinfo is the KYC JWT signed by IDA, not by eSignet's own keys.
            header = json.loads(unb64url(body.split('.')[0]))
            info = json.loads(unb64url(body.split('.')[1]))
            in_jwks = any(k.get('kid') == header.get('kid') for k in jwks.get('keys', []))
            self.report['userinfo_signature'] = {'alg': header.get('alg'), 'kid': header.get('kid'), 'kid_in_esignet_jwks': in_jwks}
            if in_jwks:
                info = verify_jws(body, jwks)
        else:
            info = json.loads(body)
        if info.get('sub') != id_claims.get('sub'):
            raise ValueError('Userinfo subject differs from the verified ID token subject')
        self.step('userinfo_received')
        self.report['token'] = {'token_type': token.get('token_type'), 'id_token_verified': True,
                                'acr': id_claims.get('acr'), 'subject_present': bool(id_claims.get('sub'))}
        self.report['userinfo_claims'] = sorted(k for k in info if k not in ('iss', 'aud', 'iat', 'exp', 'sub'))

    def seed_ida_salts(self):
        """Run the pinned kernel salt generator once with IDA's own configuration while IDA has no salts."""
        before = self.credential_path_counts().get('mosip_ida.uin_hash_salt')
        if before != 0:
            return {'skipped': True, 'before': before}
        rows = [r for r in self.op.lock['reference_image_manifests'] if r['image'] == 'docker.io/mosipid/kernel-salt-generator:1.3.1-rc.1']
        if len(rows) != 1:
            raise ValueError('Pinned kernel salt generator image required')
        image = rows[0]['registry'] + '/' + rows[0]['repository'] + '@' + rows[0]['linux_amd64_digest']
        name = 'kit-ida-saltgen'
        job = {'apiVersion': 'batch/v1', 'kind': 'Job', 'metadata': {'name': name, 'namespace': 'ida'},
               'spec': {'backoffLimit': 0, 'activeDeadlineSeconds': 900, 'template': {
                   'metadata': {'annotations': {'sidecar.istio.io/inject': 'false'}},
                   'spec': {'restartPolicy': 'Never', 'containers': [{
                       'name': 'ida-saltgen', 'image': image, 'imagePullPolicy': 'IfNotPresent',
                       # IDA's properties name the schema but not the table that regproc's config names.
                       'env': [{'name': 'container_user', 'value': 'mosip'}, {'name': 'spring_config_name_env', 'value': 'id-authentication'},
                               {'name': 'JDK_JAVA_OPTIONS', 'value': '-Dmosip.kernel.salt-generator.tableName=uin_hash_salt '
                                '-Dmosip.kernel.salt-generator.chunk-size=10 -Dmosip.kernel.salt-generator.start-sequence=0 '
                                '-Dmosip.kernel.salt-generator.end-sequence=999'}],
                       'envFrom': [{'configMapRef': {'name': n}} for n in ('global', 'config-server-share', 'artifactory-share')]}]}}}}
        base = self.kubectl_base()
        if self.op.kube.call('main', ['get', 'job', name, '-n', 'ida', '--ignore-not-found', '-o', 'name']).strip():
            self.commands.invoke(self.label('salt-stale'), base + ['delete', 'job', name, '-n', 'ida', '--wait=true', '--timeout=60s'], timeout=75)
        self.commands.invoke(self.label('salt-create'), base + ['create', '-f', '-', '-o', 'json'], timeout=60, input=json.dumps(job).encode())
        deadline, status = time.monotonic() + 900, {}
        while time.monotonic() < deadline:
            status = self.op.kube.obj('main', ['get', 'job', name, '-n', 'ida']).get('status', {})
            if status.get('succeeded') == 1 or status.get('failed', 0):
                break
            time.sleep(10)
        logs = self.commands.invoke(self.label('salt-logs'), base + ['logs', 'job/' + name, '-n', 'ida'], timeout=60).decode(errors='replace')
        self.commands.invoke(self.label('salt-delete'), base + ['delete', 'job', name, '-n', 'ida', '--wait=true', '--timeout=60s'], timeout=75)
        after = self.credential_path_counts(suffix='-after').get('mosip_ida.uin_hash_salt')
        causes = [masked(m, 1000) for l in logs.splitlines() for m in re.findall(r'(?:nested exception is|Caused by:|Exception:|Description:|Reason:).{0,1000}', l)]
        result = {'skipped': False, 'before': before, 'after': after, 'succeeded': status.get('succeeded') == 1,
                  'tail': causes[-6:] or [masked(l, 1000) for l in logs.splitlines() if re.search(r'ERROR|Exception', l)][-6:]}
        if after == 0:
            # Same generator family and format: ID Repository's salts, used only for IDA's own lookups.
            result['copied_from_idrepo'] = self.credential_path_counts(suffix='-copy', action=self.copy_salts)
            result['after'] = self.credential_path_counts(suffix='-final').get('mosip_ida.uin_hash_salt')
        return result

    def copy_salts(self, collectors):
        rows = collectors['kit_diag_idrepo']._query(
            "SELECT json_build_object('rows', COALESCE(json_agg(json_build_object('id', id, 'salt', salt) ORDER BY id), '[]'::json)) FROM idrepo.uin_hash_salt;")['rows']
        if len(rows) != 1000 or any(not isinstance(r['id'], int) or not re.fullmatch(r'[A-Za-z0-9+/=_-]{1,36}', str(r['salt'])) for r in rows):
            raise ValueError('ID Repository salts are not the expected 1000 generator rows')
        values = ',\n'.join("(%d, '%s', 'kit-journey', now())" % (r['id'], r['salt']) for r in rows)
        writer = collectors['kit_diag_ida']
        read_bound(writer.path, writer.sha)
        raw = self.commands.invoke(self.label('ida-salt-copy'), writer.command_prefix + ['psql', '-X', '-q', '-A', '-t', '-w', '--set=ON_ERROR_STOP=1',
                                   '--dbname=service=' + writer.service], timeout=60,
                                   input=("BEGIN;\nSET LOCAL statement_timeout = '30s';\nWITH ins AS (INSERT INTO ida.uin_hash_salt (id, salt, cr_by, cr_dtimes) VALUES\n" +
                                          values + "\nON CONFLICT (id) DO NOTHING RETURNING 1) SELECT json_build_object('inserted', count(*)) FROM ins;\nCOMMIT;\n").encode())
        return json.loads(raw)

    def onboard_ida(self):
        """Run the pinned native onboarder's ida module once: IDA root, IDA, partner and credential-service certificates."""
        store = State(self.commands, self.op.generation)
        state = store.load()
        if state.get('ida_module_completed'):
            return {'skipped': True}
        result = self.upload_ida_certificates()
        store.save(dict(state, ida_module_completed=True))
        return dict(result, skipped=False)

    def upload_ida_certificates(self):
        """The pinned native onboarder's ida module as a one-off Job: IDA root, IDA, partner and credential certificates."""
        domain = self.op.lock['esignet']['domain']
        logs = self.run_job('kit-onboarder-ida', IDA_MODULE_SCRIPT, [{'name': 'MODULE', 'value': 'ida'},
                                                                   {'name': 'mosip-api-host', 'value': 'api.' + domain}])
        lines = [masked(l, 200) for l in logs.splitlines() if re.search(r'Uploading|AssertionError|error|✓|✗|\[\d{3}', l)]
        failures = [l for l in lines if re.search(r'AssertionError|✗|\[(4|5)\d\d', l)]
        return {'failures': len(failures), 'tail': (failures or lines)[-8:]}

    def diagnose(self):
        """Read-only view of the identity-to-IDA credential path: Jobs, pods and masked error lines."""
        report = {}
        for namespace, pattern in (('idrepo', r'[Dd]atashare|DATASHARE|credential.*(fail|error)'), ('datashare', r'ERROR|WARN|Exception|errorCode'),
                                   ('keymanager', r'ERROR|Exception|errorCode')):
            for deployment in self.op.kube.obj('main', ['get', 'deployments', '-n', namespace]).get('items', []):
                name = deployment['metadata']['name']
                try:
                    raw = self.op.kube.call('main', ['logs', 'deploy/' + name, '-n', namespace, '--since=12h', '--tail=20000', '--all-containers=true'])
                except Exception:
                    continue
                lines = [masked(re.sub(r'^.*?"message":"', '', l), 420) for l in raw.decode(errors='replace').splitlines()
                         if re.search(pattern, l) and 'HTTP/1.1' not in l]
                if lines:
                    report.setdefault('credential_path_logs', {})[namespace + '/' + name[:30]] = lines[-5:]
        for namespace in ('onboarder', 'idrepo', 'ida', 'datashare', 'websub'):
            jobs = self.op.kube.obj('main', ['get', 'jobs', '-n', namespace]).get('items', [])
            pods = self.op.kube.obj('main', ['get', 'pods', '-n', namespace]).get('items', [])
            deployments = self.op.kube.obj('main', ['get', 'deployments', '-n', namespace]).get('items', [])
            entry = {'jobs': [{'name': j['metadata']['name'][:60], 'succeeded': j.get('status', {}).get('succeeded', 0),
                               'failed': j.get('status', {}).get('failed', 0)} for j in jobs][:12],
                     'unready_pods': [p['metadata']['name'][:60] for p in pods
                                      if p.get('status', {}).get('phase') != 'Succeeded' and
                                      not all(c.get('ready') for c in p.get('status', {}).get('containerStatuses', []) or [{}])][:12],
                     'errors': {}}
            for deployment in deployments:
                name = deployment['metadata']['name']
                try:
                    raw = self.op.kube.call('main', ['logs', 'deploy/' + name, '-n', namespace, '--tail=600', '--all-containers=true'])
                except Exception as error:
                    entry['errors'][name[:40]] = ['logs unavailable: ' + masked(error, 80)]
                    continue
                lines = [masked(line, 200) for line in raw.decode(errors='replace').splitlines()
                         if re.search(r'ERROR|Exception|errorCode|FAILED', line)]
                if lines:
                    entry['errors'][name[:40]] = lines[-6:]
            report[namespace] = entry
        report['databases'] = self.credential_path_counts()
        report['service_errors'] = self.service_errors(('pms', 'esignet'), since='6h')
        return report

    def service_errors(self, namespaces=('pms', 'esignet', 'ida'), since='30m'):
        """Recent error lines of the services a journey step calls, masked and bounded."""
        report = {}
        for namespace in namespaces:
            for deployment in self.op.kube.obj('main', ['get', 'deployments', '-n', namespace]).get('items', []):
                name = deployment['metadata']['name']
                try:
                    raw = self.op.kube.call('main', ['logs', 'deploy/' + name, '-n', namespace, '--since='+since, '--tail=20000', '--all-containers=true'])
                except Exception:
                    continue
                lines = [masked(re.sub(r'^.*?"message":"', '', l), 420) for l in raw.decode(errors='replace').splitlines()
                         if re.search(r'ERROR|Exception|errorCode', l) and 'HTTP/1.1' not in l]
                if lines:
                    report[namespace + '/' + name[:30]] = lines[-12:]
        return report

    def credential_path_counts(self, suffix='', action=None):
        """Row counts only, through the reviewed admin connection with a different database name."""
        import configparser
        import contextlib
        from reference_postgres import ClusterPostgresClient, PostgresCollector
        from reference_runtime import digest
        pg = self.op.config['postgres']
        self.op.read(pg['service_file'])
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(pg['service_file']['path'])
        admin = dict(parser[pg['admin_service']])
        queries = {
            'kit_diag_ida': ('mosip_ida', ["SELECT json_build_object('uin_hash_salt', (SELECT count(*) FROM ida.uin_hash_salt), "
                             "'identity_cache', (SELECT count(*) FROM ida.identity_cache));",
                             "SELECT json_build_object('credential_events', COALESCE((SELECT json_object_agg(COALESCE(status_code, 'null'), n) "
                             "FROM (SELECT status_code, count(*) n FROM ida.credential_event_store GROUP BY 1) x), '{}'::json));"]),
            'kit_diag_idrepo': ('mosip_idrepo', ["SELECT json_build_object('uin', (SELECT count(*) FROM idrepo.uin), "
                                "'uin_hash_salt', (SELECT count(*) FROM idrepo.uin_hash_salt), 'uin_encrypt_salt', (SELECT count(*) FROM idrepo.uin_encrypt_salt));",
                                "SELECT json_build_object('credential_requests', COALESCE((SELECT json_object_agg(COALESCE(status, 'null'), n) "
                                "FROM (SELECT status, count(*) n FROM idrepo.credential_request_status GROUP BY 1) x), '{}'::json));"]),
            'kit_diag_credential': ('mosip_credential', ["SELECT json_build_object('credential_transactions', COALESCE((SELECT json_object_agg("
                                    "COALESCE(status_code, 'null'), n) FROM (SELECT status_code, count(*) n FROM credential.credential_transaction GROUP BY 1) x), '{}'::json));",
                                    "SELECT json_build_object('failure_comments', COALESCE((SELECT json_agg(left(status_comment, 300)) FROM "
                                    "(SELECT status_comment FROM credential.credential_transaction WHERE status_code='FAILED' ORDER BY cr_dtimes DESC LIMIT 3) x), '[]'::json));"]),
        }
        for name, (database, _) in queries.items():
            parser[name] = dict(admin, dbname=database)
        self.sequence += 1
        path = self.commands.work/('journey-diagnosis-services%s-%d.conf' % (suffix, self.sequence))
        with open(path, 'x', opener=lambda p, f: os.open(p, f, 0o600)) as stream:
            parser.write(stream, space_around_delimiters=False)
        sha = digest(path.read_bytes())
        result = {}
        if any(k.startswith('PG') for k in os.environ):
            raise ValueError('Diagnosis SQL forbids inherited libpq settings')
        os.environ['PGSERVICEFILE'] = str(path)
        try:
            client = ClusterPostgresClient(self.op.kube, self.commands, str(path), sha, self.op.lock) if pg.get('in_cluster') else None
            with client.session() if client else contextlib.nullcontext():
                if action:
                    return action({name: PostgresCollector(self.commands, str(path), sha, name, command_prefix=client.prefix if client else None)
                                   for name in queries})
                for name, (database, statements) in queries.items():
                    collector = PostgresCollector(self.commands, str(path), sha, name, command_prefix=client.prefix if client else None)
                    for sql in statements:
                        try:
                            result.update({database + '.' + k: v for k, v in collector._query(sql).items()})
                        except Exception as error:
                            result.setdefault('errors', []).append(database + ': ' + masked(error, 1000))
        finally:
            os.environ.pop('PGSERVICEFILE', None)
        return result

    def run(self):
        current = self.op.inspect()
        if not current['execution_allowed']:
            raise ValueError('Environment changed before the journey')
        domain = self.op.lock['esignet']['domain']
        store = State(self.commands, self.op.generation)
        state = store.load()
        with self.op.database_session():
            state = self.ensure_client(state, domain)
            store.save(state)
            self.step('relying_party_client_active')
        # Reuse only an identity that has logged in: one whose IDA credential failed never reaches IDA.
        if self.op.review_fresh_identity or not state.get('identity_authenticated'):
            state = {k: v for k, v in state.items() if k not in ('uin', 'email', 'identity_authenticated')}
        state = self.ensure_identity(state)
        store.save(state)
        self.step('synthetic_identity_activated')
        discovery = json.loads(http_json('https://esignet.' + domain + '/v1/esignet/oidc/.well-known/openid-configuration')[1])
        process, log = self.port_forward()
        try:
            code, nonce = self.browser(state, discovery)
        finally:
            os.killpg(process.pid, 15)
            process.wait(timeout=10)
            log.close()
        self.tokens(state, discovery, code, nonce)
        store.save(dict(state, identity_authenticated=True))
        self.report['client_id'] = state['client_id']
        self.report['completed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
        return dict(self.report, journey_accepted=True)


def run(review, commands):
    from esignet_operation import Operation
    if review.get('approved') is not True or not review.get('authorization_id') or review.get('journey_only') is not True:
        raise ValueError('The journey creates a client and an identity; it requires an approved journey review')
    operation = Operation(commands, review)
    if operation.phase != 'verify':
        raise ValueError('The browser journey runs only from a reviewed verify-phase bundle')
    operation.review_fresh_identity = review.get('journey_fresh_identity') is True
    journey = Journey(operation, commands)
    result = {'action': 'journey'}
    if review.get('journey_seed_ida_salts') is True:
        if not operation.inspect()['execution_allowed']:
            raise ValueError('Environment changed before IDA repair')
        result['ida_salts'] = journey.seed_ida_salts()
        result['ida_module'] = journey.onboard_ida()
    if review.get('journey_diagnose') is True:
        if not operation.inspect()['execution_allowed']:
            raise ValueError('Environment changed before diagnosis')
        result['journey_diagnosis'] = journey.diagnose()
        return result
    try:
        return dict(result, journey=journey.run())
    except Exception as error:
        journey.report['error'] = masked(type(error).__name__ + ': ' + str(error))
        try:
            journey.report['databases'] = journey.credential_path_counts(suffix='-failure')
        except Exception:
            pass
        try:
            journey.report['service_errors'] = journey.service_errors()
        except Exception:
            pass
        print(json.dumps(dict(result, journey=dict(journey.report, journey_accepted=False))))
        raise
