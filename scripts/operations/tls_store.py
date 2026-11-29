"""Validate and store an environment's TLS pair in its protected store, whether uploaded or issued by the workflow.

A pair is accepted only if the certificate covers the environment's apex and wildcard names, its private key
matches, and more than MIN_DAYS remain. Values are never printed: failures carry a fixed token only.
Objects live under environments/<env>/external/tls/ with SSE-KMS. A first pair is written once (If-None-Match).

Reuse and renewal. A stored pair that stays valid for more than REUSE_DAYS (30) is reused as it is: nothing is issued.
A pair with fewer days left, or none, is due for issuance, and the new pair is installed only if its expiry is later than the
stored one (`install_if_newer`), by a conditional overwrite of each object. The two objects cannot be replaced in one step, so
the caller must hold the environment idle while it does, and the pair is read back and validated afterwards.
"""
import datetime as dt
import re
import subprocess
import chain_store_aws_cli

MIN_DAYS = 7
REUSE_DAYS = 30
CLUSTERS = {'rdi-reference': ('main', 'observ'), 'hackathon': ('main',)}
_PEM = re.compile(rb'-----BEGIN [A-Z ]+-----[A-Za-z0-9+/=\s]+-----END [A-Z ]+-----\s*\Z')


class TlsRefused(ValueError):
    def __init__(self, token):
        super().__init__('TLS material refused')
        self.code = token


def key(environment, cluster, kind):
    if cluster not in ('main', 'observ') or kind not in ('crt', 'key'):
        raise ValueError('Invalid TLS object')
    return 'environments/%s/external/tls/%s.%s' % (environment, cluster, kind)


def _openssl(args, data):
    result = subprocess.run(['openssl', *args], input=data, capture_output=True, timeout=120)
    if result.returncode:
        raise TlsRefused('Unparseable')
    return result.stdout


def validate(cert, private_key, domain, now=None):
    """Raise TlsRefused(token) unless the pair is usable for `domain` (apex and wildcard)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    if not isinstance(cert, bytes) or not isinstance(private_key, bytes) or len(cert) > 1024 * 1024 or len(private_key) > 1024 * 1024:
        raise TlsRefused('Size')
    if not _PEM.search(cert) or not _PEM.search(private_key):
        raise TlsRefused('NotPem')
    names = _openssl(['x509', '-noout', '-ext', 'subjectAltName'], cert).decode()
    dns = set(re.findall(r'DNS:([^,\s]+)', names))
    if domain not in dns or '*.' + domain not in dns:
        raise TlsRefused('DomainMismatch')
    expiry = _openssl(['x509', '-noout', '-enddate'], cert).decode().strip().split('=', 1)[1]
    end = dt.datetime.strptime(expiry, '%b %d %H:%M:%S %Y GMT').replace(tzinfo=dt.timezone.utc)
    if end - now <= dt.timedelta(days=MIN_DAYS):
        raise TlsRefused('Expiring')
    if _openssl(['x509', '-pubkey', '-noout'], cert) != _openssl(['pkey', '-pubout'], private_key):
        raise TlsRefused('KeyMismatch')


def read_pair(client, bucket, account, environment, cluster):
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    values = []
    for kind in ('crt', 'key'):
        try:
            response = client.get_object(**args, Key=key(environment, cluster, kind))
        except Exception:
            raise TlsRefused('Missing') from None
        stream = response['Body']
        try:
            values.append(stream.read(1024 * 1024))
        finally:
            if hasattr(stream, 'close'):
                stream.close()
    return values[0], values[1]


def check(client, bucket, account, environment, domain, profile, now=None):
    """Validate every cluster's stored pair for the profile."""
    for cluster in CLUSTERS[profile]:
        validate(*read_pair(client, bucket, account, environment, cluster), domain, now)


def store(client, bucket, account, kms, environment, domain, cluster, cert, private_key, now=None):
    """Validate, then write the pair once. A second write for the same cluster is refused, never replaced."""
    validate(cert, private_key, domain, now)
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    for kind, body in (('key', private_key), ('crt', cert)):
        try:
            client.put_object(**args, Key=key(environment, cluster, kind), Body=body,
                              ContentType='application/octet-stream', IfNoneMatch='*',
                              ServerSideEncryption='aws:kms', SSEKMSKeyId=kms)
        except Exception as exc:
            code = chain_store_aws_cli.error_code(exc)
            raise TlsRefused('Exists' if code in {'PreconditionFailed', 'ConditionalRequestConflict', '412', '409'} else 'WriteFailed') from None


def not_after(cert):
    expiry = _openssl(['x509', '-noout', '-enddate'], cert).decode().strip().split('=', 1)[1]
    return dt.datetime.strptime(expiry, '%b %d %H:%M:%S %Y GMT').replace(tzinfo=dt.timezone.utc)


def _read_with_etag(client, bucket, account, environment, cluster, kind):
    response = client.get_object(Bucket=bucket, ExpectedBucketOwner=account, Key=key(environment, cluster, kind))
    stream = response['Body']
    try:
        return stream.read(1024 * 1024), response.get('ETag')
    finally:
        if hasattr(stream, 'close'):
            stream.close()


def reuse_state(client, bucket, account, environment, domain, profile, now=None):
    """Per cluster: 'reuse' (valid for more than REUSE_DAYS), 'renew' (usable, but not for 30 days), 'missing' or 'invalid'."""
    now = now or dt.datetime.now(dt.timezone.utc)
    states = {}
    for cluster in CLUSTERS[profile]:
        try:
            cert, private_key = read_pair(client, bucket, account, environment, cluster)
        except TlsRefused:
            states[cluster] = 'missing'
            continue
        try:
            validate(cert, private_key, domain, now)
        except TlsRefused:
            states[cluster] = 'invalid'
            continue
        states[cluster] = 'reuse' if not_after(cert) - now > dt.timedelta(days=REUSE_DAYS) else 'renew'
    return states


def install_if_newer(client, bucket, account, kms, environment, domain, cluster, cert, private_key, now=None):
    """Install a validated pair for one cluster: 'created' when none is stored, 'replaced' when the new one expires later,
    'unchanged' when it does not. Replacement is a conditional overwrite of each object (If-Match on the ETag just read), so a
    concurrent writer makes it fail rather than be overwritten; the stored pair is validated again afterwards."""
    now = now or dt.datetime.now(dt.timezone.utc)
    validate(cert, private_key, domain, now)
    try:
        old_cert, cert_etag = _read_with_etag(client, bucket, account, environment, cluster, 'crt')
        old_key, key_etag = _read_with_etag(client, bucket, account, environment, cluster, 'key')
    except Exception:
        store(client, bucket, account, kms, environment, domain, cluster, cert, private_key, now)
        return 'created'
    try:
        validate(old_cert, old_key, domain, now)
        older = not_after(old_cert)
    except TlsRefused:
        older = None                       # an unusable stored pair is replaced by any valid one
    if older is not None and not_after(cert) <= older:
        return 'unchanged'
    if not cert_etag or not key_etag:
        raise TlsRefused('NoEtag')
    args = {'Bucket': bucket, 'ExpectedBucketOwner': account}
    for kind, body, etag in (('key', private_key, key_etag), ('crt', cert, cert_etag)):
        try:
            client.put_object(**args, Key=key(environment, cluster, kind), Body=body, ContentType='application/octet-stream',
                              IfMatch=etag, ServerSideEncryption='aws:kms', SSEKMSKeyId=kms)
        except Exception:
            raise TlsRefused('ReplaceFailed') from None
    validate(*read_pair(client, bucket, account, environment, cluster), domain, now)
    return 'replaced'
