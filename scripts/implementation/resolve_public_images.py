#!/usr/bin/env python3
"""Resolve public Docker Hub/Kubernetes manifests without reading registry credentials.

Anonymous pull tokens remain process-local and are never printed or persisted.
Manifest resolution does not download layers or establish runtime compatibility.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request


ACCEPT = ', '.join(['application/vnd.oci.image.index.v1+json',
                    'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.oci.image.manifest.v1+json',
                    'application/vnd.docker.distribution.manifest.v2+json'])


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--render-audit', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    source_bytes = a.render_audit.read_bytes()
    audit = json.loads(source_bytes)
    images = sorted({i for r in audit['results'] for i in r.get('images', [])})
    context = ssl.create_default_context(cafile='/etc/ssl/cert.pem')
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), NoRedirect())

    def get(url, headers=None):
        with opener.open(urllib.request.Request(url, headers=headers or {}), timeout=20) as response:
            data = response.read(8 * 1024 * 1024)
            return data, response.headers

    def public_k8s(image):
        repository, tag = image.removeprefix('registry.k8s.io/').rsplit(':', 1)
        if not re.fullmatch(r'[a-z0-9_./-]+', repository) or not re.fullmatch(r'[A-Za-z0-9_.-]+', tag):
            raise ValueError('Unsupported Kubernetes registry image locator')

        def public_get(url):
            for _ in range(6):
                try:
                    return get(url, {'Accept': ACCEPT})
                except urllib.error.HTTPError as redirect:
                    location = redirect.headers.get('Location', '')
                    parsed = urllib.parse.urlparse(location)
                    host = parsed.hostname or ''
                    allowed = host == 'registry.k8s.io' or host == 'gcr.io' or host.endswith(('.pkg.dev', '.gcr.io'))
                    if redirect.code not in [301, 302, 307, 308] or parsed.scheme != 'https' or not allowed:
                        raise
                    # Only public image requests, with no bearer/cookie headers.
                    url = location
            raise ValueError('Too many registry redirects')

        def manifest(ref):
            data, headers = public_get(f'https://registry.k8s.io/v2/{repository}/manifests/{ref}')
            digest = 'sha256:' + hashlib.sha256(data).hexdigest()
            if headers.get('Docker-Content-Digest') and headers['Docker-Content-Digest'] != digest:
                raise ValueError('Manifest digest mismatch')
            if ref.startswith('sha256:') and ref != digest:
                raise ValueError('Requested child digest mismatch')
            return json.loads(data), digest

        index, digest = manifest(tag)
        if 'manifests' in index:
            choices = [m for m in index['manifests'] if m.get('platform', {}).get('os') == 'linux'
                       and m.get('platform', {}).get('architecture') == 'amd64']
            if len(choices) != 1:
                raise ValueError('Ambiguous Kubernetes image platform')
            payload, linux_digest = manifest(choices[0]['digest'])
        else:
            payload, linux_digest = index, digest
            data, _ = public_get(f'https://registry.k8s.io/v2/{repository}/blobs/{payload["config"]["digest"]}')
            if 'sha256:' + hashlib.sha256(data).hexdigest() != payload['config']['digest']:
                raise ValueError('Image config digest mismatch')
            config = json.loads(data)
            if (config.get('os'), config.get('architecture')) != ('linux', 'amd64'):
                raise ValueError('Not a linux/amd64 image')
        return {'image': image, 'status': 'manifest_resolved', 'registry': 'registry.k8s.io',
                'repository': repository, 'tag_or_digest': tag, 'manifest_digest': digest,
                'linux_amd64_digest': linux_digest, 'image_config_digest': payload['config']['digest'],
                'layers_downloaded': False, 'executable_functionality_tested': False}

    def resolve(image):
        record = {'image': image, 'status': 'unresolved'}
        try:
            if image.startswith('registry.k8s.io/'):
                return public_k8s(image)
            repository = image
            if repository.startswith(('docker.io/', 'index.docker.io/')):
                repository = repository.split('/', 1)[1]
            elif '/' in repository and ('.' in repository.split('/')[0] or ':' in repository.split('/')[0]):
                return dict(record, reason='Registry not implemented by public Docker Hub resolver')
            if '@' in repository:
                repository, tag = repository.rsplit('@', 1)
            elif ':' in repository:
                repository, tag = repository.rsplit(':', 1)
            else:
                tag = 'latest'
            if '/' not in repository:
                repository = 'library/' + repository
            if not re.fullmatch(r'[a-z0-9_./-]+', repository) or not re.fullmatch(r'[A-Za-z0-9_.:-]+', tag):
                raise ValueError('Unsupported image locator')
            token_url = 'https://auth.docker.io/token?' + urllib.parse.urlencode({
                'service': 'registry.docker.io', 'scope': f'repository:{repository}:pull'})
            token_data, _ = get(token_url)
            token = json.loads(token_data)['token']
            headers = {'Authorization': 'Bearer ' + token, 'Accept': ACCEPT}

            def manifest(ref):
                data, response_headers = get(f'https://registry-1.docker.io/v2/{repository}/manifests/{ref}', headers)
                digest = 'sha256:' + hashlib.sha256(data).hexdigest()
                if response_headers.get('Docker-Content-Digest') != digest:
                    raise ValueError('Registry response digest differs from returned manifest bytes')
                return json.loads(data), digest

            manifest_data, digest = manifest(tag)
            if 'manifests' in manifest_data:
                linux = [m for m in manifest_data['manifests'] if m.get('platform', {}).get('os') == 'linux'
                         and m.get('platform', {}).get('architecture') == 'amd64']
                if len(linux) != 1:
                    raise ValueError('Expected exactly one linux/amd64 manifest')
                payload, linux_digest = manifest(linux[0]['digest'])
                if linux_digest != linux[0]['digest']:
                    raise ValueError('Index child digest mismatch')
            else:
                payload, linux_digest = manifest_data, digest
                # A single manifest omits architecture; verify its config before
                # labelling it linux/amd64 rather than inferring from the tag.
                try:
                    config_data, _ = get(f'https://registry-1.docker.io/v2/{repository}/blobs/{payload["config"]["digest"]}', headers)
                except urllib.error.HTTPError as redirect:
                    location = redirect.headers.get('Location', '')
                    parsed = urllib.parse.urlparse(location)
                    allowed = parsed.hostname and (parsed.hostname.endswith('.docker.com') or parsed.hostname.endswith('.cloudflarestorage.com'))
                    if redirect.code not in [302, 307] or parsed.scheme != 'https' or not allowed:
                        raise ValueError('Unrecognized config-blob redirect')
                    # Signed CDN location stays in memory; never forward bearer headers.
                    config_data, _ = get(location)
                if 'sha256:' + hashlib.sha256(config_data).hexdigest() != payload['config']['digest']:
                    raise ValueError('Image config digest mismatch')
                config = json.loads(config_data)
                if (config.get('os'), config.get('architecture')) != ('linux', 'amd64'):
                    raise ValueError('Image config is not linux/amd64')
            record.update(status='manifest_resolved', registry='docker.io', repository=repository,
                          tag_or_digest=tag, manifest_digest=digest, linux_amd64_digest=linux_digest,
                          image_config_digest=payload['config']['digest'], layers_downloaded=False,
                          executable_functionality_tested=False)
        except urllib.error.HTTPError as e:
            record.update(reason='Registry HTTP ' + str(e.code), http_status=e.code)
        except Exception as e:
            # Never include a request/header/token or credential-bearing exception.
            record.update(reason=type(e).__name__ + ': registry resolution or platform verification failed')
        return record

    with ThreadPoolExecutor(max_workers=3) as pool:
        records = list(pool.map(resolve, images))
    report = {'source_render_audit_sha256': hashlib.sha256(source_bytes).hexdigest(),
              'images': records, 'authentication': 'public anonymous; no stored credentials read',
              'resolved': sum(r['status'] == 'manifest_resolved' for r in records),
              'complete_runtime_lock': False, 'effective_kit_values_rendered': False,
              'resolver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'images': len(records), 'resolved': report['resolved'],
                      'unresolved': [{'image': r['image'], 'reason': r.get('reason')} for r in records if r['status'] != 'manifest_resolved']}))


if __name__ == '__main__':
    main()
