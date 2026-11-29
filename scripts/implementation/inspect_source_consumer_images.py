#!/usr/bin/env python3
"""Inspect bounded small layers of locked source-consumer images as data only.

Anonymous registry tokens and signed CDN URLs stay in memory. This deliberately
does not execute images or claim complete filesystem reconstruction from a
partial layer selection. Raw configs/layers/scripts remain in private storage.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import ssl
import tarfile
import urllib.error
import urllib.parse
import urllib.request

from resolve_public_images import ACCEPT, NoRedirect


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'private-output', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    raw_lock = a.lock.read_bytes()
    lock = json.loads(raw_lock)
    a.private_output.mkdir(parents=True, mode=0o700, exist_ok=False)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile='/etc/ssl/cert.pem')), NoRedirect())

    def get(url, headers=None, limit=4*1024*1024):
        try:
            with opener.open(urllib.request.Request(url, headers=headers or {}), timeout=45) as response:
                data = response.read(limit + 1)
        except urllib.error.HTTPError as redirect:
            location = redirect.headers.get('Location', '')
            parsed = urllib.parse.urlparse(location)
            host = parsed.hostname or ''
            if redirect.code not in [302, 307] or parsed.scheme != 'https' or not host.endswith(('.docker.com', '.cloudflarestorage.com')):
                raise ValueError('Unrecognized registry redirect') from None
            return get(location, limit=limit)  # Never forward registry bearer headers.
        if len(data) > limit:
            raise ValueError('Registry object exceeds bounded inspection size')
        return data

    def store(data, digest, suffix):
        if 'sha256:' + hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('Registry object differs from locked digest')
        path = a.private_output / (digest.removeprefix('sha256:') + suffix)
        path.write_bytes(data)
        path.chmod(0o600)
        return path

    results = []
    for name in ['mosipid/postgres-init', 'mosipid/masterdata-loader']:
        candidates = [r for r in lock['reference_image_manifests'] if r['repository'] == name]
        if len(candidates) != 1:
            p.error('Expected one locked source consumer: ' + name)
        image = candidates[0]
        result = {'repository': name, 'linux_amd64_digest': image['linux_amd64_digest'], 'layers': []}
        try:
            token_url = 'https://auth.docker.io/token?' + urllib.parse.urlencode({'service': 'registry.docker.io', 'scope': 'repository:' + name + ':pull'})
            token = json.loads(get(token_url))['token']
            headers = {'Authorization': 'Bearer ' + token, 'Accept': ACCEPT}
            root = 'https://registry-1.docker.io/v2/' + name
            manifest_bytes = get(root + '/manifests/' + image['linux_amd64_digest'], headers)
            store(manifest_bytes, image['linux_amd64_digest'], '.manifest.json')
            manifest = json.loads(manifest_bytes)
            if manifest['config']['digest'] != image['image_config_digest']:
                raise ValueError('Image config differs from lock')
            config_bytes = get(root + '/blobs/' + image['image_config_digest'], headers)
            config_path = store(config_bytes, image['image_config_digest'], '.config.json')
            config = json.loads(config_bytes)
            if (config['os'], config['architecture']) != ('linux', 'amd64'):
                raise ValueError('Unexpected consumer image platform')
            result['private_config_path'] = str(config_path.resolve())
            result['entrypoint_script_paths'] = [s for s in config.get('config', {}).get('Entrypoint', []) if s.endswith('.sh') and re.fullmatch(r'[A-Za-z0-9_./-]+', s)]
            total = 0
            for layer in manifest['layers']:
                item = {'digest': layer['digest'], 'bytes': layer['size'], 'inspected': False}
                result['layers'].append(item)
                if layer['size'] > 4*1024*1024 or total + layer['size'] > 16*1024*1024:
                    item['reason'] = 'Outside bounded small-layer inspection'
                    continue
                data = get(root + '/blobs/' + layer['digest'], headers)
                layer_path = store(data, layer['digest'], '.layer.tar')
                if len(data) != layer['size']:
                    raise ValueError('Layer size differs from pinned manifest')
                total += len(data)
                scripts = []
                with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                    for member in archive:
                        if not member.isfile() or not member.name.endswith(('.sh', '.py')) or member.size > 512*1024:
                            continue
                        source = archive.extractfile(member).read()
                        operations = [{'line': n, 'operations': [key for key, pattern in {
                            'git_clone': r'\bgit\s+clone\b', 'git_checkout': r'\bgit\s+checkout\b',
                            'git_fetch': r'\bgit\s+fetch\b', 'branch_input': r'GIT_BRANCH|\bBRANCH\b',
                            'remote_download': r'\b(?:curl|wget)\b'}.items() if re.search(pattern, line)]}
                            for n, line in enumerate(source.decode(errors='replace').splitlines(), 1)]
                        operations = [r for r in operations if r['operations']]
                        if operations:
                            script_path = a.private_output / (hashlib.sha256(source).hexdigest() + '.source.txt')
                            script_path.write_bytes(source)
                            script_path.chmod(0o600)
                            scripts.append({'image_path': member.name, 'sha256': hashlib.sha256(source).hexdigest(),
                                            'private_path': str(script_path.resolve()), 'operations': operations})
                item.update(inspected=True, private_path=str(layer_path.resolve()), source_consumers=scripts)
            result['status'] = 'bounded_layer_inspection_only'
        except Exception as error:
            result.update(status='blocked', reason=type(error).__name__ + ': consumer metadata/layer inspection failed; no deployment accepted')
        results.append(result)
    report = {'lock_sha256': hashlib.sha256(raw_lock).hexdigest(), 'images': results,
              'images_executed': False, 'authentication': 'anonymous pull; no stored credentials read',
              'complete_image_filesystem_verified': False, 'immutable_checkout_compatibility_verified': False,
              'deployment_accepted': False, 'inspector_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'images': len(results), 'statuses': [r['status'] for r in results], 'images_executed': False}))


if __name__ == '__main__':
    main()
