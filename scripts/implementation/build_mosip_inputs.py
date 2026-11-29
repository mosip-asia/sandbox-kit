#!/usr/bin/env python3
"""Compile the pinned Java 21 application selection without executing hooks.

Packages remain unchanged. Conf-secrets has an explicit retained Terraform owner
because the pinned chart generates random data at every render. This compiler
prepares inputs only; prerequisite runtime acceptance remains mandatory.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile

from build_kit_values import compile_inputs, validate_configuration
from collect_upstream_charts import INFRA, yaml

KIT = Path(__file__).resolve().parents[2]
SOURCE = KIT / 'terraform/upstream/infra-mosip'


def sources():
    manifest = json.loads((SOURCE / 'source-manifest.json').read_bytes())
    if manifest['commit'] != INFRA:
        raise ValueError('Unexpected application source revision')
    files = {}
    for name, digest in manifest['files_sha256'].items():
        if Path(name).is_absolute() or '..' in Path(name).parts:
            raise ValueError('Unsafe application source path')
        data = (SOURCE / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError('Application source differs from pinned bytes')
        files[name] = data
    return files


def selection():
    apps = yaml(sources()['Helmsman/dsf/mosip-platform-java21/mosip-dsf.yaml'])['apps']
    return dict(sorted(((name, row) for name, row in apps.items() if row.get('enabled') is True),
                       key=lambda pair: pair[1]['priority']))


def package(lock, cache, release):
    rows = [row for row in lock['charts'] if any(use['layer'] == 'mosip' and use['release'] == release for use in row['uses'])]
    if len(rows) != 1 or rows[0]['status'] != 'package_verified':
        raise ValueError('Application requires one verified chart package')
    row = rows[0]
    if row['cache_filename'] != row['sha256'] + '.tgz':
        raise ValueError('Application package must be content addressed')
    path = cache / row['cache_filename']
    if hashlib.sha256(path.read_bytes()).hexdigest() != row['sha256']:
        raise ValueError('Application chart differs from locked bytes')
    return row, path


def conf_secret_names(lock, cache):
    row, path = package(lock, cache, 'conf-secrets')
    with tarfile.open(path) as archive:
        template = archive.extractfile('conf-secrets/templates/secret.yaml').read().decode()
    names = re.findall(r'^  ([a-z0-9-]+):', template.split('\ndata:\n', 1)[1], re.M)
    if len(names) != 20 or len(set(names)) != 20:
        raise ValueError('Conf-secrets key inventory changed')
    return names



def conf_secret_contracts(lock,cache):
    _,path=package(lock,cache,'conf-secrets')
    with tarfile.open(path) as archive:
        template=archive.extractfile('conf-secrets/templates/secret.yaml').read().decode()
    result={}
    for name,expression in re.findall(r'^  ([a-z0-9-]+):\s*\{\{\s*(.*?)\s*\}\}',template.split('\ndata:\n',1)[1],re.M):
        expression=re.sub(r'\s+','',expression)
        random=re.fullmatch(r'randAlphaNum([0-9]+)\|b64enc(\|b64enc)?\|quote',expression)
        if random:
            length=int(random[1])
            if length not in (16,32): raise ValueError('New source secret size requires review')
            result[name]={'kind':'encoded_alphanumeric' if random[2] else 'alphanumeric','length':length}
        elif expression=='.Values.secrets.mosip_partner_crypto_p12_password|b64enc|quote':
            result[name]={'kind':'retained_password','minimum_length':32}
        else: raise ValueError('New source secret generator requires review')
    if set(result)!=set(conf_secret_names(lock,cache)): raise ValueError('Complete source secret generator inventory required')
    return result


def validate_conf_secrets(values,lock,cache):
    contracts=conf_secret_contracts(lock,cache)
    if not isinstance(values,dict) or set(values)!=set(contracts):raise ValueError('Every source application secret must be retained')
    for name,contract in contracts.items():
        value=values[name]
        if not isinstance(value,str):raise ValueError('Retained application secret must be text')
        if contract['kind']=='retained_password':
            if len(value)<contract['minimum_length']:raise ValueError('Strong retained PKCS12 password required')
        else:
            if contract['kind']=='encoded_alphanumeric':
                try:value=base64.b64decode(value,validate=True).decode('ascii')
                except (ValueError,UnicodeError):raise ValueError('Source double-base64 payload required') from None
            if len(value)!=contract['length'] or re.fullmatch('[A-Za-z0-9]+',value) is None:
                raise ValueError('Retained application secret differs from source generator format')
    return contracts


def compile_mosip(config, credentials, cache, lock):
    if isinstance(config, dict) and config.get('profile') not in (None, 'rdi-reference'):
        from profile_mosip_inputs import compile_profile_mosip  # registered selection profiles only; review-only
        return compile_profile_mosip(config, credentials, cache, lock)
    validate_configuration(config)
    from kit_environments import reference
    expected = reference()  # environment id and domain from sandbox-kit.config.json (D6)
    if config['environment'] != expected['id'] or config['domain'] != expected['domain']:
        raise ValueError('Only the registered reference environment is supported')
    fields = {'conf_secrets', 'minio_root_user', 'minio_root_password'}
    if set(credentials) != fields or not isinstance(credentials['conf_secrets'], dict) or set(credentials['conf_secrets']) != set(conf_secret_names(lock, cache)):
        raise ValueError('Every retained conf-secrets value and shared S3 credential is required')
    validate_conf_secrets(credentials['conf_secrets'],lock,cache)
    if not isinstance(credentials['minio_root_user'],str) or not credentials['minio_root_user'] or not isinstance(credentials['minio_root_password'],str) or len(credentials['minio_root_password'])<32:
        raise ValueError('Explicit retained shared S3 credentials required')
    files = sources()
    output = {'conf-secrets': {'data': credentials['conf_secrets']}}
    for name, reference in selection().items():
        row, path = package(lock, cache, name)
        if row['version'] != str(reference['version']):
            raise ValueError('Application version differs from pinned Infra selection')
        if name == 'conf-secrets':
            continue
        values = yaml(files[reference['valuesFile'].replace('$WORKDIR/', 'Helmsman/')]) if reference.get('valuesFile') else {}
        values, sets, changes = compile_inputs(config, name, values, reference.get('set', {}), path, lock)
        if name == 'masterdata-loader':
            pin = next(row for row in lock['resolved_config_data_sources'] if row['purpose'] == 'masterdata-loader')
            sets.update(mosipDataGithubBranch=pin['commit'], mosipDataGithubRepo=pin['repository'])
        if name == 'regclient':
            # Helm executes pre-install hooks without sending them through post-renderers.
            hook, = [row for row in lock['reference_image_manifests']
                     if row['registry'] == 'docker.io' and row['repository'] == 'mosipid/regclient-keystore' and row['image'] == 'mosipid/regclient-keystore:1.0.0']
            if hook['status'] != 'manifest_resolved' or not re.fullmatch('sha256:[0-9a-f]{64}', hook['linux_amd64_digest']):
                raise ValueError('Locked registration-client keystore hook image required')
            sets.update({'job.image.repository': hook['registry'] + '/' + hook['repository'],
                         'job.image.tag': '1.0.0@' + hook['linux_amd64_digest']})
        if name == 'partner-onboarder':
            sets['onboarding.configmaps.s3.s3-user-key'] = credentials['minio_root_user']
            sets['onboarding.secrets.s3.s3-user-secret'] = credentials['minio_root_password']
            # Kit correction (upstream-corrections.json "onboarder-ida-module"): upstream leaves the
            # ida module off, so IDA never receives its root, partner and credential certificates
            # and every IDA-backed authentication fails with KER-KMS-016.
            if sets.get('onboarding.modules[0].name') != 'ida':
                raise ValueError('Pinned onboarder module order changed; review the ida module correction')
            sets['onboarding.modules[0].enabled'] = True
        output[name] = {'values': values, 'sets': sets}
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('configuration', 'credentials', 'cache', 'lock', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if args.credentials.is_symlink() or args.credentials.stat().st_mode & 0o077:
        raise ValueError('Application credential input must be protected')
    inputs = compile_mosip(json.loads(args.configuration.read_bytes()), json.loads(args.credentials.read_bytes()), args.cache, json.loads(args.lock.read_bytes()))
    args.output.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.output.is_symlink() or args.output.stat().st_mode & 0o077:
        raise ValueError('Private application output directory required')
    records = {}
    for name, value in inputs.items():
        path = args.output / (name + '.json')
        with open(path, 'x', opener=lambda p, flags: os.open(p, flags, 0o600)) as stream:
            stream.write(json.dumps(value, indent=2) + '\n')
        records[name] = {'path': str(path.resolve()), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
    print(json.dumps({'inputs': records, 'runtime_accepted': False, 'actions_enabled': False}))


if __name__ == '__main__':
    main()
