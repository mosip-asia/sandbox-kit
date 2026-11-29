#!/usr/bin/env python3
"""Decision-independent face-login contracts for a selection profile (D8, plan F.0 step 3).

Whatever G1 option is chosen (an SBI-compatible capture shim, a gateway that
authenticates the face itself, or a custom login plugin), two interfaces inside
the deployment stay fixed by the pinned sources, and this tool records them:

  identity  the identity a gateway creates through IDRepo `POST /idrepository/v1/identity/`
            must satisfy the pinned identity schema; a face-enrolled identity carries a
            CBEFF document under `individualBiometrics`, which IDRepo hands to biosdk for
            template extraction;
  biosdk    the calls the kept services make to biosdk-service, as the pinned
            configuration declares them (IDRepo extraction URL, the spec 1.0 client
            class and version IDA and IDRepo load).

It does not choose G1, define request signing or packaging, or claim that IDA
accepts a browser capture. Paths that live only inside the biosdk client jar are
listed as unconfirmed rather than guessed.

`--write` regenerates terraform/profiles/<profile>/contracts.json from the pinned
identity schema workbook and a local mosip-config clone (read with git show at the
locked commit); `--check` fails when the checked-in file differs.
"""
import argparse
import base64
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from profile_selection import KIT, PROFILES, kept_names, load, registry, selection_profiles

SHEET = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'
CONFIG_FILES = {'id-repository-default.properties', 'id-authentication-default.properties', 'application-default.properties'}
IDENTITY_CREATE = {'method': 'POST', 'path': '/idrepository/v1/identity/', 'id': 'mosip.id.create', 'version': 'v1'}
# Kit components each contract involves; the selection must keep them.
SERVICES = {'identity': ['identity'], 'biosdk': ['biosdk-service', 'identity', 'ida-auth']}


def contracts_path(profile):
    row = registry()['profiles'][profile]
    return PROFILES / row['directory'] / 'contracts.json'


def lock_source(purpose):
    lock = json.loads((KIT / 'upstream-lock.json').read_bytes())
    rows = [r for r in lock['resolved_config_data_sources'] if r['purpose'] == purpose and r['status'] == 'resolved']
    if len(rows) != 1:
        raise ValueError('One resolved %s source required in the lock' % purpose)
    return rows[0]


def identity_schema(workbook):
    """The published identity schema JSON from the pinned identity_schema.xlsx (standard library only)."""
    with zipfile.ZipFile(workbook) as archive:
        shared = [''.join(t.text or '' for t in si.iter(SHEET + 't'))
                  for si in ET.fromstring(archive.read('xl/sharedStrings.xml')).findall(SHEET + 'si')]
        rows = list(ET.fromstring(archive.read('xl/worksheets/sheet1.xml')).iter(SHEET + 'row'))

    def column(reference):
        index = 0
        for letter in re.match(r'[A-Z]+', reference).group(0):
            index = index * 26 + ord(letter) - 64
        return index - 1

    def cells(row):
        # Cells are sparse: place each by its column reference.
        out = {}
        for cell in row.findall(SHEET + 'c'):
            value = cell.find(SHEET + 'v')
            if cell.get('t') == 's':
                text = shared[int(value.text)]
            elif value is not None:
                text = value.text or ''
            else:
                text = ''.join(t.text or '' for t in cell.iter(SHEET + 't'))
            out[column(cell.get('r'))] = text
        return [out.get(i, '') for i in range(max(out) + 1)] if out else []
    header = cells(rows[0])
    published = [dict(zip(header, cells(r))) for r in rows[1:]]
    published = [r for r in published if r.get('status_code') == 'PUBLISHED' and r.get('is_active') == 'TRUE']
    if len(published) != 1:
        raise ValueError('One published identity schema row expected')
    return published[0]['id_version'], json.loads(published[0]['schema_json'])


def config_text(repo, commit, name):
    return subprocess.run(['git', '-C', str(repo), 'show', '%s:%s' % (commit, name)], capture_output=True, text=True, check=True).stdout


def properties(text):
    out = {}
    for line in text.splitlines():
        if line.strip() and not line.lstrip().startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            out[key.strip()] = value.strip()
    return out


def build(profile, workbook, config_repo):
    data = lock_source('masterdata-loader')
    config = lock_source('config-server')
    version, schema = identity_schema(workbook)
    identity = schema['properties']['identity']
    bio = identity['properties']['individualBiometrics']
    texts = {name: config_text(config_repo, config['commit'], name) for name in sorted(CONFIG_FILES)}
    idrepo, ida = properties(texts['id-repository-default.properties']), properties(texts['id-authentication-default.properties'])
    face = 'mosip.biometric.sdk.providers.face.mosip-ref-impl-sdk-client.'
    contract = {
        'schema_version': 1,
        'profile': profile,
        'generated_by': 'scripts/implementation/profile_contracts.py',
        'decision': 'D8',
        'scope': 'Decision-independent: holds for every G1 option. Request packaging, signing and the face-to-IDA path stay open until D8 and G1 are agreed.',
        'sources': {
            'identity_schema': {'repository': data['repository'], 'commit': data['commit'], 'file': 'identity_schema.xlsx',
                                'sha256': hashlib.sha256(Path(workbook).read_bytes()).hexdigest(), 'id_version': version},
            'config': {'repository': config['repository'], 'commit': config['commit'], 'ref': config['ref'],
                       'files': {name: hashlib.sha256(text.encode()).hexdigest() for name, text in texts.items()}},
        },
        'identity': {
            'endpoint': IDENTITY_CREATE,
            'id_schema_version': float(version),
            'required': sorted(identity['required']),
            'biometrics': {'field': 'individualBiometrics', 'definition': bio['$ref'].rsplit('/', 1)[1],
                           'attributes': sorted(bio['bioAttributes']), 'face_attribute': 'face',
                           'value_keys': sorted(schema['definitions'][bio['$ref'].rsplit('/', 1)[1]]['properties']),
                           'format': 'cbeff', 'document_category': 'individualBiometrics'},
            'documents': {'definition': 'documentType', 'value_keys': sorted(schema['definitions']['documentType']['properties'])},
            'note': 'The Kit OTP journey creates a synthetic identity without individualBiometrics or proofOfIdentity; a face-enrolled identity must carry both to satisfy the pinned schema.',
        },
        'biosdk': {
            'service': 'biosdk-service', 'namespace': 'biosdk',
            'base_url': ida['mosip.biosdk.default.service.url'].replace('${mosip.mock.biosdk.url}', properties(texts['application-default.properties'])['mosip.mock.biosdk.url']),
            'callers': {
                'identity': {'extract_templates': {'method': idrepo['mosip.idrepo.bio-extractor-service.rest.httpMethod'],
                                                   'uri': idrepo['mosip.idrepo.bio-extractor-service.rest.uri'].replace('${mosip.mock.biosdk.url}', '')},
                             'client_class': idrepo[face + 'classname'], 'client_version': idrepo[face + 'version']},
                'ida-auth': {'client_class': ida[face + 'classname'], 'client_version': ida[face + 'version']},
            },
            'unconfirmed': 'Match, quality and conversion paths are defined inside the biosdk spec 1.0 client jar, not in configuration; confirm them from the client source at its pinned version before an AI matcher is built against them (G5).',
        },
        'kit_services': SERVICES,
    }
    return json.dumps(contract, indent=2, sort_keys=True) + '\n'


def check_identity_request(request, contract):
    """Problems with an IDRepo identity-create request against the contract; values are never echoed."""
    problems = []
    ident = contract['identity']
    endpoint = ident['endpoint']
    if request.get('id') != endpoint['id'] or request.get('version') != endpoint['version']:
        problems.append('envelope id and version must be %s %s' % (endpoint['id'], endpoint['version']))
    body = request.get('request', {})
    identity = body.get('identity', {})
    missing = [field for field in ident['required'] if field not in identity]
    if missing:
        problems.append('identity is missing required fields: %s' % ', '.join(missing))
    if identity.get('IDSchemaVersion') != ident['id_schema_version']:
        problems.append('IDSchemaVersion must be %s' % ident['id_schema_version'])
    bio = ident['biometrics']
    reference = identity.get(bio['field'])
    if reference is not None:
        if not isinstance(reference, dict) or set(reference) - set(bio['value_keys']) or reference.get('format') != bio['format']:
            problems.append('%s must reference a %s document with %s' % (bio['field'], bio['format'], ', '.join(bio['value_keys'])))
        documents = [d for d in body.get('documents', []) if d.get('category') == bio['document_category']]
        if len(documents) != 1:
            problems.append('one %s document must carry the CBEFF' % bio['document_category'])
        else:
            try:
                cbeff = base64.urlsafe_b64decode(documents[0]['value'] + '=' * (-len(documents[0]['value']) % 4)).decode()
            except (ValueError, UnicodeDecodeError, KeyError):
                cbeff = ''
            if '<BIR' not in cbeff or not re.search(r'<Type>\s*Face\s*</Type>', cbeff):
                problems.append('the CBEFF document must hold at least one Face BIR')
    return problems


def check(profile, contract=None):
    contract = contract or json.loads(contracts_path(profile).read_text())
    problems = []
    kept = kept_names(load(profile))
    for name, services in contract['kit_services'].items():
        for service in services:
            if service not in kept:
                problems.append('%s contract needs %s, which the selection drops' % (name, service))
    if contract['sources']['config']['commit'] != lock_source('config-server')['commit'] or contract['sources']['identity_schema']['commit'] != lock_source('masterdata-loader')['commit']:
        problems.append('contract sources differ from the lock; regenerate')
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--profile', required=True, choices=selection_profiles())
    parser.add_argument('--identity-schema', type=Path, help='the pinned identity_schema.xlsx (masterdata source at the locked commit)')
    parser.add_argument('--config-repo', type=Path, help='a local mosip-config clone holding the locked commit')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--write', action='store_true')
    mode.add_argument('--check', action='store_true')
    args = parser.parse_args()
    path = contracts_path(args.profile)
    if args.write or args.check:
        if not (args.identity_schema and args.config_repo):
            parser.error('--identity-schema and --config-repo are required to build the contract')
        text = build(args.profile, args.identity_schema, args.config_repo)
        if args.write:
            path.write_text(text)
        elif not path.exists() or path.read_text() != text:
            print('contracts.json is stale; run profile_contracts.py --write', file=sys.stderr)
            raise SystemExit(1)
    problems = check(args.profile)
    print(json.dumps({'contract': str(path.relative_to(KIT)), 'problems': problems}, indent=1))
    raise SystemExit(1 if problems else 0)


if __name__ == '__main__':
    main()
