#!/usr/bin/env python3
"""Dependency closure check for a selection profile.

Fails if a kept component references an excluded component through:
  - a service URL in its pinned configuration (mosip-config at the pinned tag,
    read with `git show`; the clone is never checked out or changed),
  - a copy whose source object has no kept producer,
  - a ConfigMap or Secret its rendered pods need that is neither copied into
    its namespace nor produced there by a kept release,
  - an initializer prerequisite (onboarder modules, Job gates).

References the selection explicitly accepts (accepted_references, each with a
reason) are reported but do not fail. The output is a JSON closure for review.
Read-only: renders are read from a local directory of locked renders.
"""
import argparse
import json
import re
import subprocess
from pathlib import Path

from profile_selection import KIT, kept, kept_databases, kept_names, kept_namespaces, load, module_components, selection_profiles, with_groups

TAG = 'v1.3.1-rc.1'
HOST = re.compile(r'(?:https?|jdbc:postgresql|tcp|ws)://([a-z0-9-]+)\.([a-z0-9-]+)(?:\.svc(?:\.cluster\.local)?)?(?::[0-9]+)?(/[^\s,"\']*)?')
KAFKA_HOST = re.compile(r'(?<![A-Za-z0-9.-])([a-z0-9-]+)\.([a-z0-9-]+)\.([a-z0-9-]+)\.svc\.cluster\.local:[0-9]+')
PLACEHOLDER = re.compile(r'\$\{([^{}:]+)(?::([^{}]*))?\}')

# Services whose host differs from a component name, as (service, namespace) -> component.
SERVICE_ALIASES = {
    ('keycloak', 'keycloak'): 'keycloak', ('minio', 'minio'): 'minio',
    ('kafka', 'kafka'): 'kafka', ('kafka-headless', 'kafka'): 'kafka',
    ('postgres-postgresql', 'postgres'): 'postgresql', ('postgres', 'postgres'): 'postgresql',
    ('activemq-activemq-artemis', 'activemq'): 'activemq', ('clamav', 'clamav'): 'clamav',
    ('softhsm-kernel', 'softhsm'): 'softhsm-kernel', ('softhsm-ida', 'softhsm'): 'softhsm-ida',
    ('softhsm-esignet', 'esignet'): 'softhsm-esignet', ('redis-master', 'redis'): 'esignet-redis',
    ('esignet-redis-master', 'esignet'): 'esignet-redis', ('mock-smtp', 'mock-smtp'): 'mock-smtp',
    ('artifactory', 'artifactory'): 'artifactory', ('artifactory-1202', 'esignet'): 'artifactory-1202',
    ('admin-proxy', 'admin'): 'admin-service', ('mimoto', 'mimoto'): 'mimoto',
    ('signup', 'signup'): 'signup', ('esignet', 'esignet'): 'esignet', ('oidc-ui', 'esignet'): 'oidc-ui',
    ('pms-ui', 'pms'): 'pmp-revamp-ui',
}
EXTERNAL_NOT_SELECTED = {'activemq', 'clamav', 'kafka-ui', 'landing-page', 'mimoto', 'signup'}


def show(repo, name):
    try:
        return subprocess.check_output(['git', '-C', str(repo), 'show', '%s:%s' % (TAG, name)], stderr=subprocess.DEVNULL).decode()
    except subprocess.CalledProcessError:
        return None


def parse_properties(text):
    """Java-style properties with backslash continuations; comments and blanks skipped."""
    result, buffer = {}, ''
    for line in text.splitlines():
        stripped = line.strip()
        if not buffer and (not stripped or stripped.startswith(('#', '!'))):
            continue
        if stripped.endswith('\\') and not stripped.endswith('\\\\'):
            buffer += stripped[:-1]
            continue
        entry, buffer = buffer + stripped, ''
        match = re.match(r'^([^=:\s]+)\s*[=:]\s*(.*)$', entry)
        if match:
            result[match[1]] = match[2]
    return result


def resolve(value, props, depth=0):
    if depth > 12:
        return value
    def replace(match):
        key, default = match[1], match[2]
        if key in props:
            return resolve(props[key], props, depth + 1)
        return default if default is not None else match[0]
    return PLACEHOLDER.sub(replace, value)


def registry(selection, dsf):
    """(service, namespace) -> component, from the pinned Infra set, the selection and known aliases."""
    table = dict(SERVICE_ALIASES)
    for name, row in dsf.items():
        table.setdefault((name, row.get('namespace')), name)
    for c in selection['components']:
        if c.get('namespace'):
            table.setdefault((c['name'], c['namespace']), c['name'])
    return table


def config_files(names):
    files = []
    for name in names:
        files.append(name if '.' in name else name + '-default.properties')
    return files


def url_references(selection, repo, dsf):
    """Every internal host each kept component's configuration names, resolved at the pinned tag."""
    table = registry(selection, dsf)
    application = parse_properties(show(repo, 'application-default.properties') or '')
    refs, unknown, missing_files = [], set(), set()

    def scan(source, key, value, props):
        found = []
        resolved = resolve(value, props)
        for svc, ns, path in HOST.findall(resolved):
            found.append((svc, ns, bool(path and path != '/')))
        for svc, mid, ns in KAFKA_HOST.findall(resolved):
            found.append((mid, ns, True))
        rows = []
        for svc, ns, has_path in found:
            target = table.get((svc, ns))
            if target is None:
                unknown.add('%s.%s' % (svc, ns))
            rows.append({'from': source, 'key': key, 'host': '%s.%s' % (svc, ns), 'to': target, 'use': has_path})
        return rows

    # Global uses: application-default entries with a path apply to every Spring service.
    global_refs = [row for key, value in application.items() for row in scan('application-default', key, value, application) if row['use']]
    for c in kept(selection):
        names = c.get('config_names') or []
        for name in config_files(names):
            text = show(repo, name)
            if text is None:
                missing_files.add(name)
                continue
            if name.endswith('.properties'):
                props = dict(application)
                own = parse_properties(text)
                props.update(own)
                items = own.items()
            else:
                props = application
                items = [('%s:%d' % (name, n), line) for n, line in enumerate(text.splitlines(), 1) if not line.lstrip().startswith('#')]
            for key, value in items:
                for row in scan(c['name'], key, value, props):
                    row['file'] = name
                    refs.append(row)
    return refs, global_refs, sorted(unknown), sorted(missing_files)


JDBC = re.compile(r'jdbc:postgresql://[^/\s,"]+/([A-Za-z0-9_]+)')


def database_references(selection, repo):
    """Database name -> kept components whose pinned configuration names it in a JDBC URL."""
    application = parse_properties(show(repo, 'application-default.properties') or '')
    used = {}
    for c in kept(selection):
        for name in config_files(c.get('config_names') or []):
            text = show(repo, name) if name.endswith('.properties') else None
            if text is None:
                continue
            own = parse_properties(text)
            props = dict(application)
            props.update(own)
            for value in own.values():
                for db in JDBC.findall(resolve(value, props)):
                    used.setdefault(db, set()).add(c['name'])
    return {db: sorted(names) for db, names in sorted(used.items())}


def created_databases():
    """Databases the pinned external postgres-init creates (its databases.<name>.enabled settings)."""
    from collect_upstream_charts import yaml
    dsf = yaml((KIT / 'terraform/upstream/infra-external/Helmsman/dsf/mosip-platform-java21/external-dsf.yaml').read_bytes())
    sets = dsf['apps']['postgres-init'].get('set', {})
    return sorted({key.split('.')[1] for key in sets if re.fullmatch(r'databases\.mosip_[a-z]+\.enabled', key)})


def ruby_documents(path):
    """Locked renders hold one JSON or YAML document per line or stream; parse without PyYAML."""
    data = Path(path).read_bytes()
    try:
        import yaml
        return [d for d in yaml.safe_load_all(data) if d]
    except ModuleNotFoundError:
        pass
    script = "require 'yaml'; require 'json'; require 'date'; puts JSON.generate(YAML.load_stream(STDIN.read).compact)"
    return json.loads(subprocess.check_output(['ruby', '-e', script], input=data))


def pod_specs(doc):
    kind = doc.get('kind')
    spec = doc.get('spec') or {}
    if kind == 'CronJob':
        spec = (spec.get('jobTemplate') or {}).get('spec') or {}
    if kind == 'Pod':
        return [spec]
    if kind in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicaSet'):
        return [((spec.get('template') or {}).get('spec')) or {}]
    return []


def object_references(spec):
    """(kind, name, optional, where) for every ConfigMap and Secret a pod spec reads."""
    out = []
    for container in (spec.get('containers') or []) + (spec.get('initContainers') or []):
        for source in container.get('envFrom') or []:
            for kind, field in (('ConfigMap', 'configMapRef'), ('Secret', 'secretRef')):
                if source.get(field):
                    out.append((kind, source[field]['name'], bool(source[field].get('optional')), container.get('name') + ' envFrom'))
        for env in container.get('env') or []:
            ref = env.get('valueFrom') or {}
            for kind, field in (('ConfigMap', 'configMapKeyRef'), ('Secret', 'secretKeyRef')):
                if ref.get(field):
                    out.append((kind, ref[field]['name'], bool(ref[field].get('optional')), container.get('name') + ' env ' + env['name']))
    for volume in spec.get('volumes') or []:
        if volume.get('configMap'):
            out.append(('ConfigMap', volume['configMap']['name'], bool(volume['configMap'].get('optional')), 'volume ' + volume['name']))
        if volume.get('secret'):
            out.append(('Secret', volume['secret']['secretName'], bool(volume['secret'].get('optional')), 'volume ' + volume['name']))
        for projected in ((volume.get('projected') or {}).get('sources') or []):
            for kind, field in (('ConfigMap', 'configMap'), ('Secret', 'secret')):
                if projected.get(field):
                    out.append((kind, projected[field]['name'], bool(projected[field].get('optional')), 'projected ' + volume['name']))
    return out


def render_path(renders, component):
    for prefix in ('mosip-', 'external-', 'esignet-', ''):
        path = Path(renders) / (prefix + component + '.locked.yaml')
        if path.exists():
            return path
    return None


def render_references(selection, renders):
    """Check each kept module release's rendered object references against copies and in-namespace producers."""
    copies = {ns: {row.split('/', 1)[0] + '/' + row.rsplit('/', 1)[1] for row in rows}
              for ns, rows in selection['copies'].items() if ns in kept_namespaces(selection)}
    produced, refs, missing_renders = {}, [], []
    components = module_components(selection)
    documents = {}
    for c in components:
        path = render_path(renders, c['name'])
        if path is None:
            missing_renders.append(c['name'])
            continue
        documents[c['name']] = ruby_documents(path)
        for doc in documents[c['name']]:
            if isinstance(doc, dict) and doc.get('kind') in ('ConfigMap', 'Secret'):
                produced.setdefault(c['namespace'], set()).add(doc['kind'] + '/' + doc['metadata']['name'])
    # Objects a kept producer outside the module creates natively in a namespace (for example the
    # external bootstrap's captcha Secret) satisfy pods in that same namespace.
    kept_set = kept_names(selection)
    for obj, producer in selection['producers'].items():
        kind, ns, name = obj.split('/')
        if producer in kept_set or producer in ('platform', 'external'):
            produced.setdefault(ns, set()).add(kind + '/' + name)
    enabled_jobs = {'partner-onboarder-' + m for m, on in selection['onboarder_modules'].items() if on}
    disabled_jobs = {'partner-onboarder-' + m for m, on in selection['onboarder_modules'].items() if not on}
    used = {}
    for c in components:
        docs = documents.get(c['name'], [])
        names = {(d.get('metadata') or {}).get('name') for d in docs if isinstance(d, dict)}
        if c['name'] == 'partner-onboarder' and not (enabled_jobs & names):
            # The chart renders one identical Job per module, differing only in MODULE; a render
            # made with the ida module off still shows the references the ida Job will make.
            template = next((d for d in docs if isinstance(d, dict) and d.get('kind') == 'Job'), None)
            if template is not None:
                docs = [d for d in docs if d is not template] + [dict(template, metadata=dict(template['metadata'], name=sorted(enabled_jobs)[0]))]
        for doc in docs:
            if not isinstance(doc, dict) or (doc.get('metadata') or {}).get('name') in disabled_jobs:
                continue
            if ((doc.get('metadata') or {}).get('annotations') or {}).get('helm.sh/hook') == 'test':
                continue
            for spec in pod_specs(doc):
                for kind, name, optional, where in object_references(spec):
                    obj = kind + '/' + name
                    ns = c['namespace']
                    satisfied = 'copied' if obj in copies.get(ns, set()) else 'produced' if obj in produced.get(ns, set()) else 'optional' if optional else None
                    used.setdefault(ns, set()).add(obj)
                    refs.append({'component': c['name'], 'namespace': ns, 'object': obj, 'where': where, 'satisfied_by': satisfied})
    unused = sorted('%s <- %s' % (ns, obj) for ns, objs in copies.items() for obj in objs if obj not in used.get(ns, set()))
    return refs, unused, sorted(missing_renders)


def copy_producers(selection):
    kept_set = kept_names(selection)
    rows = []
    for ns, objects in selection['copies'].items():
        if ns not in kept_namespaces(selection):
            continue
        for obj in objects:
            producer = selection['producers'][obj]
            ok = producer in kept_set or producer in ('platform', 'external', 'stub')
            rows.append({'target': ns, 'object': obj, 'producer': producer, 'kept': ok, 'stub': producer == 'stub'})
    return rows


def onboarder_prerequisites(selection):
    """Each enabled onboarder module needs the services it onboards for; the ida module needs IDA and PMS."""
    needs = {'ida': ['ida-auth', 'ida-internal', 'pms-partner', 'pms-policy', 'keymanager'],
             'print': ['print-service'], 'resident': ['resident'], 'digitalcard': ['digitalcard'],
             'mobileid': ['mimoto'], 'abis': ['mock-abis'], 'esignet': ['esignet'], 'demo-oidc': ['esignet'],
             'resident-oidc': ['resident'], 'mimoto-keybinding': ['mimoto']}
    kept_set = kept_names(selection)
    return [{'module': m, 'needs': needs.get(m, []), 'missing': [n for n in needs.get(m, []) if n not in kept_set]}
            for m, on in selection['onboarder_modules'].items() if on]


def accepted(selection, row):
    for rule in selection['accepted_references']:
        if rule['from'] in (row['from'], '*') and rule['to'] == row['to'] and (rule.get('keys') in (None, ['*']) or row['key'] in rule['keys']):
            return rule
    return None


def closure(selection, repo, renders, dsf):
    kept_set = kept_names(selection)
    excluded = set(selection['excluded']) | EXTERNAL_NOT_SELECTED | {c['name'] for c in selection['components'] if c['name'] not in kept_set}
    refs, global_refs, unknown, missing_files = url_references(selection, repo, dsf)
    violations, accepted_rows = [], []

    def classify(row, scope):
        if row['to'] is None or row['to'] in kept_set or row['to'] not in excluded:
            return
        rule = accepted(selection, row)
        item = dict(row, scope=scope)
        if rule:
            accepted_rows.append(dict(item, why=rule['why']))
        else:
            violations.append(dict(item, check='service_url'))

    for row in refs:
        classify(row, 'component')
    for row in global_refs:
        classify(dict(row, **{'from': 'application-default'}), 'global')

    copies = copy_producers(selection)
    for row in copies:
        if not row['kept']:
            violations.append(dict(row, check='copy_producer'))
    rendered, unused, missing_renders = render_references(selection, renders)
    for row in rendered:
        if row['satisfied_by'] is None:
            violations.append(dict(row, check='render_reference'))
    onboarder = onboarder_prerequisites(selection)
    for row in onboarder:
        if row['missing']:
            violations.append(dict(row, check='initializer'))
    for c in kept(selection):
        for edge in c.get('after', []):
            if edge['component'] not in kept_set:
                violations.append({'check': 'initializer', 'component': c['name'], 'needs': edge['component']})

    databases = database_references(selection, repo)
    created = created_databases()
    keep = set(kept_databases(selection))
    for db in sorted(set(keep) - set(created)):
        violations.append({'check': 'database', 'database': db, 'problem': 'kept but not created by postgres-init'})
    for db, users in databases.items():
        if db in created and db not in keep:
            violations.append({'check': 'database', 'database': db, 'users': users, 'problem': 'referenced by kept components but dropped'})
    database_report = {'created_by_reference': created, 'kept': sorted(keep), 'dropped': sorted(set(created) - keep),
                       'referenced': databases, 'referenced_not_created': sorted(set(databases) - set(created))}

    inbound = {}
    for row in refs + global_refs:
        if row['to']:
            inbound.setdefault(row['to'], set()).add(row['from'])
    return {
        'tag': TAG,
        'kept': sorted(kept_set),
        'excluded': sorted(excluded - kept_set),
        'edges': sorted({(r['from'], r['to']) for r in refs if r['to'] and r['to'] in kept_set and r['to'] != r['from']}),
        'inbound_callers': {name: sorted(callers) for name, callers in sorted(inbound.items()) if name in kept_set},
        'removal_candidates': {c['name']: {'note': c['removal_candidate'], 'callers': sorted(inbound.get(c['name'], set()) - {c['name']})}
                               for c in kept(selection) if c.get('removal_candidate')},
        'databases': database_report,
        'copies': copies,
        'stubs': [row for row in copies if row['stub']],
        'unused_copies': unused,
        'render_references': rendered,
        'onboarder_modules': onboarder,
        'accepted': accepted_rows,
        'violations': violations,
        'unknown_hosts': unknown,
        'missing_config_files': missing_files,
        'missing_renders': missing_renders,
        'url_reference_count': len(refs),
        'global_reference_count': len(global_refs),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=selection_profiles())
    parser.add_argument('--config-repo', type=Path, required=True, help='local mosip-config clone holding the pinned tag')
    parser.add_argument('--renders', type=Path, required=True, help='directory of locked renders (<layer>-<release>.locked.yaml)')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--enable-group', action='append', default=[], help='switch on an optional group for this check only')
    parser.add_argument('--disable-group', action='append', default=[], help='switch off an optional group for this check only')
    args = parser.parse_args()
    from profile_selection import dsf_releases
    result = closure(with_groups(with_groups(load(args.profile), args.enable_group), args.disable_group, enabled=False), args.config_repo, args.renders, dsf_releases())
    args.output.write_text(json.dumps(result, indent=1, default=list) + '\n')
    print(json.dumps({'violations': len(result['violations']), 'accepted': len(result['accepted']),
                      'unknown_hosts': result['unknown_hosts'], 'missing_renders': result['missing_renders'],
                      'missing_config_files': result['missing_config_files']}, indent=1))
    raise SystemExit(1 if result['violations'] else 0)


if __name__ == '__main__':
    main()
