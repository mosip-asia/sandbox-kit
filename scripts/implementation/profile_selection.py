#!/usr/bin/env python3
"""Load and check a selection profile (for example hackathon) from the profile registry.

terraform/profiles/profiles.json lists every Kit profile. A "selection" profile
keeps its files in terraform/profiles/<directory>/:
  selection.json        releases, namespaces, copies, initializers and ordering edges (hand-written)
  sizes.json            size tiers and their resource policy (hand-written)
  sizes.resolved.json   per-size workload values derived from the resource ledger (generated)
  tiers.json            ordered tiers for the profile module (generated)
The reference profile (rdi-reference) keeps its existing modules and is not a
selection profile. This module only reads files; it never deploys and never
relaxes a profile's deployment gate.

Environment-specific values (environment id, domain, account, bucket, region)
never belong in profile data; they come from the Kit configuration. The check
rejects such literals so the later fork-configuration refactor stays simple.
"""
import argparse
import json
import re
from pathlib import Path

KIT = Path(__file__).resolve().parents[2]
PROFILES = KIT / 'terraform/profiles'
REGISTRY = PROFILES / 'profiles.json'
MODULE = 'terraform/modules/mosip-applications-profile'
REFERENCE_MODULE = 'terraform/modules/mosip-applications/main.tf'
MODULE_OWNER = 'mosip-applications-profile'
FILES = {'selection': 'selection.json', 'sizes': 'sizes.json', 'resolved': 'sizes.resolved.json', 'tiers': 'tiers.json'}

# Literals that must come from configuration, never from profile data.
FORBIDDEN_LITERALS = [
    (re.compile(r'(?<![0-9])[0-9]{12}(?![0-9])'), 'AWS account id'),
    (re.compile(r'tfstate|s3://|arn:aws'), 'state bucket or AWS resource name'),
    (re.compile(r'ap-south-1|us-east-1'), 'AWS region'),
]

TOP_LEVEL = {'schema_version', 'profile', 'status', 'sources', 'decisions', 'plan_changes', 'ordering', 'phases', 'namespaces',
             'external_namespaces', 'components', 'optional_groups', 'copies', 'producers', 'stubs',
             'onboarder_modules', 'databases', 'stub_values', 'external_values', 'config_overrides', 'accepted_references', 'excluded'}
LAYERS = {'external', 'mosip', 'esignet'}
KINDS = {'service', 'initializer', 'retained_secret', 'host_service', 'objects', 'routing'}
WAITS = {'ready', 'job_complete'}
DECISIONS = {'D%d' % n for n in range(1, 10)}
OBJECT = re.compile(r'^(ConfigMap|Secret)/([a-z0-9-]+)/([a-z0-9-]+)$')
NAME = re.compile(r'^[a-z0-9][a-z0-9-]{0,62}$')


def registry():
    return json.loads(REGISTRY.read_text())


def selection_profiles():
    """Names of the registered profiles that are driven by a selection file."""
    return sorted(name for name, row in registry()['profiles'].items() if row['kind'] == 'selection')


def profile_path(profile, key):
    row = registry()['profiles'].get(profile)
    if row is None or row['kind'] != 'selection':
        raise ValueError('Unknown selection profile: %s' % profile)
    return PROFILES / row['directory'] / FILES[key]


def load(profile):
    selection = json.loads(profile_path(profile, 'selection').read_text())
    if selection.get('profile') != profile:
        raise ValueError('Selection file belongs to another profile')
    return selection


def with_groups(selection, names, enabled=True):
    """A copy of the selection with the named optional groups switched on (or off), for evaluating a variant."""
    import copy
    unknown = set(names) - set(selection['optional_groups'])
    if unknown:
        raise ValueError('Unknown optional groups: %s' % sorted(unknown))
    result = copy.deepcopy(selection)
    for name in names:
        result['optional_groups'][name]['enabled'] = enabled
    return result


def all_groups(selection):
    """The selection with every optional group on: the superset any environment can deploy."""
    return with_groups(selection, list(selection['optional_groups']))


def for_environment(environment, selection=None):
    """The selection with each optional group set as the environment declares it (D1); undeclared groups keep their default."""
    import copy
    selection = copy.deepcopy(selection or load(environment['profile']))
    states = environment.get('optional_groups', {})
    unknown = set(states) - set(selection['optional_groups'])
    if unknown:
        raise ValueError('Unknown optional groups for %s: %s' % (environment['profile'], sorted(unknown)))
    for name, enabled in states.items():
        selection['optional_groups'][name]['enabled'] = enabled
    unmet = unmet_requirements(selection)
    if unmet:
        raise ValueError('Optional groups need others: %s' % '; '.join('%s needs %s' % (g, ', '.join(r)) for g, r in sorted(unmet.items())))
    return selection


def unmet_requirements(selection):
    """{group: [required groups that are off]} for every enabled group that declares `requires`."""
    groups = selection['optional_groups']
    on = enabled_groups(selection)
    return {name: sorted(set(group.get('requires', [])) - on) for name, group in groups.items()
            if group['enabled'] is True and set(group.get('requires', [])) - on}


def kept_databases(selection):
    """The databases postgres-init creates: the always-kept list plus those of every enabled group."""
    databases = selection['databases']
    extra = [d for group, names in databases.get('group_keep', {}).items() if group in enabled_groups(selection) for d in names]
    return sorted(set(databases['keep']) | set(extra))


def enabled_groups(selection):
    return {name for name, group in selection['optional_groups'].items() if group['enabled'] is True}


def group_states(selection):
    """Every optional-group state as (label, selection): 'none', then each combination joined by '+'."""
    import itertools
    names = sorted(selection['optional_groups'])
    for count in range(len(names) + 1):
        for chosen in itertools.combinations(names, count):
            state = with_groups(with_groups(selection, names, enabled=False), chosen)
            if unmet_requirements(state):
                continue                      # a state whose group needs another that is off is not deployable and gets no plan
            yield ('+'.join(chosen) or 'none'), state


def tiers_path(profile, selection):
    """The generated tier plan for this selection's optional-group state: tiers.json when no group
    is on, tiers.<groups>.json otherwise."""
    state = '+'.join(sorted(enabled_groups(selection)))
    path = profile_path(profile, 'tiers')
    return path if not state else path.with_name('tiers.%s.json' % state)


def kept(selection, layer=None):
    """Components that are deployed: every component outside a disabled optional group."""
    groups = enabled_groups(selection)
    return [c for c in selection['components']
            if (c.get('group') is None or c['group'] in groups) and (layer is None or c['layer'] == layer)]


def kept_names(selection, layer=None):
    return {c['name'] for c in kept(selection, layer)}


def module_components(selection):
    """Kept components owned by the profile MOSIP module that are Helm releases."""
    return [c for c in kept(selection, 'mosip') if c['owner'] == MODULE_OWNER and c['kind'] in ('service', 'initializer')]


def kept_namespaces(selection):
    groups = enabled_groups(selection)
    return {name: row for name, row in selection['namespaces'].items() if row.get('group') is None or row['group'] in groups}


def reference_copies(source=None):
    """Every copy row the reference module declares, as Kind/source/name strings per target namespace."""
    text = Path(source or KIT / REFERENCE_MODULE).read_text()
    rows = {}
    for match in re.finditer(r'module "(\w+)" \{\n  source\s+= "\.\./mosip-copy"\n.*?copies = jsondecode\(<<-JSON\n(.*?)\nJSON', text, re.S):
        for row in json.loads(match.group(2)).values():
            rows.setdefault(row['target'], set()).add('%s/%s/%s' % (row['kind'], row['source'], row['name']))
    return rows


def dsf_releases():
    """Enabled pinned Infra MOSIP releases with their upstream priorities (digest-checked sources)."""
    from build_mosip_inputs import selection as reference_selection
    return {name: row for name, row in reference_selection().items()}


def check(selection, dsf=None, copies=None, raw=None, config=None):
    """Return a list of problems; empty means the selection is well formed."""
    problems = []

    def bad(message):
        problems.append(message)

    if set(selection) != TOP_LEVEL:
        bad('top-level keys differ: missing %s, unexpected %s' % (sorted(TOP_LEVEL - set(selection)), sorted(set(selection) - TOP_LEVEL)))
        return problems
    if selection['schema_version'] != 1 or selection['profile'] not in selection_profiles():
        bad('schema_version must be 1 and profile must be a registered selection profile')
    for change in selection['plan_changes']:
        if not all(isinstance(change.get(k), str) and change[k] for k in ('date', 'change', 'why')) or not change.get('evidence'):
            bad('every plan change needs a date, a change, a reason and evidence')
    if set(selection['decisions']) != DECISIONS:
        bad('decisions must list exactly D1 to D9')
    ordering = selection['ordering']
    if not (isinstance(ordering.get('max_services_per_tier'), int) and ordering['max_services_per_tier'] >= 1
            and isinstance(ordering.get('tier_blocks'), int) and 1 <= ordering['tier_blocks'] <= 20):
        bad('ordering needs a positive max_services_per_tier and 1 to 20 tier_blocks')

    names = [c.get('name') for c in selection['components']]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    if duplicates:
        bad('duplicate components: %s' % duplicates)
    by_name = {c['name']: c for c in selection['components'] if 'name' in c}
    phases = {p['name'] for p in selection['phases']}
    namespaces = set(selection['namespaces']) | set(selection['external_namespaces'])
    groups = selection['optional_groups']
    for c in selection['components']:
        label = c.get('name', '?')
        if not NAME.match(str(c.get('name', ''))):
            bad('%s: invalid name' % label)
        if c.get('layer') not in LAYERS or c.get('kind') not in KINDS:
            bad('%s: unknown layer or kind' % label)
        if c.get('namespace') is not None and c['namespace'] not in namespaces:
            bad('%s: namespace %s is not declared' % (label, c['namespace']))
        if c.get('group') is not None and (c['group'] not in groups or label not in groups[c['group']]['components']):
            bad('%s: group %s does not list it' % (label, c['group']))
        if c.get('phase') is not None and c['phase'] not in phases:
            bad('%s: unknown phase %s' % (label, c['phase']))
        if c['layer'] == 'mosip' and c.get('owner') == MODULE_OWNER and c['kind'] in ('service', 'initializer'):
            if c.get('namespace') is None:
                bad('%s: module releases need a namespace' % label)
            if not isinstance(c.get('after'), list) or not isinstance(c.get('config_names'), list):
                bad('%s: module releases need after and config_names lists' % label)
            if c['kind'] == 'initializer' and not NAME.match(str(c.get('job', ''))):
                bad('%s: initializers need the Job name they create' % label)
        for edge in c.get('after', []):
            target = by_name.get(edge.get('component'))
            if target is None:
                bad('%s: after names unknown component %s' % (label, edge.get('component')))
                continue
            if edge.get('wait') not in WAITS or not edge.get('why'):
                bad('%s: edge to %s needs wait ready or job_complete and a why' % (label, target['name']))
            if edge.get('wait') == 'job_complete' and target.get('kind') != 'initializer':
                bad('%s: job_complete edge to %s, which is not an initializer' % (label, target['name']))
            if target.get('group') is not None and target['group'] != c.get('group'):
                bad('%s: depends on optional component %s outside its group' % (label, target['name']))
        for pre in c.get('precondition_phases', []):
            if pre.get('phase') not in phases:
                bad('%s: unknown precondition phase' % label)

    for group, row in groups.items():
        if type(row.get('enabled')) is not bool or row.get('decision') not in DECISIONS:
            bad('optional group %s needs a boolean enabled and a decision' % group)
        for member in row.get('components', []):
            if by_name.get(member, {}).get('group') != group:
                bad('optional group %s lists %s, which does not carry the group' % (group, member))
        required = row.get('requires', [])
        if not isinstance(required, list) or group in required or any(r not in groups for r in required):
            bad('optional group %s requires unknown groups or itself' % group)

    # Copies: targets are module namespaces; rows are a subset of the reference module; sources have producers.
    reference = copies if copies is not None else reference_copies()
    for target, rows in selection['copies'].items():
        if target not in selection['namespaces']:
            bad('copy target %s is not a module namespace' % target)
        for row in rows:
            if not OBJECT.match(row):
                bad('copy %s in %s is malformed' % (row, target))
            elif row not in reference.get(target, set()):
                bad('copy %s into %s is not a reference module copy' % (row, target))
            elif row not in selection['producers']:
                bad('copy source %s has no declared producer' % row)
    for obj, producer in selection['producers'].items():
        if not OBJECT.match(obj):
            bad('producer key %s is malformed' % obj)
        if producer not in by_name and producer not in ('platform', 'external', 'stub'):
            bad('producer %s for %s is not a component' % (producer, obj))
    stubbed = {row['object'] for row in selection['stubs']}
    if stubbed != {obj for obj, producer in selection['producers'].items() if producer == 'stub'}:
        bad('stubs and stub producers differ')

    stub_objects = {row['object'] for row in selection['stubs']}
    if set(selection['stub_values']) != stub_objects or any(not isinstance(v, dict) or not v or any(not isinstance(x, str) or not x for x in v.values())
                                                            for v in selection['stub_values'].values()):
        bad('every stub needs non-empty text values for the keys its consumers read')
    databases = selection['databases']
    for group, names in databases.get('group_keep', {}).items():
        if group not in groups or not isinstance(names, list) or not all(re.fullmatch(r'mosip_[a-z]+', d) for d in names) or set(names) & set(databases.get('keep', [])):
            bad('databases.group_keep needs a known group and mosip_* names that are not always kept')
    if not isinstance(databases.get('keep'), list) or not databases['keep'] or not all(re.fullmatch(r'mosip_[a-z]+', d) for d in databases['keep']) or not databases.get('why'):
        bad('databases needs a keep list of mosip_* names and a reason')
    modules = selection['onboarder_modules']
    if modules.get('ida') is not True or any(type(v) is not bool for v in modules.values()):
        bad('onboarder ida module must be on and every module explicitly boolean')

    # Every pinned Infra release is either selected for the module or excluded with a reason.
    if dsf is not None:
        selected = {c['name'] for c in selection['components'] if c['layer'] == 'mosip'}
        excluded = set(selection['excluded'])
        mosip_dsf = set(dsf)
        for name in sorted(mosip_dsf - selected - excluded):
            bad('pinned release %s is neither selected nor excluded' % name)
        for name in sorted(selected & excluded):
            bad('release %s is both selected and excluded' % name)
        for name in sorted(selected - mosip_dsf):
            bad('selected MOSIP release %s is not in the pinned Infra selection' % name)
        for name, reason in selection['excluded'].items():
            if not isinstance(reason, str) or not reason:
                bad('excluded %s needs a reason' % name)
        for c in module_components(selection):
            ns = dsf.get(c['name'], {}).get('namespace')
            if ns is not None and ns != c['namespace']:
                bad('%s: namespace %s differs from pinned %s' % (c['name'], c['namespace'], ns))

    text = raw if raw is not None else json.dumps(selection)
    # Fork-specific names belong in the single config, not in profile data.
    try:
        config = config if config is not None else json.loads((KIT / 'sandbox-kit.config.json').read_text())
        if (not isinstance(config, dict) or not isinstance(config.get('environments'), dict) or
                not config['environments'] or not isinstance(config.get('dns'), dict) or not isinstance(config.get('aws'), dict)):
            raise ValueError('invalid configuration')
        environments = config['environments']
        if (not all(isinstance(env, dict) for env in environments.values()) or
                not isinstance(config['aws'].get('region'), str) or not config['aws']['region']):
            raise ValueError('invalid configuration')
        suffixes = [config['dns'].get('dns_suffix', '')]
        suffixes += [env['dns_suffix'] for env in environments.values() if 'dns_suffix' in env]
        if any(not isinstance(suffix, str) for suffix in suffixes) or not any(suffixes):
            raise ValueError('invalid configuration')
        if any('dns_suffix' in env and not env['dns_suffix'] for env in environments.values()):
            raise ValueError('invalid configuration')
        values = [(name, 'environment id') for name in environments]
        values.extend((suffix, 'domain') for suffix in suffixes)
        values.append((config['aws']['region'], 'AWS region'))
        configured = []
        for value, kind in values:
            if isinstance(value, str) and value:
                escaped = re.escape(value)
                expression = (r'(?<![a-zA-Z0-9_-])' + escaped + r'(?![a-zA-Z0-9_-])') if kind == 'environment id' else escaped
                configured.append((re.compile(expression), kind))
    except (OSError, ValueError, TypeError):
        bad('registered configuration is unavailable or invalid')
        configured = []
    for pattern, kind in FORBIDDEN_LITERALS + configured:
        hit = pattern.search(text)
        if hit:
            bad('selection holds a %s literal (%s); take it from configuration' % (kind, hit.group(0)))
    return problems


def summary(selection):
    kept_all = kept(selection)
    return {
        'profile': selection['profile'],
        'kept_components': len(kept_all),
        'module_releases': sorted(c['name'] for c in module_components(selection)),
        'module_namespaces': sorted(kept_namespaces(selection)),
        'esignet_components': sorted(kept_names(selection, 'esignet')),
        'external_components': sorted(kept_names(selection, 'external')),
        'optional_groups': {k: v['enabled'] for k, v in selection['optional_groups'].items()},
        'excluded': len(selection['excluded']),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=selection_profiles())
    parser.add_argument('--offline', action='store_true', help='skip the pinned Infra comparison (needs no upstream sources)')
    args = parser.parse_args()
    raw = profile_path(args.profile, 'selection').read_text()
    selection = json.loads(raw)
    problems = check(selection, None if args.offline else dsf_releases(), raw=raw)
    print(json.dumps({'problems': problems, 'summary': summary(selection) if not problems else None}, indent=2))
    raise SystemExit(1 if problems else 0)


if __name__ == '__main__':
    main()
