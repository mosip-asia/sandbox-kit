#!/usr/bin/env python3
"""Generate the fixed ordered tiers of the profile MOSIP module from a profile selection.

Terraform `depends_on` takes only static whole-module references, and instances
of one `for_each` block cannot depend on each other. The module therefore has a
fixed number of tier blocks (each a `for_each` over this file's tier map) and a
Job gate block between each pair of tiers. This generator decides which release
goes in which tier and which initializer Jobs each gate checks:

  - a release starts in a later tier than everything it lists in `after`;
  - it never starts in an earlier tier than a kept release with a lower upstream
    priority (tiers only parallelise the upstream order, never reorder it);
  - a tier holds at most `max_services_per_tier` long-running services, so
    simultaneous JVM cold starts stay bounded on one node;
  - the gate after tier N checks every initializer Job in tier N that a later
    release waits for with `job_complete` (status.succeeded at least 1).

`--check` fails if the checked-in tiers.json differs from a fresh generation.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from profile_selection import KIT, group_states, kept_namespaces, module_components, profile_path, selection_profiles, tiers_path

SCHEMA_VERSION = 1


def assign(selection, priorities):
    components = module_components(selection)
    by_name = {c['name']: c for c in components}
    cap = selection['ordering']['max_services_per_tier']
    order = sorted(components, key=lambda c: (priorities[c['name']], c['name']))
    for c in components:
        for edge in c['after']:
            if edge['component'] in by_name and priorities[edge['component']] > priorities[c['name']]:
                raise ValueError('%s waits for %s, which upstream installs later' % (c['name'], edge['component']))
    tiers, services = {}, {}
    for c in order:
        tier = 1
        for edge in c['after']:
            if edge['component'] in tiers:
                tier = max(tier, tiers[edge['component']] + 1)
            elif edge['component'] in by_name:
                raise ValueError('ordering cycle or unordered edge at ' + c['name'])
        for other, assigned in tiers.items():
            if priorities[other] < priorities[c['name']]:
                tier = max(tier, assigned)
        if c['kind'] == 'service':
            while services.get(tier, 0) >= cap:
                tier += 1
            services[tier] = services.get(tier, 0) + 1
        tiers[c['name']] = tier
    return tiers


def copies(selection):
    namespaces = kept_namespaces(selection)
    config, shared = {}, {}
    for target, rows in sorted(selection['copies'].items()):
        if target not in namespaces:
            continue
        for row in rows:
            kind, source, name = row.split('/')
            key = '%s/%s/%s' % (kind, target, name)
            (config if target == 'config-server' else shared)[key] = {'kind': kind, 'name': name, 'source': source, 'target': target}
    return config, shared


def generate(selection, priorities, routing, selection_bytes):
    tiers = assign(selection, priorities)
    blocks = selection['ordering']['tier_blocks']
    if max(tiers.values()) > blocks:
        raise ValueError('selection needs %d tiers; the module declares %d tier blocks' % (max(tiers.values()), blocks))
    components = {c['name']: c for c in module_components(selection)}
    config, shared = copies(selection)
    # Shared copies run after tier 1: every module release that produces a shared copy source must be in
    # tier 1, and no tier-1 release may need a shared copy.
    producers = {selection['producers']['%s/%s/%s' % (row['kind'], row['source'], row['name'])] for row in shared.values()}
    for name in producers & set(components):
        if tiers[name] != 1:
            raise ValueError('%s produces a shared copy source but is in tier %d' % (name, tiers[name]))
    targets = {row['target'] for row in shared.values()}
    for name, tier in tiers.items():
        if tier == 1 and components[name]['namespace'] in targets:
            raise ValueError('%s is in tier 1 but its namespace receives shared copies' % name)
    gates = {'%02d' % n: {} for n in range(1, blocks)}
    for c in components.values():
        for edge in c['after']:
            if edge['wait'] != 'job_complete':
                continue
            job = components[edge['component']]
            if tiers[job['name']] >= tiers[c['name']]:
                raise ValueError('gate for %s does not precede %s' % (job['name'], c['name']))
            gates['%02d' % tiers[job['name']]][job['job']] = {'namespace': job['namespace'], 'release': job['name']}
    kept_ns = kept_namespaces(selection)
    keys = sorted(k for k, v in routing.items() if v['metadata']['namespace'] in kept_ns)
    return {
        'schema_version': SCHEMA_VERSION,
        'generated_by': 'scripts/implementation/profile_tiers.py',
        'profile': selection['profile'],
        'selection_sha256': hashlib.sha256(selection_bytes).hexdigest(),
        'tier_blocks': blocks,
        'tiers': {'%02d' % n: {name: {'namespace': components[name]['namespace'], 'kind': components[name]['kind'], 'priority': priorities[name]}
                               for name in sorted(n_ for n_, t in tiers.items() if t == n)} for n in range(1, blocks + 1)},
        'gates_after': gates,
        'namespaces': {name: {'istio_injection': row['istio_injection']} for name, row in sorted(kept_ns.items())},
        'copies': {'config': config, 'shared': shared},
        'routing_keys': keys,
    }


def render(plan):
    return json.dumps(plan, indent=2, sort_keys=True) + '\n'


def build(profile):
    """One tier plan per optional-group state (D1), by output path."""
    from build_mosip_inputs import selection as reference_selection
    raw = profile_path(profile, 'selection').read_bytes()
    priorities = {name: row['priority'] for name, row in reference_selection().items()}
    routing = json.loads((KIT / 'terraform/modules/mosip-applications/routing.json').read_text())
    plans = {}
    for state, selection in group_states(json.loads(raw)):
        plan = generate(selection, priorities, routing, raw)
        plan['optional_groups'] = state
        plans[tiers_path(profile, selection)] = render(plan)
    return plans


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=selection_profiles())
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    args = parser.parse_args()
    plans = build(args.profile)
    for output, text in plans.items():
        if args.write:
            output.write_text(text)
        elif args.check and (not output.exists() or output.read_text() != text):
            print('%s is stale; run profile_tiers.py --profile %s --write' % (output.name, args.profile), file=sys.stderr)
            raise SystemExit(1)
    for output, text in plans.items():
        plan = json.loads(text)
        print(output.name, json.dumps({tier: sorted(rows) for tier, rows in plan['tiers'].items() if rows}, indent=1))
        print(json.dumps({tier: sorted(rows) for tier, rows in plan['gates_after'].items() if rows}))


if __name__ == '__main__':
    main()
