#!/usr/bin/env python3
"""Offline reference-input audit, not an effective Kit deployment render.

Raw manifests can include generated secrets and remain private. Only resource
counts, image locators, hashes and failure classifications enter evidence.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from collect_upstream_charts import INFRA, yaml
from build_kit_values import compile_inputs, validate_configuration


def documents(data):
    try:
        import yaml as pyyaml
        return [doc for doc in pyyaml.safe_load_all(data) if doc is not None]
    except ModuleNotFoundError:
        pass
    # Psych 3 requires a Stream wrapper when serializing an individual AST document.
    ruby = "require 'yaml'; require 'json'; require 'date'; d=Psych.parse_stream(STDIN.read).children.map {|n| s=Psych::Nodes::Stream.new; s.children << n; YAML.safe_load(s.to_yaml, permitted_classes: [Date, Time, Symbol], aliases: true)}; puts JSON.generate(d.compact)"
    return json.loads(subprocess.check_output(['ruby', '-e', ruby], input=data, stderr=subprocess.PIPE))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'cache', 'infra', 'helm', 'private-output', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--kit-configuration', type=Path, help='Compile explicit Kit inputs; group acceptance remains separate')
    a = p.parse_args()
    lock = json.loads(a.lock.read_text())
    kit_config = json.loads(a.kit_configuration.read_bytes()) if a.kit_configuration else None
    if kit_config:
        validate_configuration(kit_config)
    assert lock['sources']['infra_demo'] == INFRA
    a.private_output.mkdir(parents=True, exist_ok=True, mode=0o700)
    kubeconfig = a.private_output / 'offline-kubeconfig'
    kubeconfig.write_text('apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n')
    kubeconfig.chmod(0o600)
    sha = lambda b: hashlib.sha256(b).hexdigest()
    apps = {}
    sources = []
    for layer in ['prereq', 'external', 'mosip']:
        path = f'Helmsman/dsf/mosip-platform-java21/{layer}-dsf.yaml'
        data = subprocess.check_output(['git', '-C', str(a.infra), 'show', f'{INFRA}:{path}'])
        apps[layer] = yaml(data)['apps']
        sources.append({'path': path, 'revision': INFRA, 'sha256': sha(data)})
    jobs = [(chart, use) for chart in lock['charts'] for use in chart['uses']]

    def render(job):
        chart, use = job
        result = {'layer': use['layer'], 'release': use['release'], 'chart': chart['chart'], 'version': chart['version']}
        if chart['status'] != 'package_verified':
            return dict(result, status='blocked', reason='Exact chart package unresolved')
        reference = apps[use['layer']][use['release']]
        package = a.cache / chart['cache_filename']
        assert sha(package.read_bytes()) == chart['sha256']
        args = [str(a.helm.resolve()), 'template', use['release'], str(package.resolve()),
                '--namespace', str(reference.get('namespace', use['layer'])), '--kube-version', '1.28.9']
        values_file = reference.get('valuesFile')
        source_values = {}
        if values_file:
            path = values_file.replace('$WORKDIR/', 'Helmsman/')
            data = subprocess.check_output(['git', '-C', str(a.infra), 'show', f'{INFRA}:{path}'])
            source_values = yaml(data)
            private_values = a.private_output / (use['layer'] + '-' + use['release'] + '-source-values.yaml')
            private_values.write_bytes(data)
            private_values.chmod(0o600)
            args.extend(['--values', str(private_values.resolve())])
            result['source_values'] = {'revision': INFRA, 'path': path, 'sha256': sha(data)}
        unresolved = []
        overrides = dict(reference.get('set') or {})
        if kit_config:
            values, overrides, changes = compile_inputs(kit_config, use['release'], source_values, overrides, package, lock)
            compiled = a.private_output / (use['layer'] + '-' + use['release'] + '-kit-values.json')
            compiled.write_text(json.dumps(values, indent=2) + '\n')
            compiled.chmod(0o600)
            args.extend(['--values', str(compiled.resolve())])
            result['kit_values_sha256'] = sha(compiled.read_bytes())
            result['kit_changes'] = changes
        if use['release'] == 'kafka-ui' and lock.get('approved_corrections', {}).get('kafka-ui'):
            prefix = lock['approved_corrections']['kafka-ui']['remove_set_key_prefix']
            overrides = {k: v for k, v in overrides.items() if not k.startswith(prefix)}
            result['approved_correction_applied'] = 'kafka-ui chart/absent-connector correction'
        for key, value in sorted(overrides.items()):
            if isinstance(value, str) and re.search(r'\$\{?[A-Za-z_]', value):
                unresolved.append(key)
            if isinstance(value, bool):
                args.extend(['--set', key + '=' + str(value).lower()])
            elif isinstance(value, (int, float)):
                args.extend(['--set', key + '=' + str(value)])
            else:
                # Helmsman's `set` maps to Helm --set, including type inference
                # for source strings such as "true" and "1".
                args.extend(['--set', key + '=' + str(value).replace(',', r'\,')])
        env = dict(os.environ, KUBECONFIG=str(kubeconfig.resolve()))
        r = subprocess.run(args, env=env, capture_output=True, timeout=40)
        private_log = a.private_output / (use['layer'] + '-' + use['release'] + '.stderr')
        private_log.write_bytes(r.stderr)
        private_log.chmod(0o600)
        result.update(exit_code=r.returncode, unresolved_reference_variable_keys=unresolved,
                      private_stderr_path=str(private_log.resolve()), stderr_sha256=sha(r.stderr))
        if r.returncode:
            # Error text can contain source/rendered values, so publish only its hash/path.
            return dict(result, status='render_failed', reason='Inspect protected Helm stderr; no manifest accepted')
        raw = a.private_output / (use['layer'] + '-' + use['release'] + '.yaml')
        raw.write_bytes(r.stdout)
        raw.chmod(0o600)
        images = set()
        violations = []

        def walk(value, path=''):
            if isinstance(value, dict):
                for key, item in value.items():
                    child = path + '/' + str(key)
                    if key in ['containers', 'initContainers', 'ephemeralContainers'] and isinstance(item, list):
                        images.update(c['image'] for c in item if isinstance(c, dict) and isinstance(c.get('image'), str))
                    if not (kit_config or {}).get('capabilities', {}).get('esignet', {}).get('enabled', False) and 'esignet' in str(key).lower() and (item is True or isinstance(item, str) and item.lower() in ['yes', 'true']):
                        violations.append(child)
                    walk(item, child)
            elif isinstance(value, list):
                for i, item in enumerate(value):
                    walk(item, path + '/' + str(i))
        try:
            docs = documents(r.stdout)
            for doc in docs:
                if not isinstance(doc, dict):
                    continue
                walk(doc)
                meta = doc.get('metadata') or {}
                if doc.get('kind') in ['Deployment', 'StatefulSet', 'Job', 'CronJob'] and 'esignet' in (str(meta.get('name', '')) + str(meta.get('namespace', ''))).lower():
                    violations.append('esignet workload resource')
            result.update(status='kit_input_rendered_only' if kit_config else 'reference_rendered_only', resource_counts=dict(Counter(d.get('kind', 'unknown') for d in docs if isinstance(d, dict))),
                          images=sorted(images), esignet_enabled_key_paths=violations,
                          private_manifest_path=str(raw.resolve()), manifest_sha256=sha(r.stdout))
        except Exception:
            result.update(status='manifest_parse_failed', reason='Protected manifest retained; safe YAML conversion failed')
        return result

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(render, jobs))
    report = {'purpose': 'Kit input compilation audit; runtime source commands, configuration overlay and complete group verification remain required' if kit_config else 'Reference-input audit with explicit approved Kafka UI correction; not complete Kit effective values/source/eSignet enforcement',
              'sources': sources, 'results': results, 'all_deployment_groups_ready': False,
              'rendered_releases': sum(r['status'] in ['reference_rendered_only', 'kit_input_rendered_only'] for r in results),
              'kit_configuration_sha256': sha(a.kit_configuration.read_bytes()) if kit_config else None,
              'offline_fixture': kit_config['offline_fixture'] if kit_config else None,
              'value_compiler_sha256': sha(Path(__file__).with_name('build_kit_values.py').read_bytes()),
              'raw_manifest_retention': 'private, mode 600; may contain generated/source secrets',
              'renderer_sha256': sha(Path(__file__).read_bytes())}
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'statuses': dict(Counter(r['status'] for r in results)),
                      'unique_rendered_images': len({i for r in results for i in r.get('images', [])}),
                      'all_deployment_groups_ready': False}))


if __name__ == '__main__':
    main()
