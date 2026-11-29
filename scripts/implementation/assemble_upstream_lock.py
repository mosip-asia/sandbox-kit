#!/usr/bin/env python3
"""Join checked observations into a draft lock without authorizing deployment."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def close_observations(lock, args, fingerprints):
    """Close verified observations, declaring future owners without enabling them."""
    sha = lambda raw: hashlib.sha256(raw).hexdigest()
    replay = json.loads(args.os_replay_review.read_bytes())
    consumption = json.loads(args.consumption_review.read_bytes())
    scope = json.loads(args.scope.read_bytes())
    assert sha(args.scope.read_bytes()) == lock['scope_sha256']
    assert (replay['status'] == 'verified_frozen_os_replay'
            and replay['packages'] == lock['os_package_observation']['package_count'])
    assert replay['lock_sha256'] == lock['os_package_observation']['metadata_sha256']
    assert consumption['releases'] == consumption['releases_passing_manifest_subset'] == 89
    assert all(row['pass'] for row in consumption['assertions'] + consumption['fixtures'])
    assert not consumption['error_reasons'] and consumption['deployment_groups_enabled'] == []
    assert consumption['inputs']['lock'] == fingerprints['lock']
    for name in ['os_replay_review', 'consumption_review', 'scope']:
        fingerprints[name] = sha(getattr(args, name).read_bytes())
    lock['os_package_observation'].update(payloads_retained=True, fixed_version_resolution_replayed=True,
                                          replay_review_sha256=fingerprints['os_replay_review'])
    # Dependencies only: the Kit's own bootstrap code is not recorded in the lock (no group_consumers).
    artifacts = {group: {} for group in lock['deployment_groups']}
    for group in ['prereq', 'external', 'mosip']:
        dsf = f'Helmsman/dsf/mosip-platform-java21/{group}-dsf.yaml'
        paths = {dsf}
        for hook in scope['profiles']['rdi-reference']['bootstrap_events']:
            if hook['layer'] == group:
                paths.update(hook['script_paths'])
        for path in paths:
            raw = subprocess.check_output(['git', '-C', str(args.infra), 'show', lock['sources']['infra_demo'] + ':' + path])
            artifacts[group]['infra:' + path] = sha(raw)
    for item in lock['foundation_artifacts']:
        if item.get('platform', 'linux-amd64') != 'linux-amd64':
            continue
        if item['type'] in ['tool', 'chart', 'installer_source', 'release_manifest']:
            artifacts['foundation'][item.get('name', 'rke2') + ':' + item['type']] = item['sha256']
        if item['type'] == 'release_manifest' and item.get('name') == 'rke2':
            for payload in item['payloads']:
                if payload['filename'] in ['rke2.linux-amd64.tar.gz', 'rke2-images.linux-amd64.tar.zst']:
                    artifacts['foundation'][payload['filename']] = payload['sha256']
    os_lock = json.loads(args.os_package_lock.read_bytes())
    artifacts['foundation']['os-package-lock.json'] = sha(args.os_package_lock.read_bytes())
    for package in os_lock['packages']:
        artifacts['foundation']['deb:' + package['package']] = package['sha256']
    artifacts['acceptance']['scope-component-map.json'] = lock['scope_sha256']
    lock['group_artifacts'] = artifacts
    lock['effective_input_verification'] = {'review_sha256': fingerprints['consumption_review'],
                                           'releases': 89, 'containers_pinned': consumption['containers_pinned'],
                                           'offline_fixture': consumption['offline_fixture'], 'deployment_accepted': False}
    lock['remaining'] = ['Materialize a non-fixture environment bundle and implement its declared bootstrap owners before applying that group; foundation adapters at 2.6, application bootstrap at 2.8, acceptance at step 3']
    lock['status'] = 'upstream_inputs_locked_deployment_groups_gated'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['lock', 'sources', 'foundation', 'foundation-images', 'renders', 'images', 'candidate-images', 'corrections', 'output', 'evidence']:
        p.add_argument('--' + name, type=Path, required=True)
    for name in ['os-package-lock', 'os-review', 'os-inputs']:
        p.add_argument('--' + name, type=Path)
    for name in ['os-replay-review', 'consumption-review', 'scope', 'infra']:
        p.add_argument('--' + name, type=Path)
    a = p.parse_args()
    closure_inputs = [a.os_replay_review, a.consumption_review, a.scope, a.infra]
    if any(closure_inputs) and not all(closure_inputs):
        p.error('Final observations require OS replay, consumption review, frozen scope and pinned Infra repository')
    if any([a.os_package_lock, a.os_review, a.os_inputs]) and not all([a.os_package_lock, a.os_review, a.os_inputs]):
        p.error('OS observation requires its package lock, review and exact input together')
    values = {}
    fingerprints = {}
    for name in ['lock', 'sources', 'foundation', 'foundation_images', 'renders', 'images', 'candidate_images', 'corrections']:
        raw = getattr(a, name).read_bytes()
        values[name] = json.loads(raw)
        fingerprints[name] = hashlib.sha256(raw).hexdigest()
    lock = values['lock']
    assert lock['corrections_sha256'] == fingerprints['corrections']
    assert lock['approved_corrections'] == values['corrections']
    assert values['sources']['db_repo_mapping_from_chart_sha256'] == next(c['sha256'] for c in lock['charts'] if c['chart'] == 'postgres-init')
    assert all(s['status'] == 'resolved' for s in values['sources']['sources'])
    assert all(r['status'] == 'reference_rendered_only' for r in values['renders']['results'])
    references = {i for r in values['renders']['results'] for i in r['images']}
    observed = {i['image']: i for source in ['images', 'candidate_images'] for i in values[source]['images']}
    assert references <= set(observed), 'A corrected render added an unresolved image'
    assert all(observed[i]['status'] == 'manifest_resolved' for i in references)
    assert all(i['status'] == 'manifest_resolved' for i in values['foundation_images']['images'])
    lock['resolved_config_data_sources'] = values['sources']['sources']
    lock['transitive_infra_override'] = values['sources']['outer_infra_transitive_override']
    lock['reference_image_manifests'] = [observed[i] for i in sorted(references)]
    lock['foundation_artifacts'] = [{k: v for k, v in artifact.items() if k != 'local_tool_path'}
                                    for artifact in values['foundation']['artifacts']]
    lock['foundation_vendor_image_manifests'] = values['foundation_images']['images']
    lock['reference_render_summary'] = [{k: r[k] for k in ['layer', 'release', 'version', 'manifest_sha256', 'images', 'resource_counts', 'unresolved_reference_variable_keys']}
                                        for r in values['renders']['results']]
    lock['observation_hashes'] = fingerprints
    lock['status'] = 'incomplete'
    lock['remaining'] = [
        'Run and review isolated Linux OS package closure collection; workflow not yet published/run',
        'Verify selected RKE2/CNI installer consumption on Linux; optional image archive bytes were not downloaded',
        'Implement immutable config/schema/data checkout injection and verify transitive setup sources',
        'Render actual Kit wrapper values, eSignet exclusions, routes, storage retention and resource controls',
        'Verify complete dependency closure for each deployment group before applying it']
    if a.os_package_lock:
        os_bytes = a.os_package_lock.read_bytes()
        os_lock = json.loads(os_bytes)
        os_review = json.loads(a.os_review.read_bytes())
        os_inputs = a.os_inputs.read_bytes()
        assert os_review['status'] == 'reviewed_linux_candidate'
        assert os_review['os_package_lock_sha256'] == hashlib.sha256(os_bytes).hexdigest()
        assert os_lock['inputs_sha256'] == os_review['inputs_sha256'] == hashlib.sha256(os_inputs).hexdigest()
        assert os_lock['packages_installed'] is False and os_lock['aws_actions'] is False
        assert os_review['packages'] == len(os_lock['packages'])
        assert set(json.loads(os_inputs)['packages']) <= {row['package'] for row in os_lock['packages']}
        fingerprints.update(os_package_lock=hashlib.sha256(os_bytes).hexdigest(),
                            os_review=hashlib.sha256(a.os_review.read_bytes()).hexdigest(),
                            os_inputs=hashlib.sha256(os_inputs).hexdigest())
        lock['os_package_observation'] = {
            'status': 'reviewed_candidate_not_foundation_accepted',
            'metadata_sha256': hashlib.sha256(os_bytes).hexdigest(),
            'input_sha256': hashlib.sha256(os_inputs).hexdigest(),
            'review_sha256': hashlib.sha256(a.os_review.read_bytes()).hexdigest(),
            'artifact_zip_sha256': os_review['artifact_sha256'],
            'package_count': len(os_lock['packages']),
            'requested_roots': json.loads(os_inputs)['packages'],
            'payloads_retained': False, 'fixed_version_installation_replayed': False,
            'complete_foundation_lock': False,
        }
        lock['remaining'][0] = 'Reviewed OS package candidate collected; verify fixed-version replay and remaining bootstrap/tool consumers before foundation readiness'
    if all(closure_inputs):
        close_observations(lock, a, fingerprints)
    for group in lock['deployment_groups'].values():
        group.update(ready=False, unresolved=lock['remaining'])
    for chart in lock['charts']:
        chart['unresolved'] = ['Environment-specific group bundle and implemented bootstrap ownership required before deployment'] if all(closure_inputs) else ['Kit effective values and immutable source injection not verified; deployment group remains blocked']
    a.output.write_text(json.dumps(lock, indent=2, sort_keys=True) + '\n')
    report = {'input_sha256': fingerprints, 'output_sha256': hashlib.sha256(a.output.read_bytes()).hexdigest(),
              'verified_packages': sum(c['status'] == 'package_verified' for c in lock['charts']),
              'resolved_config_data_sources': len(lock['resolved_config_data_sources']),
              'reference_rendered_releases': len(lock['reference_render_summary']),
              'reference_images_resolved': len(lock['reference_image_manifests']),
              'foundation_vendor_images_resolved': len(lock['foundation_vendor_image_manifests']),
              'status': lock['status'], 'upstream_observations_complete': all(closure_inputs),
              'deployment_group_accepted': False, 'deployment_available': False,
              'remaining': lock['remaining'],
              'assembler_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    a.evidence.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ['verified_packages', 'resolved_config_data_sources',
                                           'reference_rendered_releases', 'reference_images_resolved', 'foundation_vendor_images_resolved', 'upstream_observations_complete']}))


if __name__ == '__main__':
    main()
