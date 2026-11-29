"""Read-only, 30-minute workload convergence for the selected Main cluster."""
import json
from pathlib import Path

from reference_collectors import KubernetesCollector
from reference_release import ReleaseCollector
from reference_runtime import read_bound


def verify(review, commands):
    config = review.get('bootstrap', {})
    kube = config.get('kubernetes', {})
    contract = config.get('workload_contract')
    if set(kube.get('kubeconfigs', {})) != {'main'} or not isinstance(contract, dict):
        raise ValueError('Selected Main kubeconfig and complete workload contract required')
    bound = {(str(Path(row['path']).absolute()), row['sha256']) for row in review['bound_files']}
    records = [kube['kubectl'], kube['kubeconfigs']['main'], contract]
    if any((str(Path(record['path']).absolute()), record['sha256']) not in bound for record in records):
        raise ValueError('Selection verification inputs are absent from the saved-plan review')
    for record in records:
        read_bound(record['path'], record['sha256'], private=record is not kube['kubectl'])
    collector = KubernetesCollector(commands, kube['kubectl']['path'], kube['kubeconfigs'], main_only=True)
    release = ReleaseCollector(collector, contract['path'], contract['sha256'],
                               convergence_seconds=1800,
                               evidence_path=commands.work / 'profile-workload-status.json')
    report = json.loads(release.verify())
    output = commands.work / 'profile-workload-verification.json'
    output.write_text(json.dumps(report, indent=2) + '\n')
    output.chmod(0o600)
    different = [row for row in report['workloads']
                 if row.get('image_comparison', {}).get('controller_images_match_review') is False or
                 row.get('image_comparison', {}).get('pod_images', {}).get('status') == 'different']
    unavailable = sum(row.get('image_comparison', {}).get('pod_images', {}).get('status') == 'unavailable'
                      for row in report['workloads'])
    return {'workload_contract_verified': True, 'workloads': len(report['workloads']),
            'image_comparison': {'different_count': len(different), 'unavailable_count': unavailable,
                                 'different_workloads': [row['namespace'] + '/' + row['name'] for row in different]},
            'runtime_accepted': False}
