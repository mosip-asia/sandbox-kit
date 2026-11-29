#!/usr/bin/env python3
"""Native Rancher 2.8.3 controller values, with explicit image digests.

Rancher owns these generated releases and its chart-owned rancher-config. Kit
supplies locked controller values through the chart post-renderer. Fleet's downstream helper propagation still
requires verification before the generated dependency gate can be opened.
"""
from build_prerequisite_inputs import image


def chart_image(lock, name):
    locator = image(lock, name)
    repository, digest = locator.rsplit('@', 1)
    # These charts concatenate repository + ':' + tag. Docker accepts tag@digest.
    return {'repository': repository, 'tag': name.rsplit(':', 1)[1] + '@' + digest}


def compile_system_inputs(lock):
    fleet = {'image': chart_image(lock, 'rancher/fleet:v0.9.2'),
             'agentImage': chart_image(lock, 'rancher/fleet-agent:v0.9.2'),
             'gitjob': {'gitjob': chart_image(lock, 'rancher/gitjob:v0.9.4')}}
    capi = {'image': chart_image(lock, 'rancher/mirrored-cluster-api-controller:v1.4.4'),
            'global': {'kubectl': chart_image(lock, 'rancher/kubectl:v1.20.2')}}
    return {'controller_values': {
                'fleet': fleet,
                'rancher-webhook': {'image': chart_image(lock, 'rancher/rancher-webhook:v0.4.3')},
                'rancher-provisioning-capi': capi},
            'agent_chart_values': {
                'image': chart_image(lock, 'rancher/fleet-agent:v0.9.2'),
                'global': {'kubectl': chart_image(lock, 'rancher/kubectl:v1.21.5')}},
            'root_environment': [
                {'name': 'CATTLE_AGENT_IMAGE', 'value': image(lock, 'rancher/rancher-agent:v2.8.3')},
                {'name': 'CATTLE_SHELL_IMAGE', 'value': image(lock, 'rancher/shell:v0.1.23')},
                {'name': 'CATTLE_FLEET_VERSION', 'value': '103.1.2+up0.9.2'},
                {'name': 'CATTLE_RANCHER_WEBHOOK_VERSION', 'value': '103.0.2+up0.4.3'}],
            'generated_dependencies_accepted': False}
