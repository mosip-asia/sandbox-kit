"""The checked-in configuration with the public entry selected on the RDI environment instead of the hackathon one.

Most public-entry tests were written for an RDI environment that selects public access; the checked-in file now selects it on the
hackathon environment, so they take this variant."""
import copy

PAIR = {'applications': ['register-id', 'iam']}


def rdi_public(config):
    config = copy.deepcopy(config)
    for env in config['environments'].values():
        env.pop('public_access', None)
    for env in config['environments'].values():
        if env['profile'] == 'rdi-reference':
            env['public_access'] = dict(PAIR)
    return config
