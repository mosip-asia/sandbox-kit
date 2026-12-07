"""Synthetic configuration variant with public access selected for RDI only."""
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
