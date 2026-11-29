"""GitHub's collaborator-permission answer in its documented shape, for tests that run the real operator check. Nothing here talks to GitHub."""
from unittest import mock

import orchestrator_actor

OPERATOR = 4849268


class Repository:
    """The effective permission GitHub would report per login, changeable between calls. `ids` names the account each login belongs to."""
    def __init__(self, **ids):
        self.ids, self.grants, self.calls = dict(ids), {login: ('write', 'write') for login in ids}, []

    def __call__(self, repository, login):
        self.calls.append((repository, login))
        permission, role = self.grants.get(login, ('none', ''))
        return {'permission': permission, 'role_name': role, 'user': {'login': login, 'id': self.ids.get(login, 0), 'type': 'User'}}


def granting(repository):
    """Patch the one live request the operator check makes."""
    return mock.patch.object(orchestrator_actor, 'github_lookup', repository)
