"""Who may operate: the person who dispatched the run, judged by the repository permission GitHub reports for them now.

This verifies an actor only. It does not create or validate a scoped chain authorization, and callers must not treat it as an apply authorization.

Write, Maintain and Admin may operate; Read, Triage and no access may not. `permission` in GitHub's answer is the base role (Maintain reports `write`, Triage `read`,
a custom role its base) and already includes organization, team and enterprise grants. It is asked in every job, with the job's own token, and never cached, so a
removal or downgrade takes effect on the next job. Anything that cannot be established refuses.

`github.authorized_actor_ids` is optional. When a configuration still has it, it only narrows: the sender must also be listed. It never grants anything.
"""
import json
import re
import subprocess
import time

OPERATING = frozenset({'admin', 'write'})
LOGIN = re.compile(r'[A-Za-z0-9-]{1,39}\Z')            # a bot's `name[bot]` never matches
LOOKUP_PAUSES = (2, 5, 15, 30)                         # five tries over about a minute: a passing API failure must not stop a teardown, and a lasting one refuses


class ActorCheckFailure(ValueError):
    """The dispatch identity or repository permission could not be verified. Carries only a fixed code."""
    def __init__(self, code='refused'):
        super().__init__(code)
        self.code = code


def github_lookup(repository, login, run=subprocess.run, sleep=time.sleep):
    """GET the collaborator permission with the job's own token (`GH_TOKEN`). It needs repository Metadata read, which every Actions token carries; no personal access
    token is used. A failed request is retried; an answer, whatever it says, is final."""
    for pause in LOOKUP_PAUSES + (None,):
        try:
            result = run(['gh', 'api', 'repos/%s/collaborators/%s/permission' % (repository, login)], capture_output=True, text=True, timeout=60)
            if not result.returncode:
                return json.loads(result.stdout)
        except (subprocess.TimeoutExpired, ValueError):
            pass
        if pause is None:
            raise ActorCheckFailure('lookup_failed')
        sleep(pause)


def verify_actor(config, actions, event, lookup=None):
    """{'login', 'id', 'permission', 'role_name'} of the person who dispatched (or re-ran their own) run, or ActorCheckFailure."""
    try:
        github = config['github']
        repository, branch = github['repository'], github['branch']
        if (not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository) or not isinstance(branch, str) or not branch or
                actions['event_name'] != 'workflow_dispatch' or actions['repository'] != repository or
                actions['ref'] != 'refs/heads/' + branch or event['repository']['full_name'] != repository):
            raise ActorCheckFailure('scope')
        sender = event['sender']
        login, user_id = sender['login'], sender['id']
        if (sender.get('type', 'User') != 'User' or str(login).endswith('[bot]') or str(actions['triggering_actor']).endswith('[bot]')):
            raise ActorCheckFailure('automation')                  # includes a dispatch made with a workflow's own token
        if (not isinstance(login, str) or not LOGIN.fullmatch(login) or type(user_id) is not int or user_id <= 0 or actions['actor'] != login or
                actions['triggering_actor'] != login or actions['actor_id'] != str(user_id)):
            raise ActorCheckFailure('identity')                    # includes a re-run started by anyone but the original dispatcher
        if 'authorized_actor_ids' in github:
            listed = github['authorized_actor_ids']
            if (not isinstance(listed, (list, tuple)) or any(type(item) is not int or item <= 0 for item in listed) or user_id not in listed):
                raise ActorCheckFailure('not_listed')
    except ActorCheckFailure:
        raise
    except Exception:
        raise ActorCheckFailure('identity') from None
    try:
        answer = (lookup or github_lookup)(repository, login)
        permission, user = answer['permission'], answer['user']
        if user['id'] != user_id or user.get('type') != 'User':
            raise ActorCheckFailure('identity')                    # the login now belongs to someone else, or is not a person
    except ActorCheckFailure:
        raise
    except Exception:
        raise ActorCheckFailure('lookup_failed') from None         # API errors can include tokens or request data; never propagate them
    if permission not in OPERATING:
        raise ActorCheckFailure('insufficient')
    return {'login': login, 'id': user_id, 'permission': permission, 'role_name': answer.get('role_name')}
