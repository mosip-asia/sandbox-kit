#!/usr/bin/env python3
"""Apply the shared operator check (repository permission) to a workflow dispatch."""
import json
import os
from pathlib import Path
import sys

KIT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT / 'scripts/implementation'))
sys.path.insert(0, str(KIT / 'scripts/operations'))

import kit_environments as ke
import orchestrator_actor


def verify(environment=None, *, actions=None, event=None, config=None):
    config = config or ke.load()
    if environment is not None and environment not in config.get('environments', {}):
        raise orchestrator_actor.ActorCheckFailure()
    if actions is None:
        env = os.environ
        actions = {
            'repository': env.get('GITHUB_REPOSITORY'),
            'ref': env.get('GITHUB_REF'),
            'event_name': env.get('GITHUB_EVENT_NAME'),
            'actor': env.get('GITHUB_ACTOR'),
            'actor_id': env.get('GITHUB_ACTOR_ID'),
            'triggering_actor': env.get('GITHUB_TRIGGERING_ACTOR'),
        }
    if event is None:
        event_path = os.environ.get('GITHUB_EVENT_PATH')
        if not event_path:
            raise orchestrator_actor.ActorCheckFailure()
        event = json.loads(Path(event_path).read_text())
    return orchestrator_actor.verify_actor(config, actions, event)


def main():
    try:
        found = verify()
    except Exception as failure:
        print('Workflow dispatch actor is not authorized for this repository and ref (%s). Write, Maintain or Admin access is required.'
              % getattr(failure, 'code', 'refused'), file=sys.stderr)
        return 1
    print('Workflow dispatch actor is authorized (repository permission: %s).' % found['permission'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
