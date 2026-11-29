"""Used only by test_orchestrator_recovery_guard: in the processes the checkpoint steps start, the protected store is the test's in-memory one."""
import os
from pathlib import Path
import pickle
import sys

scenario = os.environ.get('KIT_RECOVERY_SCENARIO')
if scenario:
    kit = Path(__file__).resolve().parents[2]
    sys.path[:0] = [str(kit / 'tests'), str(kit / 'scripts/operations'), str(kit / 'scripts/implementation')]
    import chain_authorization_dispatch
    from recovery_guard_fakes import Store

    def authorization_store(environment, config, **kwargs):
        client, stored_environment, records = pickle.loads(Path(scenario).read_bytes())
        if environment != stored_environment:
            raise ValueError('Unexpected environment')
        return Store(client, environment, records)

    chain_authorization_dispatch.authorization_store = authorization_store
