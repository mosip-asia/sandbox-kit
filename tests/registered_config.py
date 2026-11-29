"""The registered configuration with chosen optional settings, for tests of capabilities the checked-in configuration leaves off.

A test that needs a capability says so here instead of relying on what `sandbox-kit.config.json` happens to enable today. The settings are written to a
temporary file that stands in for the checked-in one, so every reader sees them, however it imported the loader, and nothing stays changed afterwards."""
import copy
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

import kit_environments

CHECKED_IN = Path(kit_environments.CONFIG)


def checked_in():
    return kit_environments.load(CHECKED_IN)


def loaded(**environments):
    """The checked-in configuration with `{environment id (underscores for hyphens): {setting: value}}` applied."""
    config = copy.deepcopy(checked_in())
    for name, settings in environments.items():
        config['environments'][name.replace('_', '-')].update(copy.deepcopy(settings))
    return config


class patched:
    """`start()` makes every default configuration read return those settings; `stop()` restores the checked-in file."""

    def __init__(self, **environments):
        self.environments = environments

    def start(self):
        raw = json.loads(CHECKED_IN.read_text())
        for name, settings in self.environments.items():
            raw['environments'][name.replace('_', '-')].update(copy.deepcopy(settings))
        self.folder = tempfile.TemporaryDirectory(prefix='registered-config-')
        path = Path(self.folder.name) / CHECKED_IN.name
        path.write_text(json.dumps(raw))
        self.patcher = patch.object(kit_environments, 'CONFIG', path)
        self.patcher.start()

    def stop(self):
        self.patcher.stop()
        self.folder.cleanup()


ESIGNET_ON = {'optional_groups': {'otp': True, 'esignet': True}}
