import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts/operations'))
import deployment_store as store


RUN = {'id': 7, 'path': '.github/workflows/sandbox-kit-orchestrator.yml@refs/heads/main'}


class Collectors(store._Collectors):
    """Serves the GitHub run lists one read at a time. Each read of the whole listing starts at the in_progress status and is either 'ok' (one orchestrator run
    in progress, nothing else) or 'torn' (the list is empty but its total says one run: a run changed state between the two reads of GitHub)."""
    def __init__(self, reads):
        super().__init__(None, None, {'github': {'repository': 'o/r'}})
        self.reads, self.calls, self.current = list(reads), 0, None

    def _gh(self, path):
        self.calls += 1
        if 'status=in_progress&page=1' in path:
            self.current = self.reads.pop(0)
        if self.current == 'torn':
            return {'workflow_runs': [], 'total_count': 1}
        found = [RUN] if 'status=in_progress' in path else []
        return {'workflow_runs': found, 'total_count': len(found)}


class ListRunsRetryTest(unittest.TestCase):
    def run_listing(self, answers):
        collectors = Collectors(answers)
        with mock.patch.object(store.time, 'sleep') as sleep:
            try:
                return collectors.list_runs(), collectors, sleep, None
            except store.DevPathError as error:
                return None, collectors, sleep, error.code

    def test_a_consistent_listing_is_read_once(self):
        rows, collectors, sleep, error = self.run_listing(['ok'])
        self.assertEqual([r['id'] for r in rows], [7])
        self.assertEqual((collectors.calls, sleep.call_count, error), (5, 0, None))

    def test_a_listing_that_does_not_add_up_is_read_again_and_then_accepted(self):
        rows, collectors, sleep, error = self.run_listing(['torn', 'ok'])
        self.assertEqual([r['id'] for r in rows], [7])
        self.assertEqual((sleep.call_count, error), (1, None))

    def test_a_listing_that_never_adds_up_is_still_refused(self):
        rows, collectors, sleep, error = self.run_listing(['torn'] * 4)
        self.assertEqual((rows, error), (None, 'github_incomplete'))
        self.assertEqual((collectors.calls, sleep.call_count), (4, 3))

    def test_an_unreadable_github_is_not_retried(self):
        collectors = Collectors([])
        collectors._gh = mock.Mock(side_effect=store.DevPathError('github_unreadable'))
        with mock.patch.object(store.time, 'sleep') as sleep, self.assertRaises(store.DevPathError) as caught:
            collectors.list_runs()
        self.assertEqual((caught.exception.code, collectors._gh.call_count, sleep.call_count), ('github_unreadable', 1, 0))


if __name__ == '__main__':
    unittest.main()
