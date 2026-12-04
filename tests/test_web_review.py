"""Independent deterministic regressions found during the web lifecycle review."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ampc_studio.errors import CancelledError
from ampc_studio.web import ApplicationState, Handler, RequestError


class WebLifecycleReviewTests(unittest.TestCase):
    def test_stale_clear_id_cannot_remove_replacement_job(self):
        state = ApplicationState(SimpleNamespace())
        self.addCleanup(state.close)
        options = {"filename": "proof", "operation": "encrypt", "key_id": state.issue_recovery_key()["key_id"]}
        old = state.reserve(options, 0)
        old.status = "completed"
        real_lookup = state.lookup
        replacements = []

        def racing_lookup(identifier):
            previous = real_lookup(identifier)
            state.clear()
            options["key_id"] = state.issue_recovery_key()["key_id"]
            replacement = state.reserve(options, 0)
            replacement.status = "completed"
            replacement.output.write_bytes(b"new result to preserve")
            replacements.append(replacement)
            return previous

        state.lookup = racing_lookup
        handler = SimpleNamespace(
            server=SimpleNamespace(state=state),
            _length=lambda maximum: 0,
            _json=lambda *args: None,
        )
        with self.assertRaises(RequestError) as raised:
            Handler._post(handler, f"/api/jobs/{old.id}/clear")
        self.assertIn(raised.exception.status, (404, 409))
        self.assertIs(state.job, replacements[0])
        self.assertEqual(replacements[0].output.read_bytes(), b"new result to preserve")

    def test_receive_completion_cannot_start_worker_after_close(self):
        state = ApplicationState(SimpleNamespace())
        options = {"filename": "proof", "operation": "encrypt", "key_id": state.issue_recovery_key()["key_id"]}
        job = state.reserve(options, 0)
        state.close()
        with (
            patch("ampc_studio.web.threading.Thread", side_effect=AssertionError("must not create worker")),
            self.assertRaises(CancelledError),
        ):
            state.start(job, options)
        self.assertFalse(state.workspace.exists())


if __name__ == "__main__":
    unittest.main()
