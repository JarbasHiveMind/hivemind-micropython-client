"""Tests for the bus message names that the text satellite example accepts."""
import contextlib
import io
import os
import runpy
import unittest
from unittest import mock

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples",
                       "text_satellite.py")


class TestTextSatelliteReply(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # The example connects when it is loaded; close its coroutine instead.
        with mock.patch("asyncio.run", lambda coro: coro.close()):
            cls.example = runpy.run_path(EXAMPLE)

    def _spoken(self, msg_type):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.example["on_bus_message"](msg_type, {"utterance": "it is noon"}, {})
        return [line for line in out.getvalue().splitlines()
                if line.startswith("[SPEAK]")]

    def test_spec_name_is_spoken(self):
        self.assertEqual(self._spoken("ovos.utterance.speak"),
                         ["[SPEAK] it is noon"])

    def test_legacy_name_is_spoken(self):
        self.assertEqual(self._spoken("speak"), ["[SPEAK] it is noon"])

    def test_audio_request_is_not_spoken(self):
        self.assertEqual(self._spoken("ovos.utterance.speak.b64"), [])


if __name__ == "__main__":
    unittest.main()
