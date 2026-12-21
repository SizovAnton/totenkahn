import io
import sys
import unittest
from unittest.mock import Mock, patch

from handlers.manual_console import next_key, progress


class ManualConsoleTests(unittest.TestCase):
    def read(self, keys):
        console = Mock()
        console.kbhit.side_effect = lambda: bool(keys)
        console.getwch.side_effect = lambda: keys.pop(0)
        with patch("sys.platform", "win32"), patch.dict(sys.modules, msvcrt=console):
            return next_key()

    def test_letters(self):
        for key in "DdPpRr\r":
            self.assertEqual(self.read([key]), key.lower())

    def test_scan_codes_and_noise(self):
        self.assertIsNone(self.read(["\x00", "D", "\xe0", "P"]))
        self.assertEqual(self.read(["?", "\xe0", "R", "D"]), "d")

    def test_interrupt(self):
        with self.assertRaises(KeyboardInterrupt):
            self.read(["\x03"])

    def test_bounded_input(self):
        keys = ["?"] * 100
        self.assertIsNone(self.read(keys))
        self.assertEqual(len(keys), 68)

    def test_redirected(self):
        with patch("sys.stderr", io.StringIO()) as out, progress("check"):
            self.assertEqual(out.getvalue(), "")

    def test_interrupted_progress(self):
        with patch("sys.stderr", io.StringIO()) as out, patch.object(
            out, "isatty", return_value=True
        ), patch("sys.argv", ["manual"]):
            with self.assertRaises(KeyboardInterrupt), progress("check"):
                raise KeyboardInterrupt
            self.assertIn("[INTERRUPTED] check", out.getvalue())
            self.assertNotIn("[DONE]", out.getvalue())
