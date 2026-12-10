import sys
import types
import unittest
from unittest.mock import patch

from agent import terminal


INFO = {"host": "vpn-host", "interfaces": [{"address": "203.0.113.8"}], "sstp": True, "wireguard": True,
        "exits": [{"active": True}, {"active": False}]}


class Window:
    def __init__(self, keys, size=(40, 80)):
        self.keys = iter(keys)
        self.size = size
        self.frames = []
        self.lines = {}

    def keypad(self, enabled):
        self.keypad_enabled = enabled

    def erase(self):
        self.lines = {}

    def getmaxyx(self):
        return self.size

    def addnstr(self, y, x, text, length, style):
        assert 0 <= y < self.size[0]
        assert x + min(len(text), length) < self.size[1]
        assert all(char.isprintable() for char in text)
        self.lines[(y, x)] = (text[:length], style)

    def refresh(self):
        self.frames.append(dict(self.lines))

    def getch(self):
        return next(self.keys)


class TerminalTests(unittest.TestCase):
    def select(self, keys, size=(40, 80), info=INFO, selected="1", color=False, **options):
        window = Window(keys, size)
        curses = types.SimpleNamespace(
            error=RuntimeError, curs_set=lambda value: None, has_colors=lambda: color,
            start_color=lambda: None, use_default_colors=lambda: None,
            init_pair=lambda *args: None, color_pair=lambda value: value * 16,
            COLOR_BLACK=0, COLOR_WHITE=7, COLOR_CYAN=6, COLOR_GREEN=2, COLOR_RED=1, COLOR_YELLOW=3,
            A_BOLD=256, A_REVERSE=512, KEY_UP=259, KEY_DOWN=258, KEY_ENTER=343,
            wrapper=lambda callback: callback(window),
        )
        with patch.dict(sys.modules, curses=curses):
            choice = terminal.choose(info, "2.0.1", "Running", selected, **options)
        return choice, window

    def test_navigation_and_wrapping(self):
        self.assertEqual(self.select([258, 10])[0], "2")
        self.assertEqual(self.select([259, 13])[0], "q")
        self.assertEqual(self.select([258, 10], selected="q")[0], "1")
        self.assertEqual(self.select([343], selected="7")[0], "7")

    def test_shortcuts_and_escape(self):
        for key in "123456789ls":
            self.assertEqual(self.select([ord(key)])[0], key)
        self.assertEqual(self.select([ord("S")])[0], "s")
        for key in (27, ord("q"), ord("Q"), ord("0")):
            self.assertEqual(self.select([key])[0], "q")

    def test_full_and_compact_layouts_fit_and_keep_all_actions(self):
        for size in ((40, 80), (24, 80), (20, 40)):
            with self.subTest(size=size):
                choice, window = self.select([10], size, color=True)
                self.assertEqual(choice, "1")
                text = "\n".join(value[0] for value in window.frames[-1].values())
                self.assertIn("Uninstall ExitFlow", text)
                self.assertIn("Reset all exits", text)
                self.assertIn("l) Setup Link", text)
                self.assertIn("s) Status", text)
                self.assertIn("q) Exit", text)
                self.assertIn("Enter select", text)
                if size[0] >= 35:
                    self.assertIn("LordDeveloper/exitflow", text)

    def test_status_submenu_navigation_shortcuts_and_back(self):
        options = {"menu": terminal.STATUS_MENU, "title": "Status / ExitFlow agent service"}
        self.assertEqual(self.select([258, 10], **options)[0], "2")
        self.assertEqual(self.select([ord("3")], **options)[0], "3")
        self.assertEqual(self.select([27], **options)[0], "q")
        choice, window = self.select([ord("9"), 10], size=(20, 40), **options)
        self.assertEqual(choice, "1")
        text = "\n".join(value[0] for value in window.frames[-1].values())
        for label in ("Restart", "Stop", "Status", "Back"):
            self.assertIn(label, text)

    def test_undersized_terminal_blocks_actions_but_allows_exit(self):
        choice, window = self.select([ord("9"), 27], (12, 30))
        self.assertEqual(choice, "q")
        self.assertTrue(window.frames)

    def test_status_uses_real_counts_and_sanitizes_controls(self):
        rows = dict((label, value) for label, value, _ in terminal.overview(INFO, "2.0.1", "Stopped"))
        self.assertEqual(rows["VPN exits"], "1 active / 2 configured")
        self.assertEqual(rows["Agent service"], "Stopped")
        info = {**INFO, "host": "host\x1b[31m\nname"}
        self.select([27], info=info)

    def test_missing_terminal_database_requests_plain_menu(self):
        curses = types.SimpleNamespace(error=RuntimeError, wrapper=lambda callback: (_ for _ in ()).throw(RuntimeError()))
        with patch.dict(sys.modules, curses=curses):
            self.assertIsNone(terminal.choose(INFO, "2.0.1"))


if __name__ == "__main__":
    unittest.main()
