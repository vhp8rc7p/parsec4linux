"""Offline probe, override, and runtime fallback tests."""
import asyncio
import os
import sys
import unittest
from unittest.mock import Mock, patch

import desktop
import kessel_probe as host


class SelectionTests(unittest.TestCase):
    def test_xwayland_does_not_select_x11(self):
        kind = desktop.desktop_type({"DISPLAY": ":0", "WAYLAND_DISPLAY": "wayland-1"})
        self.assertEqual(desktop.candidates(kind, "auto", "auto"), (["pipewire"], ["uinput"]))

    def test_overrides(self):
        self.assertEqual(desktop.candidates("x11", "pipewire", "off"), (["pipewire"], []))
        self.assertEqual(desktop.candidates("x11", "x11", "xtest"), (["x11"], ["xtest"]))

    @patch.dict(os.environ, {"XDG_SESSION_TYPE": "x11"})
    def test_failover(self):
        with patch.object(desktop, "capture_probe", side_effect=[OSError("no X"), "ok"]), \
                patch.object(desktop, "input_probe", side_effect=[OSError("no XTEST"), "ok"]):
            result = desktop.detect("auto", "auto")
        self.assertEqual(result["capture"], ["pipewire"])
        self.assertEqual(result["input"], ["uinput"])

    @patch.dict(os.environ, {"XDG_SESSION_TYPE": "x11"})
    def test_view_only(self):
        with patch.object(desktop, "capture_probe", return_value="ok"), \
                patch.object(desktop, "input_probe", side_effect=OSError("not supported")):
            result = desktop.detect("auto", "auto")
        self.assertEqual(result["capture"], ["x11", "pipewire"])
        self.assertFalse(result["input"])


class StreamTests(unittest.IsolatedAsyncioTestCase):
    async def test_failed_child_tries_second_command(self):
        udp = host.UdpLogger()
        udp._capture_restart = False
        udp.peer = udp.session = object()
        udp.cap_size = None
        udp.inject = None
        udp._send_frame = Mock(return_value=False)
        udp._send_message = Mock(return_value=1)
        first = [sys.executable, "-c", "raise SystemExit(1)"]
        second = [sys.executable, "-c", "import sys,struct; "
                  "sys.stdout.buffer.write(struct.pack('<IHHI', 2, 640, 480, 10) + b'ok')"]
        with patch.object(host, "CAPTURE_CMD", first), patch.object(host, "CAPTURE_FALLBACK", second):
            await asyncio.wait_for(udp._video_loop(), 10)
        udp._send_frame.assert_called_once_with(0, b"ok")
        self.assertEqual(udp.cap_size, (640, 480))


if __name__ == "__main__":
    unittest.main()
