"""Offline regression tests for logging, exports and independent monitoring."""
import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import diagnostics as d
import kessel_probe as host


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        for name, value in dict(config={}, online=True, offer_at=None, recorder=None,
                                active_capture="x11", active_input="off").items():
            p = patch.object(d, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.stop)

    def start(self, **kwargs):
        d.recorder = d.Recorder(self.root, **kwargs)

    def stop(self):
        if d.recorder:
            d.recorder.close()
            d.recorder = None

    def test_safe_debug_and_export(self):
        self.start(level="DEBUG")
        d.emit("network.sync", "DEBUG", password="private!", aes256="private!", detail="private!")
        d.failure("runtime.error", ValueError("private!"))
        d.emit("host.status", state="streaming", input="private!", alerts=["private!"])
        d.helper_line("capture", "gst error: private!")
        self.stop()
        self.assertNotIn("private!", (self.root / d.FILE).read_text())
        (self.root / "ws_raw.log").write_text("private!")
        # Even if a foreign process appends free text, export only known fields.
        with (self.root / d.FILE).open("a") as f:
            print("private!", file=f)
            print(json.dumps(dict(d.snapshot(self.root), details="private!")), file=f)
        target = self.root / "safe.zip"
        d.export(self.root, target)
        with zipfile.ZipFile(target) as z:
            self.assertEqual(set(z.namelist()), {"events.jsonl", "status.json", "summary.txt"})
            for name in z.namelist():
                self.assertNotIn(b"private!", z.read(name))
        with self.assertRaises(FileExistsError):
            d.export(self.root, target)
        if os.name == "posix":
            for path in (target, self.root / d.FILE, self.root / "status.json"):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_rotation_filter_session(self):
        self.start(limit=500, backups=2)
        for i in range(30):
            d.emit("metrics", frames=i)
        d.offer()
        sid = d.recorder.session
        d.emit("network.sync", "DEBUG")
        d.emit("network.error", "ERROR")
        self.stop()
        self.assertEqual(len(list(self.root.glob("host.jsonl*"))), 3)
        self.assertNotIn("network.sync", [r["event"] for r in d.history(self.root)])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            d.logs(argparse.Namespace(level="ERROR", session=sid, lines=2, follow=False, json=True),
                   self.root)
        self.assertEqual(json.loads(out.getvalue())["event"], "network.error")

    def test_stale_and_corrupt(self):
        self.start()
        d.emit("host.status", state="streaming")
        self.stop()
        with patch.object(d.time, "time", return_value=9999999999):
            self.assertEqual(d.snapshot(self.root)["state"], "stale")
        (self.root / "status.json").write_text("{")
        self.assertIsNone(d.snapshot(self.root))

    def test_stall_while_input_and_audio_continue(self):
        self.start()
        d.config = dict(audio_enabled=True)
        d.offer()
        u = host.UdpLogger()
        u.session = object()
        u.video_sent = 0
        u.dropped = u.retx_total = u.audio_packets = u.audio_max_gap = 0
        u.punch_tasks, u.verified = {}, set()
        u.unacked = {1: {15228: None}}
        u._msg_seq = {1: 15229}
        u.acks = host.feedback.AckTracker()
        u.acks.peer_ack[1] = 15228
        u.input_seen = {}
        u.cap_size = u.inject = u.rtt_ms = u.enc_ms = None
        u._cpu_idle = lambda: "30%"
        m = d.Monitor()
        m.sample(100, u)
        u.video_sent, u.input_seen["mouse_motion"], u.audio_packets = 30, 48, 150
        data = m.sample(103, u)
        self.assertEqual(data["alerts"], ["video.stalled"])
        self.assertEqual(data["input_delta"], 48)
        self.assertEqual(data["audio_pps"], 50)
        m.sample(104, u)
        u.acks.peer_ack[1] += 1
        self.assertFalse(m.sample(105, u)["alerts"])
        d.active_input = "xtest"
        self.assertEqual(set(m.sample(111, u)["alerts"]),
                         {"audio.stalled", "capture.stalled", "video.stalled", "input.failed"})
        self.stop()
        events = [r["event"] for r in d.history(self.root)]
        self.assertEqual(events.count("video.stalled"), 2)
        self.assertEqual(events.count("video.recovered"), 1)

    def test_ice_timeout(self):
        self.start()
        d.offer()
        m = d.Monitor()
        self.assertIn("network.timeout", m.sample(d.offer_at + 11, None)["alerts"])


if __name__ == "__main__":
    unittest.main()
