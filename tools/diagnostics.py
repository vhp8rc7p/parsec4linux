"""Private, bounded host diagnostics. Only predefined events and typed data go on disk."""
import asyncio
from collections import deque
from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import queue
import re
import secrets
import sys
import threading
import time
import zipfile

ROOT = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "parsec4linux"
FILE = "host.jsonl"
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
EVENTS = {
    "host.start": "Starting host", "host.stop": "Host stopped",
    "host.error": "Host failed. Check desktop availability and dependencies.",
    "desktop.ready": "Desktop probe completed",
    "desktop.failed": "No capture method. Run p4l doctor in the desktop session.",
    "login.failed": "Sign-in failed. Check account verification and retry p4l login.",
    "signal.connecting": "Connecting to Parsec",
    "signal.ready": "Connected to Parsec signaling",
    "signal.retry": "Signaling unavailable. Check internet access and account status.",
    "signal.rejected": "Signaling rejected the connection",
    "network.mapping": "Discovered a public UDP mapping",
    "network.unavailable": "STUN did not respond. Check outbound UDP.",
    "session.offer": "Connection requested", "session.connected": "Peer connected",
    "session.end": "Peer disconnected",
    "network.candidate": "ICE check completed",
    "network.sync": "Acknowledged peer candidate",
    "network.timeout": "No peer connection after 10s. Check ICE replies and UDP routing.",
    "network.error": "Transport failed", "network.retry": "Retransmissions recorded",
    "capture.start": "Starting capture", "capture.ready": "Receiving video frames",
    "capture.fallback": "Trying alternative capture method",
    "capture.permission": "Waiting for screen sharing approval on the host",
    "capture.failed": "Capture failed. Check sharing permission, desktop and GStreamer.",
    "capture.stalled": "No new frames. Check the capture process and sharing dialog.",
    "video.stalled": "Video acknowledgments stopped. Check next_needed and retransmissions.",
    "video.congested": "Video frames dropped. Check link quality or lower bitrate.",
    "audio.start": "Starting audio capture",
    "audio.failed": "Audio capture failed. Check the default monitor and Opus support.",
    "audio.stalled": "No new audio packets. Check the audio source and idle state.",
    "input.ready": "Input helper ready",
    "input.disabled": "View only. Check p4l doctor, owner status and --no-input.",
    "input.failed": "Input helper unavailable. Check XTest or uinput access.",
    "input.error": "Input helper could not apply an event.",
    "input.fallback": "Input backend unavailable. Trying the next configured method.",
    "input.blocked": "Input queue is backing up. Check the input helper.",
    "display.failed": "Resolution change failed. Check desktop support.",
    "runtime.error": "Unexpected background task failure",
    "encoder.slow": "Encoding exceeds the target frame budget. Try reducing resolution or FPS.",
    "encoder.recovered": "Encoding is back within the frame budget.",
    "metrics": "Session measurements", "host.status": "Host status",
    "log.overflow": "Logging queue full. Some events were omitted.",
}
for _name in ("video", "capture", "audio", "input", "network"):
    EVENTS[_name + ".recovered"] = _name.capitalize() + " recovered"
ENUMS = {
    "state": {"starting", "connecting", "online", "negotiating", "streaming", "stopped", "stale"},
    "desktop": {"x11", "wayland", "unknown"},
    "capture": {"x11", "pipewire", "videotestsrc", "custom", "none"},
    "input": {"xtest", "uinput", "off", "starting", "failed"},
    "error": {"OSError", "PermissionError", "ConnectionError", "TimeoutError",
              "FileNotFoundError", "ValueError", "RuntimeError", "Other"},
}
NUMBERS = set("""fps capture_fps frames dropped retries retry_pct rtt_ms encode_ms cpu_pct rss_mb
    audio_packets audio_pps audio_gap_ms input_events input_delta pending next_needed
    ack_age_s capture_age_s width height online replies candidates seconds status
    count delay_s uptime_s target_fps queue_bytes audio_enabled dropped_logs
    input_age_s mouse_events key_events audio_ack video_ack_delta""".split())


def fields(data):
    """Never store free text, original peer/session IDs, addresses or packet data."""
    result = {}
    for key, value in data.items():
        if key in NUMBERS and isinstance(value, (int, float)) and abs(value) < 1e16:
            result[key] = round(value, 2)
        elif key in ENUMS and isinstance(value, str) and value in ENUMS[key]:
            result[key] = value
        elif key == "alerts" and isinstance(value, list):
            result[key] = [x for x in value if isinstance(x, str) and x in EVENTS][:12]
    return result


def clean(obj):
    if not isinstance(obj, dict):
        return None
    event, level = obj.get("event"), obj.get("level")
    if not isinstance(event, str) or event not in EVENTS or level not in LEVELS:
        return None
    if not isinstance(obj.get("time"), str) or not isinstance(obj.get("session"), str):
        return None
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", obj["time"]):
        return None
    if not re.fullmatch("[0-9a-f]{12}", str(obj.get("session"))):
        return None
    return {k: obj[k] for k in ("time", "level", "session", "event")} | fields(obj)


def format_event(row):
    parts = [row["time"], row["level"], row["session"], row["event"], EVENTS[row["event"]]]
    parts += [f"{k}={v}" for k, v in row.items() if k in NUMBERS or k in ENUMS or k == "alerts"]
    return " ".join(parts)


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class PrivateLog(RotatingFileHandler):
    def _open(self):
        return open(self.baseFilename, "a", encoding="utf8",
                    opener=lambda path, flags: os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600))


class Recorder:
    def __init__(self, root, level="INFO", limit=5*1024*1024, backups=4):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.root.chmod(0o700)
        for i in range(backups+1, 21):
            (self.root / f"{FILE}.{i}").unlink(missing_ok=True)
        self.log = PrivateLog(self.root / FILE, maxBytes=limit, backupCount=backups)
        self.level = LEVELS.index(level)
        self.session = secrets.token_hex(6)
        self.started = time.monotonic()
        self.pending = queue.Queue(maxsize=512)
        self.lost = 0
        self.thread = threading.Thread(target=self.write, daemon=True)
        self.thread.start()

    def write(self):
        while True:
            item = self.pending.get()
            if item is None:
                self.log.close()
                return
            row, snapshot = item
            line = json.dumps(row, allow_nan=False, separators=(",", ":"))
            try:
                if snapshot:
                    tmp = self.root / (".status-" + self.session)
                    with open(tmp, "w", encoding="utf8", opener=lambda p, f: os.open(
                            p, f | getattr(os, "O_NOFOLLOW", 0), 0o600)) as f:
                        f.write(line)
                    tmp.replace(self.root / "status.json")
                else:
                    self.log.emit(logging.LogRecord("p4l", getattr(logging, row["level"]),
                                                    "", 0, line, (), None))
            except OSError:
                print("p4l: cannot write diagnostics; check disk space and permissions", file=sys.stderr)

    def record(self, event, level="INFO", **data):
        snapshot = event == "host.status"
        if not snapshot and LEVELS.index(level) < self.level:
            return
        if event not in EVENTS:
            return
        row = dict(time=stamp(), level=level, session=self.session, event=event, **fields(data))
        try:
            if self.lost:
                self.pending.put_nowait((dict(time=stamp(), level="WARNING", session=self.session,
                                              event="log.overflow", count=self.lost), False))
                self.lost = 0
            self.pending.put_nowait((row, snapshot))
        except queue.Full:
            self.lost += 1
        if level in ("WARNING", "ERROR") or event == "capture.permission":
            print(format_event(row), file=sys.stderr)

    def close(self):
        self.pending.put(None)
        self.thread.join()


recorder = None
online = False
offer_at = None
config = {}
active_input = "off"
active_capture = "none"


def emit(event, level="INFO", **data):
    if recorder:
        recorder.record(event, level, **data)
    elif level != "DEBUG" and event in EVENTS:
        print(stamp(), level, EVENTS[event], fields(data), file=sys.stderr)


def failure(event, exc, **data):
    kind = type(exc).__name__
    emit(event, "ERROR", error=kind if kind in ENUMS["error"] else "Other", **data)


def offer():
    global offer_at, active_input
    offer_at = time.monotonic()
    active_input = "off"
    if recorder:
        recorder.session = secrets.token_hex(6)
    emit("session.offer")


def helper_line(kind, line):
    global active_input
    if kind == "input":
        for method in ("xtest", "uinput"):
            if line.startswith("inject: " + method + " ready"):
                active_input = method
                emit("input.ready", input=method)
                return
        if "no usable input" in line:
            active_input = "failed"
            emit("input.failed", "ERROR")
        elif line.startswith("inject: bad event"):
            emit("input.error", "WARNING")
        elif line.startswith("inject: ") and "unavailable:" in line:
            emit("input.fallback", "WARNING")
    if kind == "capture" and line.startswith("portal: calling Start"):
        emit("capture.permission")
    if line.startswith(("gst error:", "failed to start pipeline", "Traceback ")):
        emit(kind + ".failed", "ERROR")


async def drain(proc, kind):
    """Drain child diagnostics without persisting arbitrary stderr or key events."""
    while True:
        try:
            line = await proc.stderr.readline()
        except ValueError:
            continue
        if not line:
            return
        helper_line(kind, line.decode(errors="replace"))


_readers = set()


def watch_child(proc, kind):
    if recorder:
        task = asyncio.create_task(drain(proc, kind))
        _readers.add(task)
        task.add_done_callback(_readers.discard)

class Monitor:
    """Sample independently of the capture loop, including when no frames arrive."""
    def __init__(self):
        self.identity = None
        self.reset(time.monotonic())

    def reset(self, now):
        self.last = self.ack_time = self.capture_time = self.audio_time = self.start = now
        self.input_time = None
        self.slow = 0
        self.last_log = 0
        self.previous = {}
        self.issues = set()

    def check(self, name, bad, **details):
        if bad and name not in self.issues:
            self.issues.add(name)
            emit(name, "ERROR" if name in ("video.stalled", "input.failed", "network.timeout")
                 else "WARNING", **details)
        elif not bad and name in self.issues:
            self.issues.remove(name)
            emit(name.split(".")[0] + ".recovered")

    def sample(self, now, u):
        identity = (offer_at, getattr(u, "session", None))
        if self.identity != identity:
            if self.identity and "network.timeout" in self.issues and identity[1] is not None:
                emit("network.recovered")
            self.identity = identity
            self.reset(now)
        connected = identity[1] is not None
        waiting = offer_at is not None and not connected
        data = dict(config, online=online, uptime_s=int(now - recorder.started),
                    state="streaming" if connected else "negotiating" if waiting else
                    "online" if online else "connecting")
        if u is not None:
            data.update(candidates=len(u.punch_tasks), replies=len(u.verified))
        if waiting:
            self.check("network.timeout", now - offer_at >= 10,
                       candidates=data.get("candidates", 0), replies=data.get("replies", 0))
        if connected:
            data.update(self.stream(now, u))
        if recorder.lost:
            data["dropped_logs"] = recorder.lost
        data["alerts"] = sorted(self.issues)
        emit("host.status", **data)
        if now - self.last_log >= (1 if recorder.level == 0 else 5):
            emit("metrics", **data)
            self.last_log = now
        return data

    def stream(self, now, u):
        elapsed = max(.001, now - self.last)
        counts = dict(frames=u.video_sent, dropped=u.dropped, retries=u.retx_total,
                      audio_packets=u.audio_packets, input_events=sum(u.input_seen.values()),
                      next_needed=u.acks.peer_ack[1], sent=sum(u._msg_seq.values()))
        delta = {k: v - self.previous.get(k, v) for k, v in counts.items()}
        if delta["next_needed"] or not u.unacked.get(1):
            self.ack_time = now
        if delta["frames"] or delta["dropped"]:
            self.capture_time = now
        if delta["audio_packets"]:
            self.audio_time = now
        if delta["input_events"]:
            self.input_time = now
        self.previous = counts
        self.last = now
        if delta["retries"]:
            emit("network.retry", "DEBUG", count=delta["retries"], next_needed=counts["next_needed"])
        data = {k: v for k, v in counts.items() if k != "sent"}
        if self.input_time is not None:
            data["input_age_s"] = now - self.input_time
        data.update(mouse_events=sum(u.input_seen.get(k, 0) for k in
                                    ("mouse_motion", "mouse_button", "mouse_wheel")),
                    key_events=u.input_seen.get("keyboard", 0), audio_ack=u.acks.peer_ack[2],
                    video_ack_delta=delta["next_needed"])
        data.update(fps=delta["frames"]/elapsed,
                    capture_fps=(delta["frames"]+delta["dropped"])/elapsed,
                    audio_pps=delta["audio_packets"]/elapsed, audio_gap_ms=u.audio_max_gap,
                    input_delta=delta["input_events"], input=active_input, capture=active_capture,
                    retry_pct=100*delta["retries"]/max(1, delta["sent"]+delta["retries"]),
                    rtt_ms=u.rtt_ms, encode_ms=u.enc_ms, pending=len(u.unacked.get(1, {})),
                    ack_age_s=now-self.ack_time, capture_age_s=now-self.capture_time)
        u.audio_max_gap = 0
        if u.cap_size:
            data.update(width=u.cap_size[0], height=u.cap_size[1])
        idle = u._cpu_idle()
        if idle != "?":
            data["cpu_pct"] = 100 - int(idle.rstrip("%"))
        try:
            data["rss_mb"] = int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") / 1048576
        except (OSError, ValueError, AttributeError, IndexError):
            pass
        if u.inject is not None and u.inject.returncode is None:
            data["queue_bytes"] = u.inject.stdin.transport.get_write_buffer_size()
        failed = active_input != "off" and (active_input in ("starting", "failed")
                                           or u.inject is None or u.inject.returncode is not None)
        self.check("input.failed", failed and now-self.start > 3)
        self.check("input.blocked", data.get("queue_bytes", 0) > 65536)
        budget = 1000 / max(1, config.get("target_fps", 30))
        self.slow = self.slow + 1 if delta["frames"] and (u.enc_ms or 0) > budget else 0
        self.check("encoder.slow", self.slow >= 3, encode_ms=u.enc_ms)
        self.check("capture.stalled", data["capture_age_s"] >= 5, seconds=data["capture_age_s"])
        self.check("video.stalled", data["ack_age_s"] >= 3 and data["pending"] > 0,
                   next_needed=counts["next_needed"], seconds=data["ack_age_s"],
                   input_delta=data["input_delta"], audio_pps=data["audio_pps"], pending=data["pending"])
        self.check("video.congested", delta["dropped"] >= 3, dropped=delta["dropped"])
        self.check("audio.stalled", bool(config.get("audio_enabled")) and now-self.audio_time >= 5)
        return data


async def monitor(host):
    watcher = Monitor()
    while True:
        try:
            watcher.sample(time.monotonic(), host.UDP)
        except Exception as exc:
            failure("runtime.error", exc)
        await asyncio.sleep(1)


def snapshot(root):
    try:
        result = clean(json.loads((root / "status.json").read_text(encoding="utf8")))
        if not result or result["event"] != "host.status":
            return None
        seen = datetime.fromisoformat(result["time"].replace("Z", "+00:00")).timestamp()
        if result.get("state") != "stopped" and abs(time.time()-seen) > 10:
            result["state"] = "stale"
        return result
    except (OSError, ValueError, TypeError):
        return None


def parse_line(line):
    try:
        return clean(json.loads(line))
    except (ValueError, TypeError, RecursionError):
        return None


def history(root):
    for name in [FILE + "." + str(n) for n in range(20, 0, -1)] + [FILE]:
        try:
            with (root / name).open("rb") as f:
                for line in f:
                    row = parse_line(line)
                    if row:
                        yield row
        except FileNotFoundError:
            continue


def logs(a, root):
    def matches(row):
        return (row and LEVELS.index(row["level"]) >= LEVELS.index(a.level)
                and (not a.session or row["session"] == a.session))

    def show(row):
        print(json.dumps(row) if a.json else format_event(row), flush=True)

    path = root / FILE
    try:
        st = path.stat()
        inode, offset = st.st_ino, st.st_size
    except FileNotFoundError:
        inode, offset = None, 0
    for row in deque((r for r in history(root) if matches(r)), maxlen=a.lines):
        show(row)
    while a.follow:
        try:
            with path.open("rb") as f:
                st = os.fstat(f.fileno())
                if inode != st.st_ino or st.st_size < offset:
                    inode, offset = st.st_ino, 0
                f.seek(offset)
                for line in f:
                    if not line.endswith(b"\n"):
                        break
                    offset += len(line)
                    row = parse_line(line)
                    if matches(row):
                        show(row)
        except FileNotFoundError:
            pass
        time.sleep(.3)


def summary(state):
    if not state:
        return "No host status. Run p4l doctor or start the host."
    mode = state.get("state", "unknown")
    lines = [f"{mode.upper()}  {state['time']}  session {state['session']}"]
    if mode in ("stale", "stopped"):
        lines.append("Host heartbeat is inactive. Measurements are historical.")
    if "desktop" in state:
        lines.append("Desktop  {}   capture {}   input {}".format(
            state["desktop"], state.get("capture", "-"), state.get("input", "-")))
    if mode == "negotiating":
        lines.append(f"Network  {state.get('candidates', 0)} candidates   {state.get('replies', 0)} replies")
    if "frames" in state:
        def v(key):
            return state.get(key, "-")
        lines += [
            f"Video    {v('width')}x{v('height')}   {v('fps')} fps   encode {v('encode_ms')} ms"
            f"   sent {v('frames')}   dropped {v('dropped')}",
            f"Network  RTT {v('rtt_ms')} ms   retries {v('retry_pct')}%   pending {v('pending')}"
            f"   next needed {v('next_needed')}   ACK age {v('ack_age_s')} s",
            f"Audio    {v('audio_pps')} packets/s   input events {v('input_events')}"
            f"   recent input {v('input_delta')}",
            f"System   CPU {v('cpu_pct')}%   host RSS {v('rss_mb')} MiB",
        ]
    for alert in state.get("alerts", []):
        lines.append(f"{alert}  {EVENTS[alert]}")
    return "\n".join(lines)


def export(root, target):
    # Never bundle arbitrary files or text. Revalidate even our own JSON on export.
    with open(target, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            state = snapshot(root)
            z.writestr("status.json", json.dumps(state))
            z.writestr("summary.txt", summary(state))
            with z.open("events.jsonl", "w") as f:
                for row in history(root):
                    f.write((json.dumps(row) + "\n").encode())


def arguments(sub):
    p = sub.add_parser("logs", help="read local diagnostic events")
    p.add_argument("--level", type=str.upper, choices=LEVELS, default="DEBUG")
    p.add_argument("--session", help="filter by local diagnostic session ID")
    p.add_argument("-n", "--lines", type=int, default=60)
    p.add_argument("-f", "--follow", action="store_true")
    p.add_argument("--json", action="store_true")
    for name in ("status", "diagnose"):
        p = sub.add_parser(name, help="show current state" if name == "status" else "show current and recent problems")
        p.add_argument("--json", action="store_true")
    p = sub.add_parser("export-logs", help="write a local, sanitized diagnostic ZIP")
    p.add_argument("-o", "--output", type=Path)


def command(a, root=ROOT):
    try:
        if a.cmd == "logs":
            if a.lines < 0:
                raise SystemExit("--lines must be nonnegative")
            logs(a, root)
            return 0
        if a.cmd == "export-logs":
            target = a.output or Path("p4l-diagnostics-" + time.strftime("%Y%m%d-%H%M%S") + ".zip")
            export(root, target)
            print(target)
            return 0
        state = snapshot(root)
        if a.cmd == "diagnose":
            recent = list(deque((r for r in history(root) if r["level"] in ("WARNING", "ERROR")
                                 or r["event"].endswith(".recovered")), maxlen=12))
            if a.json:
                print(json.dumps(dict(status=state, recent=recent)))
            else:
                print(summary(state))
                if recent:
                    print("Recent issues and recoveries (including previous sessions)")
                    for row in recent:
                        print(format_event(row))
        else:
            print(json.dumps(state) if a.json else summary(state))
        return int(not state or state.get("state") in ("stopped", "stale") or bool(state.get("alerts")))
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print(f"Diagnostics: {exc}", file=sys.stderr)
        return 1
