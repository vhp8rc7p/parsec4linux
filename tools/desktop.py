"""Discover the user's desktop and probe backends under the system Python."""
import json
import os
import subprocess
import sys


def session_env():
    env = os.environ
    run = env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    if os.path.exists(os.path.join(run, "bus")):
        env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={run}/bus")
    # An SSH shell often identifies itself as 'tty'. Only import display
    # settings from this user's graphical session, never its other variables.
    if not env.get("DISPLAY") and not env.get("WAYLAND_DISPLAY"):
        try:
            out = subprocess.check_output(["systemctl", "--user", "show-environment"],
                                          text=True, stderr=subprocess.DEVNULL, timeout=3)
        except (OSError, subprocess.SubprocessError):
            out = ""
        for line in out.splitlines():
            key, _, val = line.partition("=")
            if key in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_SESSION_TYPE") and val:
                env[key] = val
    if not env.get("WAYLAND_DISPLAY") and os.path.exists(os.path.join(run, "wayland-0")):
        if env.get("XDG_SESSION_TYPE") != "x11":
            env["WAYLAND_DISPLAY"] = "wayland-0"
    env["PYTHONUNBUFFERED"] = "1"


def desktop_type(env):
    kind = env.get("XDG_SESSION_TYPE")
    if kind in ("wayland", "x11"):
        return kind
    if env.get("WAYLAND_DISPLAY"):
        return "wayland"
    return "x11" if env.get("DISPLAY") else "unknown"


def candidates(kind, source, backend):
    # Xwayland only sees a subset of the desktop. Do not route Wayland
    # sessions to it, even if DISPLAY and the XTEST extension are present.
    capture = ["x11", "pipewire"] if kind == "x11" else ["pipewire"]
    inputs = ["xtest", "uinput"] if kind == "x11" else ["uinput"]
    if source != "auto":
        capture = [source]
    if backend != "auto":
        inputs = [] if backend == "off" else [backend]
    return capture, inputs


def capture_probe(name):
    import gi
    gi.require_version("Gst", "1.0")
    from gi.repository import Gst, Gio
    Gst.init(None)
    plugins = ["x264enc", "h264parse", "videoconvert", "videoscale", "videorate", "appsink",
               "ximagesrc" if name == "x11" else "pipewiresrc"]
    missing = [p for p in plugins if not Gst.ElementFactory.find(p)]
    if missing:
        raise RuntimeError("missing GStreamer elements: " + ", ".join(missing))
    if name == "pipewire":
        # Check capability without opening a permission dialog at startup.
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        from gi.repository import GLib
        flags = bus.call_sync("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                              "org.freedesktop.DBus.Properties", "Get",
                              GLib.Variant("(ss)", ("org.freedesktop.portal.ScreenCast",
                                                    "AvailableSourceTypes")),
                              None, Gio.DBusCallFlags.NONE, 3000, None).unpack()[0]
        if not flags & 1:
            raise RuntimeError("portal does not offer monitor capture")
        return "ScreenCast portal available; sharing may require approval"
    if not os.environ.get("DISPLAY"):
        raise RuntimeError("DISPLAY is unset")
    # Actually negotiate a frame, then discard it in memory.
    pipeline = Gst.parse_launch("ximagesrc num-buffers=1 use-damage=false ! fakesink sync=false")
    try:
        pipeline.set_state(Gst.State.PLAYING)
        msg = pipeline.get_bus().timed_pop_filtered(
            3 * Gst.SECOND, Gst.MessageType.ERROR | Gst.MessageType.EOS)
        if not msg:
            raise RuntimeError("no frame within 3 seconds")
        if msg.type == Gst.MessageType.ERROR:
            raise RuntimeError(str(msg.parse_error()[0]))
    finally:
        pipeline.set_state(Gst.State.NULL)
    return "captured a frame"


def input_probe(name):
    from inject_input import open_sink, pinput
    sink = open_sink(name, pinput.CLIENT_SPACE_DEFAULT)
    sink.close()
    return "XTEST extension ready" if name == "xtest" else "virtual devices created and closed"


def detect(source, backend):
    kind = desktop_type(os.environ)
    capture, inputs = candidates(kind, source, backend)
    result = dict(session=kind, capture=[], input=[], messages=[])
    for label, methods, probe in (("capture", capture, capture_probe), ("input", inputs, input_probe)):
        for method in methods:
            try:
                detail = probe(method)
            except (Exception, SystemExit) as exc:
                detail = "unavailable: " + str(exc)
            else:
                result[label].append(method)
            result["messages"].append(f"{label} {method}: {detail}")
    return result


if __name__ == "__main__":
    print(json.dumps(detect(*sys.argv[1:])))
