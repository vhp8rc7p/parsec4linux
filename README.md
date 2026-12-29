# parsec4linux

An unofficial **Parsec host for Linux**, built for personal use.

*[中文说明](README.zh-CN.md)*

Parsec ships a Linux *client* but no Linux *host*: you can connect *from* Linux, not
*to* it. This implements the missing host side, so a Linux machine can be the one being
remote-controlled.

**Status: it works.** A real Parsec client connects, renders a smooth live stream of the
Linux desktop, and drives its mouse and keyboard.

## Tested on

The original full desktop and input test used this configuration.

| | |
|---|---|
| host OS | Ubuntu 24.04.2 LTS, kernel 6.17.0-23-generic |
| display server | **Wayland** (GNOME Shell 46.0) — not X11; capture goes through the portal, and input through `uinput` because XTEST doesn't work here |
| host hardware | a VMware virtual machine, software encode only (no GPU encoder) |
| desktop size | resizable with the VM window; seen at 1482×537 and 2554×1367. The odd height is why encode sizes are rounded down to even — x264 refuses to start otherwise. |
| Python | 3.12.3 |
| GStreamer | 1.24.2, x264enc 1.24.1 |
| PipeWire / portal | libpipewire 1.0.5, xdg-desktop-portal 1.18.4 |
| client | stock Parsec client on Windows 10, 1920×1080 |
| Parsec engine | `150-105c` |

An additional test on a Jetson Orin Nano (Ubuntu 22.04, X11, Python 3.10) sent
1080p H.264 to a Windows Parsec client over the internet. Mouse, wheel and keyboard
events were tested separately on an isolated X display on the Jetson.

## Automatic desktop selection

Run `./p4l start` as the user signed into the graphical desktop. The launcher
probes the desktop before login. From SSH it checks the same user's systemd
session for display settings. Run `./p4l doctor` to see the result without
hosting or signing in. It discards the X11 test frame and briefly creates and
closes uinput devices if available. It sends no test keystrokes.

| Session | Capture in priority order | Input in priority order |
| --- | --- | --- |
| X11 | GStreamer ximagesrc, then PipeWire portal | XTest, then uinput |
| Wayland | PipeWire portal | uinput |

The portal may require local screen-sharing approval. The probe only checks
whether the portal offers monitor capture. Wayland sessions avoid Xwayland
for whole-desktop capture and control. If neither input method works, the
host starts in view-only mode. Input requires an owner connection.

Use `./p4l start --source x11 --input-backend xtest` to pin the methods.
Other choices are `--source pipewire`, `--input-backend uinput` and `--no-input`.
For X11 install `gstreamer1.0-x`, `x11-xserver-utils`, `libx11-6` and `libxtst6`.
For Wayland install the desktop's ScreenCast portal backend and `gstreamer1.0-pipewire`.

## Diagnosing a running host

Run these commands as the same Linux user that started the host. They work
without a Parsec login or an active connection.

```sh
./p4l status                 # current heartbeat and stream counters
./p4l status --json
./p4l diagnose               # current alerts, recent failures and recoveries
./p4l logs --follow          # last 60 events, then follow new events
./p4l logs --level error     # minimum severity
./p4l logs --session abc123def456 --json -n 20
./p4l export-logs            # create a local ZIP in this directory
./p4l export-logs -o /tmp/parsec-report.zip
```

The host writes UTC JSON lines and an atomic status snapshot under
`$XDG_STATE_HOME/parsec4linux` (normally `~/.local/state/parsec4linux`).
By default it retains one 5 MiB log and four backups. For a troubleshooting
run use `./p4l start --log-level debug --log-size-mb 10 --log-backups 3`.
The levels are DEBUG, INFO, WARNING and ERROR. `--debug-logs` now selects
safe debug events. It no longer records packets or keys. Each incoming offer
gets a random local session ID. Old raw logs are sensitive and remain outside
the export. Review reports before sharing. They include timestamps, desktop
type, video dimensions, aggregate activity counts and performance measurements.

Status updates once per second. The history records samples every five seconds
at INFO or every second at DEBUG. A snapshot older than ten seconds is stale.
`status` and `diagnose` return 1 for absent, stale, stopped or alerted hosts.
Recent history also includes previous sessions. A diagnostic ZIP contains
`events.jsonl`, `status.json` and `summary.txt`. It never uploads anything.

- If `video.stalled` fires, video has been pending for at least three seconds
  without an advancing acknowledgment. `next_needed` identifies the first
  unacknowledged fragment. Check whether audio and input still advance.
- `capture.stalled` means no new frames for five seconds. Check the desktop
  sharing dialog. An idle damage-driven source can also trigger this warning.
- `input_events` counts received events. A quiet mouse alone is not a failure.
  The monitor checks helper startup, exit and queue backlog. It cannot verify
  that an application accepted a click or that the client rendered a frame.
- `fps` counts frames sent. `retry_pct` is the share of reliable sends that
  were retransmissions, an indicator of link trouble rather than measured
  packet loss. `cpu_pct` is system-wide and `rss_mb` covers the host process.

## What works

- kessel REST auth and WebSocket signaling; the host appears in the client's computer list
- ICE/STUN connectivity, NAT candidate exchange
- the BUD transport: AES-256-GCM, reliable fragmentation (MTU 1193), cumulative and
  per-message acks, measured RTT, retransmission with the host's own RTO curve, a
  100-fragment congestion window
- the client's HUD statistics: real **Network** (it only updates from per-message acks)
  and **Encode** (per-frame capture-to-encoded time)
- app-level control messages and the video message format
- screen capture on Wayland via the `xdg-desktop-portal` ScreenCast portal + PipeWire,
  H.264 via x264, at 30 fps
- **native-resolution encoding, aspect never distorted.** The desktop is encoded at its
  own size, scaled down only if it exceeds 1920×1080 — which is what Parsec's own host
  does — and rounded down to even dimensions so x264 will start. The true size travels
  in every frame header.
- any desktop size, including resizing it while streaming: the encode size is pinned
  when capture starts, so a resize never reinitialises the encoder or drops the
  connection
- **mouse, keyboard and scroll wheel**, injected via `uinput` as an absolute pointer
  plus a keyboard device. Scrolling is high-resolution: the client sends Windows wheel
  units (120 per notch), which map 1:1 onto Linux's `REL_WHEEL_HI_RES`, so smooth
  scrolling stays smooth.
- **audio**: the desktop's output is captured through PipeWire and sent as Opus,
  48 kHz stereo, 20 ms frames — the same format Parsec's own host sends
- **client-requested resolution.** If the client asks for a resolution, the desktop
  switches to the nearest mode the display offers and the stream restarts at the new
  size; the original resolution comes back when the client asks for "keep host
  resolution" or disconnects. Needs GNOME (Mutter's display API).
- **noticing that the client left**: 5 s without a packet ends the stream (no encoding
  for nobody) and restores the resolution

## Not implemented yet

- **gamepads**: the messages are decoded from the SDK's definitions but have never been
  seen on the wire, and nothing creates a virtual controller yet (`uinput` can, the way
  it already does mouse and keyboard)
- resizing the VM window mid-session doesn't re-pick the encode size until the next
  connection (a client *request* does)
- cursor shape (the client always shows a plain arrow), clipboard, microphone,
  multiple clients
- **hardware encoding.** Everything runs on the CPU. A 4-core VM playing a video in
  Firefox while the page scrolls runs out of CPU: the frame rate drops and audio gaps
  appear. More cores is the fix; Parsec itself encodes on the GPU.

## Layout

| path | what |
|---|---|
| `parsec4linux/bud.py` | BUD record crypto and framing |
| `parsec4linux/reliable.py` | reliable channel: fragmentation and reassembly |
| `parsec4linux/feedback.py` | the 83-byte ack packets, `0x08` (cumulative) and `0x02` (per-message) |
| `parsec4linux/app.py` | 13-byte control-message header |
| `parsec4linux/video.py` | 10-byte video header, keyframe detection, encode sizing |
| `parsec4linux/input.py` | client→host input messages, Parsec→Linux keycodes |
| `parsec4linux/audio.py` | the 15-byte audio header |
| `tools/kessel_probe.py` | the host: signaling, ICE, BUD, video send |
| `tools/capture_h264.py` | capture + encode (PipeWire portal or a test pattern) |
| `tools/inject_input.py` | injects input via XTest or `/dev/uinput` |
| `tools/capture_audio.py` | desktop audio → Opus |
| `tools/display_mode.py` | switches and restores the desktop resolution (GNOME) |
| `tools/parsec_client.py` | a client that connects to a real host and decrypts it |
| `tools/validate_capture.py` | replays a capture through the framing to check it |
| `tools/retransmit_stats.py` | quantifies retransmission from a capture |
| `re/NOTES.md` | protocol notes: wire formats, measured constants, what's unverified |

Every module under `parsec4linux/` has a self-test: `python -m parsec4linux.<module>`.

`tools/parsec_client.py` is worth singling out. Several header fields (`kind`, `flags`,
the `+0` field) are produced by the encoder backend **at runtime** and cannot be read
out of the binary at all. Guessing them did not work. That tool connects to a real host,
which hands over the BUD session key in its `answer`, and dumps the decrypted stream so
the real values can be read straight off the wire. Measuring beat disassembly — and the
same approach settled the input formats later, from the host's own logs.

## Running it

**You do not need Parsec installed on the Linux machine.** This host is pure Python and
never loads any Parsec code — it speaks the protocol over the network. What you do need:

- a **Parsec account**, since the host signs in to Parsec's own servers to be listed
- the normal **Parsec client** on whatever machine you connect *from*
- Python 3.10+, `websockets>=14`, `cryptography`, system `python3-gi` and
  `gir1.2-gstreamer-1.0`. Timed low-level probes also need `async-timeout` on Python 3.10.
- `gstreamer1.0-plugins-{base,good,bad,ugly}` for `x264enc`, `h264parse`, `opusenc`
  and `pulsesrc`
- Only the uinput backend needs write access to `/dev/uinput`.
  ```sh
  sudo setfacl -m u:$USER:rw /dev/uinput          # until reboot
  # permanent:
  echo 'KERNEL=="uinput", MODE="0660", GROUP="input", OPTIONS+="static_node=uinput"' \
    | sudo tee /etc/udev/rules.d/99-parsec4linux-uinput.rules
  sudo usermod -aG input $USER                     # then log out and back in
  ```

For manual protocol testing, the following low-level commands bypass automatic selection.

```sh
# credentials: ~/.config/parsec4linux/creds.json  {"email": "...", "password": "..."}
python tools/kessel_probe.py auth

# host the desktop (Wayland: approve the "share your screen" prompt once)
python tools/kessel_probe.py ws --answer --port 8000 --fps 30 \
    --name my-linux-host \
    --inject "python3 tools/inject_input.py --desktop 2554x1367" \
    --audio "python3 tools/capture_audio.py" \
    --resolution-cmd "python3 tools/display_mode.py" \
    --capture "nice -n 10 python3 tools/capture_h264.py --source pipewire \
               --cursor hidden --fps 30 --keyint 30 --bitrate 3000"
```

Then connect to `my-linux-host` from any Parsec client.

Notes on the invocation:

- The encode size is **detected**, not specified. `--max-w` / `--max-h` (default
  1920×1080) cap it; `--native-off` restores the old fixed `--width`×`--height`
  behaviour.
- `--desktop WxH` should be your real desktop size. It makes the injected cursor line up
  with the client's own cursor, by declaring the absolute axes at the screen's size so
  the compositor maps them 1:1.
- Drop `--inject` to stream without accepting input, `--audio` to stream silently,
  `--resolution-cmd` to ignore resolution requests (they are then only logged).
- `nice -n 10` runs the encoder at a lower priority than everything else. Under load it
  is the encoder that should wait, not audio capture or the host itself.
- The capture runs under the system `python3` because it needs `gi` (PyGObject), which a
  venv typically lacks; the host itself can run in a venv.
- `python3 tools/inject_input.py --selftest` checks input injection on its own, with no
  client involved — it walks the cursor around a square.
- `--source videotestsrc` streams a test pattern instead, which needs no screen-capture
  permission and is the right way to isolate protocol problems from capture problems.
- `--cursor hidden` leaves the real cursor out of the stream, like Parsec does, so you
  see only the client's own cursor. `embedded` shows both, which is how you check
  that they line up.

## Scope

This is an interoperability project for personal use: running a host on hardware the
vendor doesn't support, talking to the vendor's own client, with the author's own
account. It is not affiliated with or endorsed by Parsec/Unity. Check Parsec's terms
before using it, and don't use it against accounts or machines that aren't yours.
