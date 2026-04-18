# CLAUDE.md

## Project overview

Real-time network connection monitor for GNOME desktop (Debian/Wayland). Two components: a C daemon that collects network data and a GNOME Shell extension that displays it as a panel indicator and transparent desktop overlay.

## Build and test

```
make                        # builds daemon/netmond
./daemon/netmond &          # run daemon in background
# verify JSON output:
python3 -c "
import socket, json, os
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(os.environ['XDG_RUNTIME_DIR'] + '/netmond.sock')
data = b''
while True:
    chunk = s.recv(4096)
    if not chunk: break
    data += chunk
s.close()
print(json.dumps(json.loads(data), indent=2))
"
kill %1                     # stop daemon
```

## Install

```
make install-daemon         # copies binary, enables systemd user service
make install-extension      # copies extension to GNOME extensions dir
gnome-extensions enable netmon@xecaz
make uninstall              # removes everything
```

## Architecture

### Daemon (`daemon/netmond.c`, ~780 lines)

Single-file C, no external dependencies. Compiles with `gcc -O2 -lpthread`.

- **Connection collector**: parses `/proc/net/{tcp,tcp6,udp,udp6}` for active connections (hex addresses, ports, state, inode)
- **PID mapper**: scans `/proc/[pid]/fd/` readlinks to map socket inodes to PIDs, reads `/proc/[pid]/comm` for process names
- **Bandwidth tracker**: parses `/proc/net/dev` for per-interface rx/tx byte counters, computes delta rates
- **NETLINK SOCK_DIAG**: queries per-connection `tcp_info` for `tcpi_bytes_sent`/`tcpi_bytes_received`; falls back to aggregate-only if unavailable
- **DNS resolver**: 2-thread pool using `getnameinfo()`, mutex-protected cache with 300s TTL
- **Connection differ**: detects new/closed connections, appends to 64-entry circular log ring
- **Unix socket server**: `$XDG_RUNTIME_DIR/netmond.sock`, accepts connection, writes JSON, closes. Main loop uses `poll()` with 1.5s tick.

### GNOME Shell Extension (`extension/netmon@xecaz/`)

ESM format targeting GNOME 45-48.

- **Panel indicator**: `PanelMenu.Button` with `St.Label` showing `↑ tx ↓ rx` bandwidth. Dropdown menu has overlay positioning, width, and visibility controls
- **Desktop overlay**: `St.BoxLayout` added to `_backgroundGroup` (below windows, above wallpaper). Draggable. Shows top connections sorted by bandwidth + color-coded open/close event log (green = open, red = close)
- **Overlay toggle**: "Show/Hide overlay" menu item in panel dropdown. Hides/shows the desktop overlay while keeping the panel bandwidth readout active. Visibility state persisted in config
- **Polling**: `Gio.SocketClient` + `Gio.UnixSocketAddress`, 2s interval via `GLib.timeout_add_seconds`
- **Offline handling**: shows `↑ -- ↓ --` in panel, hides overlay when daemon unreachable
- **Config**: `~/.config/netmon.json` stores position (`x`, `y`), `width`, and `visible` state. Saved on drag-end, menu changes
- **Cleanup**: `disable()` removes all timers, destroys all widgets (required for lock screen)

## IPC protocol

JSON over Unix socket. Single request-response: connect, read full JSON, connection closes.

```json
{
  "timestamp": <epoch_ms>,
  "aggregate": { "rx_rate": <bytes/s>, "tx_rate": <bytes/s> },
  "connections": [
    { "pid": int, "comm": str, "proto": "tcp"|"udp",
      "remote": str, "remote_ip": str, "remote_port": int,
      "state": str, "rx_rate": int, "tx_rate": int }
  ],
  "log": [
    { "ts": <epoch_ms>, "event": "open"|"close",
      "comm": str, "remote": "host:port", "proto": str }
  ]
}
```

## Key details

- SOCK_DIAG needs `CAP_NET_ADMIN` for byte counters on other users' sockets — works fine for own-user processes
- `/proc/[pid]/fd` only readable for own-user processes
- LISTEN sockets and zero-address connections are filtered out
- Extension falls back to `Main.uiGroup.add_child()` if `addChrome` doesn't support `affectsInputRegion`
