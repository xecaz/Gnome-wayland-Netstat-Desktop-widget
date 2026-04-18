import GLib from 'gi://GLib';
import Gio from 'gi://Gio';
import St from 'gi://St';
import Clutter from 'gi://Clutter';
import Meta from 'gi://Meta';
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
import * as PanelMenu from 'resource:///org/gnome/shell/ui/panelMenu.js';
import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';

const POLL_INTERVAL_SEC = 2;
const MAX_CONN_LINES = 12;
const MAX_LOG_LINES = 8;
const CONFIG_FILE = GLib.get_user_config_dir() + '/netmon.json';

// Column widths for alignment
const COL_COMM = 15;
const COL_HOST = 28;
const COL_RATE = 10;

const DEFAULT_CONFIG = {
    x: -1,           // -1 means auto (right side)
    y: 60,
    width: 620,      // overlay width in pixels
    visible: true,   // overlay visibility
};

function formatRate(bytesPerSec) {
    if (bytesPerSec >= 1048576)
        return `${(bytesPerSec / 1048576).toFixed(1)} MB/s`;
    if (bytesPerSec >= 1024)
        return `${(bytesPerSec / 1024).toFixed(0)} KB/s`;
    return `${bytesPerSec} B/s`;
}

function truncStr(s, maxLen) {
    if (s.length <= maxLen) return s;
    return s.substring(0, maxLen - 1) + '\u2026';
}

function loadConfig() {
    try {
        const [ok, contents] = GLib.file_get_contents(CONFIG_FILE);
        if (ok) {
            const saved = JSON.parse(new TextDecoder().decode(contents));
            return { ...DEFAULT_CONFIG, ...saved };
        }
    } catch (_e) { /* use defaults */ }
    return { ...DEFAULT_CONFIG };
}

function saveConfig(cfg) {
    try {
        const json = JSON.stringify(cfg, null, 2);
        GLib.file_set_contents(CONFIG_FILE, json);
    } catch (_e) { /* ignore */ }
}

export default class NetMonExtension extends Extension {
    _indicator = null;
    _panelLabel = null;
    _overlay = null;
    _timerId = null;
    _sockPath = null;
    _dragging = false;
    _dragStartX = 0;
    _dragStartY = 0;
    _dragActorX = 0;
    _dragActorY = 0;
    _config = null;
    _overlayVisible = true;
    _toggleItem = null;
    _buttonPressId = 0;
    _buttonReleaseId = 0;
    _motionId = 0;

    enable() {
        const runtimeDir = GLib.getenv('XDG_RUNTIME_DIR') || '/tmp';
        this._sockPath = `${runtimeDir}/netmond.sock`;
        this._config = loadConfig();

        // Panel indicator with dropdown menu
        this._indicator = new PanelMenu.Button(0.0, 'NetMon', false);
        this._panelLabel = new St.Label({
            text: '\u2191 -- \u2193 --',
            style_class: 'netmon-panel-label',
            y_align: Clutter.ActorAlign.CENTER,
        });
        this._indicator.add_child(this._panelLabel);

        // Menu items for positioning
        const resetItem = new PopupMenu.PopupMenuItem('Reset position (right side)');
        resetItem.connect('activate', () => {
            const monitor = Main.layoutManager.primaryMonitor;
            if (monitor && this._overlay) {
                this._config.x = monitor.x + monitor.width - this._config.width - 20;
                this._config.y = 60;
                this._overlay.set_position(this._config.x, this._config.y);
                saveConfig(this._config);
            }
        });
        this._indicator.menu.addMenuItem(resetItem);

        const leftItem = new PopupMenu.PopupMenuItem('Move to left side');
        leftItem.connect('activate', () => {
            if (this._overlay) {
                this._config.x = 20;
                this._config.y = 60;
                this._overlay.set_position(this._config.x, this._config.y);
                saveConfig(this._config);
            }
        });
        this._indicator.menu.addMenuItem(leftItem);

        this._indicator.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        const widths = [480, 560, 620, 720, 840];
        const widthItem = new PopupMenu.PopupSubMenuMenuItem(`Width: ${this._config.width}px`);
        for (const w of widths) {
            const item = new PopupMenu.PopupMenuItem(`${w}px${w === this._config.width ? ' \u2713' : ''}`);
            item.connect('activate', () => {
                this._config.width = w;
                if (this._overlay) this._overlay.set_width(w);
                widthItem.label.set_text(`Width: ${w}px`);
                // Recalculate position if on right side
                const monitor = Main.layoutManager.primaryMonitor;
                if (monitor && this._overlay) {
                    const maxX = monitor.x + monitor.width - w - 20;
                    if (this._overlay.x > maxX) {
                        this._config.x = maxX;
                        this._overlay.set_x(maxX);
                    }
                }
                saveConfig(this._config);
            });
            widthItem.menu.addMenuItem(item);
        }
        this._indicator.menu.addMenuItem(widthItem);

        this._indicator.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());

        this._overlayVisible = this._config.visible;
        this._toggleItem = new PopupMenu.PopupMenuItem(
            this._overlayVisible ? 'Hide overlay' : 'Show overlay'
        );
        this._toggleItem.connect('activate', () => {
            this._overlayVisible = !this._overlayVisible;
            this._toggleItem.label.set_text(
                this._overlayVisible ? 'Hide overlay' : 'Show overlay'
            );
            if (this._overlay)
                this._overlay.visible = this._overlayVisible;
            this._config.visible = this._overlayVisible;
            saveConfig(this._config);
        });
        this._indicator.menu.addMenuItem(this._toggleItem);

        Main.panel.addToStatusArea('netmon', this._indicator);

        // Calculate initial position
        const monitor = Main.layoutManager.primaryMonitor;
        let startX = this._config.x;
        if (startX < 0 && monitor)
            startX = monitor.x + monitor.width - this._config.width - 20;

        // Desktop overlay
        this._overlay = new St.BoxLayout({
            style_class: 'netmon-overlay',
            vertical: true,
            reactive: true,
            can_focus: false,
            track_hover: false,
            x: startX,
            y: this._config.y,
            width: this._config.width,
        });

        // Drag support
        this._buttonPressId = this._overlay.connect('button-press-event', (_actor, event) => {
            if (event.get_button() !== 1) return Clutter.EVENT_PROPAGATE;
            this._dragging = true;
            const [sx, sy] = event.get_coords();
            this._dragStartX = sx;
            this._dragStartY = sy;
            this._dragActorX = this._overlay.x;
            this._dragActorY = this._overlay.y;
            return Clutter.EVENT_STOP;
        });

        this._buttonReleaseId = this._overlay.connect('button-release-event', (_actor, event) => {
            if (event.get_button() !== 1 || !this._dragging) return Clutter.EVENT_PROPAGATE;
            this._dragging = false;
            this._config.x = this._overlay.x;
            this._config.y = this._overlay.y;
            saveConfig(this._config);
            return Clutter.EVENT_STOP;
        });

        this._motionId = this._overlay.connect('motion-event', (_actor, event) => {
            if (!this._dragging) return Clutter.EVENT_PROPAGATE;
            const [mx, my] = event.get_coords();
            this._overlay.set_position(
                this._dragActorX + (mx - this._dragStartX),
                this._dragActorY + (my - this._dragStartY)
            );
            return Clutter.EVENT_STOP;
        });

        // Add to the background group — below all windows, above wallpaper
        Main.layoutManager._backgroundGroup.add_child(this._overlay);

        this._overlay.visible = false;  // hidden until first successful poll

        // Start polling
        this._timerId = GLib.timeout_add_seconds(
            GLib.PRIORITY_DEFAULT,
            POLL_INTERVAL_SEC,
            () => {
                this._poll();
                return GLib.SOURCE_CONTINUE;
            }
        );

        // Initial poll
        this._poll();
    }

    disable() {
        if (this._timerId !== null) {
            GLib.source_remove(this._timerId);
            this._timerId = null;
        }

        if (this._overlay) {
            if (this._buttonPressId) this._overlay.disconnect(this._buttonPressId);
            if (this._buttonReleaseId) this._overlay.disconnect(this._buttonReleaseId);
            if (this._motionId) this._overlay.disconnect(this._motionId);
            this._buttonPressId = 0;
            this._buttonReleaseId = 0;
            this._motionId = 0;

            Main.layoutManager._backgroundGroup.remove_child(this._overlay);
            this._overlay.destroy();
            this._overlay = null;
        }

        if (this._indicator) {
            this._indicator.destroy();
            this._indicator = null;
            this._panelLabel = null;
            this._toggleItem = null;
        }
    }

    _poll() {
        const addr = Gio.UnixSocketAddress.new(this._sockPath);
        const client = new Gio.SocketClient();

        try {
            const conn = client.connect(addr, null);
            const input = conn.get_input_stream();
            const dataInput = new Gio.DataInputStream({ base_stream: input });

            let jsonStr = '';
            let chunk;
            while (true) {
                try {
                    chunk = dataInput.read_line_utf8(null)[0];
                    if (chunk === null) break;
                    jsonStr += chunk + '\n';
                } catch (_e) {
                    break;
                }
            }
            conn.close(null);

            if (jsonStr.trim()) {
                const data = JSON.parse(jsonStr.trim());
                this._update(data);
            }
        } catch (_e) {
            this._showOffline();
        }
    }

    _update(data) {
        // Update panel label
        const rxRate = formatRate(data.aggregate?.rx_rate || 0);
        const txRate = formatRate(data.aggregate?.tx_rate || 0);
        if (this._panelLabel)
            this._panelLabel.set_text(`\u2191 ${txRate} \u2193 ${rxRate}`);

        // Update overlay
        if (!this._overlay) return;

        this._overlay.destroy_all_children();
        this._overlay.visible = this._overlayVisible;

        // Header
        const hdrText = `\u2191 ${txRate}  \u2193 ${rxRate}  \u2502  ${data.connections?.length || 0} connections`;
        this._overlay.add_child(new St.Label({
            text: hdrText,
            style_class: 'netmon-header',
        }));

        // Column header
        const colHdr = `  ${'PROCESS'.padEnd(COL_COMM)} ${'REMOTE'.padEnd(COL_HOST)} ${'UP'.padStart(COL_RATE)} ${'DOWN'.padStart(COL_RATE)}`;
        this._overlay.add_child(new St.Label({
            text: colHdr,
            style_class: 'netmon-col-header',
        }));

        // Active connections (top by bandwidth)
        const conns = (data.connections || [])
            .sort((a, b) => (b.rx_rate + b.tx_rate) - (a.rx_rate + a.tx_rate))
            .slice(0, MAX_CONN_LINES);

        for (const c of conns) {
            const rx = formatRate(c.rx_rate || 0);
            const tx = formatRate(c.tx_rate || 0);
            const comm = truncStr(c.comm || '?', COL_COMM);
            const host = truncStr(c.remote || c.remote_ip || '?', COL_HOST);
            const text = `  ${comm.padEnd(COL_COMM)} ${host.padEnd(COL_HOST)} ${tx.padStart(COL_RATE)} ${rx.padStart(COL_RATE)}`;
            this._overlay.add_child(new St.Label({
                text: text,
                style_class: 'netmon-line',
            }));
        }

        // Log entries (most recent first)
        const logs = (data.log || []).slice(-MAX_LOG_LINES).reverse();
        if (logs.length > 0) {
            this._overlay.add_child(new St.Label({
                text: '  \u2500\u2500 recent events \u2500\u2500',
                style_class: 'netmon-separator',
            }));

            for (const entry of logs) {
                const ts = new Date(entry.ts).toLocaleTimeString();
                const ev = entry.event === 'open' ? '+' : '\u2013';
                const comm = truncStr(entry.comm || '?', COL_COMM);
                const remote = truncStr(entry.remote || '', COL_HOST);
                const text = `  ${ts}  ${ev} ${comm.padEnd(COL_COMM)} ${remote}`;
                const styleClass = entry.event === 'open' ? 'netmon-line-open' :
                                   entry.event === 'close' ? 'netmon-line-close' :
                                   'netmon-line';
                this._overlay.add_child(new St.Label({
                    text: text,
                    style_class: styleClass,
                }));
            }
        }
    }

    _showOffline() {
        if (this._panelLabel)
            this._panelLabel.set_text('\u2191 -- \u2193 --');

        if (!this._overlay) return;
        this._overlay.destroy_all_children();
        this._overlay.visible = false;
    }
}
