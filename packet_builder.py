#!/usr/bin/env python3
"""
Packet Builder - a packet crafting tool with a Colasoft-Packet-Builder-style UI.

  * Packet list      : build a list of packets, reorder, copy, delete,
                       edit names and delta times (ms between packets)
  * Decode editor    : tree of protocol layers; double-click a value to edit it
  * Hex editor       : raw bytes; edit and press "Apply Hex"
  * Checksums        : recalculated automatically (or on demand)
  * Import / Export  : .pcap files
  * Send             : send selected / all packets on an interface, with loop
                       count and interval

Sending raw packets needs root or CAP_NET_RAW. Only send on networks and to
hosts you own or are explicitly authorised to test.

Requires: PyQt5, scapy
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time

from PyQt5.QtCore import Qt, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QFontDatabase
from PyQt5.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog,
    QDialogButtonBox, QFileDialog, QFormLayout, QGroupBox, QHeaderView,
    QLabel, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QProgressDialog,
    QPushButton, QRadioButton, QSpinBox, QSplitter, QTableWidget,
    QTableWidgetItem, QToolBar, QToolButton, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from scapy.all import (
    ARP, DNS, DNSQR, ICMP, ICMPv6EchoRequest, IP, IPv6, TCP, UDP, Ether,
    Padding, Raw, conf, get_if_addr, get_if_hwaddr, get_if_list, rdpcap,
    wrpcap,
)
from scapy.packet import NoPayload

try:
    from scapy.fields import ConditionalField, FlagValue
except ImportError:  # very old scapy
    ConditionalField = FlagValue = ()

conf.verb = 0

BCAST = "ff:ff:ff:ff:ff:ff"
TARGET_IP = "192.168.1.1"
MAX_LOOPS = 100000
MIN_DELAY_MS = 1   # floor on spacing between packets when sending

# Fields that scapy fills in automatically when left unset
AUTO_FIELDS = ("chksum", "cksum", "len", "plen", "ihl", "dataofs")

# --------------------------------------------------------------------------
# Packet templates (like the "Add" templates in Colasoft Packet Builder)
# --------------------------------------------------------------------------
TEMPLATES = {
    "ARP Request": lambda mac, ip: (
        Ether(src=mac, dst=BCAST)
        / ARP(op=1, hwsrc=mac, psrc=ip, hwdst="00:00:00:00:00:00", pdst=TARGET_IP)),
    "ARP Reply": lambda mac, ip: (
        Ether(src=mac, dst=BCAST)
        / ARP(op=2, hwsrc=mac, psrc=ip, hwdst="00:00:00:00:00:00", pdst=TARGET_IP)),
    "ICMP Echo Request": lambda mac, ip: (
        Ether(src=mac, dst=BCAST) / IP(src=ip, dst=TARGET_IP) / ICMP()
        / Raw(b"abcdefghijklmnopqrstuvwabcdefghi")),
    "TCP SYN": lambda mac, ip: (
        Ether(src=mac, dst=BCAST) / IP(src=ip, dst=TARGET_IP)
        / TCP(sport=49152, dport=80, flags="S", seq=1000)),
    "TCP HTTP GET": lambda mac, ip: (
        Ether(src=mac, dst=BCAST) / IP(src=ip, dst=TARGET_IP)
        / TCP(sport=49152, dport=80, flags="PA", seq=1001, ack=1)
        / Raw(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")),
    "UDP": lambda mac, ip: (
        Ether(src=mac, dst=BCAST) / IP(src=ip, dst=TARGET_IP)
        / UDP(sport=49152, dport=5000) / Raw(b"Hello")),
    "DNS Query": lambda mac, ip: (
        Ether(src=mac, dst=BCAST) / IP(src=ip, dst=TARGET_IP)
        / UDP(sport=49152, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))),
    "IPv6 ICMPv6 Echo": lambda mac, ip: (
        Ether(src=mac, dst="33:33:00:00:00:01")
        / IPv6(src="fe80::1", dst="ff02::1") / ICMPv6EchoRequest()),
    "Ethernet Frame": lambda mac, ip: (
        Ether(src=mac, dst=BCAST, type=0x88B5) / Raw(bytes(46))),
}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def normalize(pkt):
    """Rebuild a packet from its own bytes so every field is concrete."""
    return pkt.__class__(bytes(pkt))


def strip_auto(pkt, keep=None):
    """Clear auto-computed fields (checksums, lengths) so scapy recalculates."""
    layer = pkt
    while not isinstance(layer, NoPayload):
        for name in AUTO_FIELDS:
            if keep and layer is keep[0] and name == keep[1]:
                continue
            if any(f.name == name for f in layer.fields_desc):
                try:
                    delattr(layer, name)
                except Exception:
                    pass
        layer = layer.payload


def iter_layers(pkt):
    layer = pkt
    while not isinstance(layer, NoPayload):
        yield layer
        layer = layer.payload


def interface_defaults(iface):
    mac, ip = "00:00:00:00:00:00", "192.168.1.100"
    try:
        mac = get_if_hwaddr(iface)
    except Exception:
        pass
    try:
        addr = get_if_addr(iface)
        if addr and addr != "0.0.0.0":
            ip = addr
    except Exception:
        pass
    return mac, ip


def hexdump(data):
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}  {hx:<47}  |{asc}|")
    return "\n".join(lines)


def parse_hexdump(text):
    """Parse text produced by hexdump() (or plain hex bytes) back to bytes."""
    out = bytearray()
    for line in text.splitlines():
        tokens = line.split("|", 1)[0].split()
        if not tokens:
            continue
        if len(tokens[0]) != 2:        # leading offset column
            tokens = tokens[1:]
        for tok in tokens:
            if len(tok) != 2:
                raise ValueError(f"'{tok}' is not a hex byte")
            out.append(int(tok, 16))
    return bytes(out)


def safe_summary(pkt):
    try:
        return pkt.summary()
    except Exception:
        return pkt.__class__.__name__


def is_payload_layer(layer):
    return isinstance(layer, (Raw, Padding))


def field_value_text(layer, f):
    """Return (text, editable) for the Value column."""
    val = layer.getfieldval(f.name)
    if is_payload_layer(layer) and f.name == "load":
        return bytes(val).hex(" "), True
    if val is None:
        return "", True
    if FlagValue and isinstance(val, FlagValue):
        return str(val), True
    if isinstance(val, bool):
        return str(int(val)), True
    if isinstance(val, int):
        if f.__class__.__name__.startswith("X"):
            return hex(val), True
        return str(val), True
    if isinstance(val, bytes):
        return val.decode("utf-8", "replace"), True
    if isinstance(val, str):
        return val, True
    return repr(val), False


def field_description(layer, f, text):
    try:
        desc = str(f.i2repr(layer, layer.getfieldval(f.name)))
    except Exception:
        return ""
    return "" if desc == text else desc


# --------------------------------------------------------------------------
# Privileges: raw sockets need root or CAP_NET_RAW
# --------------------------------------------------------------------------
def has_raw_privilege():
    if not sys.platform.startswith("linux"):
        return True                      # let the OS decide on other platforms
    if os.geteuid() == 0:
        return True
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    return bool(int(line.split()[1], 16) & (1 << 13))  # CAP_NET_RAW
    except OSError:
        pass
    return False


def launch_admin(session_file=None):
    """Start a copy of this program as root through pkexec (graphical prompt).

    Returns (error_message_or_None, Popen_or_None).
    """
    pkexec = shutil.which("pkexec")
    if not pkexec:
        return ("pkexec was not found. Install it with:\n"
                "    sudo apt install policykit-1\n"
                "or start the program with sudo instead.", None)
    keep = ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
            "XDG_SESSION_TYPE", "QT_QPA_PLATFORM")
    cmd = [pkexec, "env"]
    cmd += [f"{k}={os.environ[k]}" for k in keep if k in os.environ]
    cmd += [sys.executable, os.path.abspath(sys.argv[0])]
    if session_file:
        cmd += ["--load", session_file]
    try:
        return None, subprocess.Popen(cmd)
    except OSError as e:
        return str(e), None


# --------------------------------------------------------------------------
# Sending (runs in a worker thread so the UI stays responsive)
# --------------------------------------------------------------------------
class SendWorker(QThread):
    progress = pyqtSignal(int)
    result = pyqtSignal(bool, str)

    def __init__(self, iface, entries, loops, fixed_ms):
        super().__init__()
        self.iface = iface
        self.entries = entries      # list of (packet, delta_ms)
        self.loops = loops
        self.fixed_ms = fixed_ms    # None -> use each packet's delta time
        self._stop = False

    def stop(self):
        self._stop = True

    def _wait(self, ms):
        end = time.monotonic() + max(ms, MIN_DELAY_MS) / 1000.0
        while not self._stop:
            left = end - time.monotonic()
            if left <= 0:
                break
            time.sleep(min(left, 0.05))

    def run(self):
        socks = {}
        sent = 0
        try:
            for _ in range(self.loops):
                for pkt, delta in self.entries:
                    if sent:
                        self._wait(self.fixed_ms if self.fixed_ms is not None else delta)
                    if self._stop:
                        self.result.emit(True, f"Stopped after sending {sent} packet(s).")
                        return
                    kind = "l2" if pkt.haslayer(Ether) else "l3"
                    if kind not in socks:
                        factory = conf.L2socket if kind == "l2" else conf.L3socket
                        socks[kind] = factory(iface=self.iface)
                    socks[kind].send(pkt)
                    sent += 1
                    self.progress.emit(sent)
            self.result.emit(True, f"Sent {sent} packet(s) on {self.iface}.")
        except PermissionError:
            self.result.emit(False, (
                "Permission denied. Sending raw packets needs root or the "
                "CAP_NET_RAW capability.\n\nSent before the error: %d" % sent))
        except Exception as e:
            self.result.emit(False, f"Send failed after {sent} packet(s):\n{e}")
        finally:
            for s in socks.values():
                try:
                    s.close()
                except Exception:
                    pass


class SendDialog(QDialog):
    def __init__(self, parent, n_selected, n_all, iface):
        super().__init__(parent)
        self.setWindowTitle("Send Packets")
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"Interface: <b>{iface}</b>"))

        scope_box = QGroupBox("Packets")
        sv = QVBoxLayout(scope_box)
        self.sel_radio = QRadioButton(f"Selected packet(s) ({n_selected})")
        self.all_radio = QRadioButton(f"All packets ({n_all})")
        sv.addWidget(self.sel_radio)
        sv.addWidget(self.all_radio)
        self.sel_radio.setEnabled(n_selected > 0)
        (self.sel_radio if n_selected else self.all_radio).setChecked(True)
        layout.addWidget(scope_box)

        form = QFormLayout()
        self.loops = QSpinBox()
        self.loops.setRange(1, MAX_LOOPS)
        self.loops.setValue(1)
        form.addRow("Loops (repeat count):", self.loops)
        layout.addLayout(form)

        timing_box = QGroupBox("Timing")
        tv = QVBoxLayout(timing_box)
        self.delta_radio = QRadioButton("Use each packet's delta time")
        self.fixed_radio = QRadioButton("Fixed interval between packets (ms):")
        self.interval = QSpinBox()
        self.interval.setRange(MIN_DELAY_MS, 60000)
        self.interval.setValue(1000)
        self.delta_radio.setChecked(True)
        tv.addWidget(self.delta_radio)
        tv.addWidget(self.fixed_radio)
        tv.addWidget(self.interval)
        layout.addWidget(timing_box)

        self.auth = QCheckBox("I own this network or am authorised to test it")
        layout.addWidget(self.auth)

        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        self.ok_btn = self.buttons.button(QDialogButtonBox.Ok)
        self.ok_btn.setText("Send")
        self.ok_btn.setEnabled(False)
        self.auth.toggled.connect(self.ok_btn.setEnabled)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)

    def send_selected(self):
        return self.sel_radio.isChecked()

    def fixed_ms(self):
        return self.interval.value() if self.fixed_radio.isChecked() else None


# --------------------------------------------------------------------------
# Main window
# --------------------------------------------------------------------------
class PacketItem:
    def __init__(self, name, pkt, delta=1000):
        self.name = name
        self.pkt = pkt
        self.delta = delta


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Packet Builder" + (
            "" if has_raw_privilege() else "  (sending needs administrator rights)"))
        self.resize(1150, 780)
        self._admin_proc = None
        self._admin_timer = None
        self.items = []
        self._updating = False
        self.worker = None
        self.progress_dlg = None
        self._build_ui()
        self.add_template("ICMP Echo Request")

    # ----- UI construction -------------------------------------------------
    def _build_ui(self):
        mono = QFontDatabase.systemFont(QFontDatabase.FixedFont)

        tb = QToolBar("Main")
        tb.setMovable(False)
        self.addToolBar(tb)

        add_btn = QToolButton()
        add_btn.setText("Add \u25BE")
        add_btn.setPopupMode(QToolButton.InstantPopup)
        menu = QMenu(add_btn)
        for name in TEMPLATES:
            menu.addAction(name, lambda checked=False, n=name: self.add_template(n))
        add_btn.setMenu(menu)
        tb.addWidget(add_btn)

        tb.addAction("Copy", self.copy_item)
        tb.addAction("Delete", self.delete_items)
        tb.addAction("Up", lambda: self.move_item(-1))
        tb.addAction("Down", lambda: self.move_item(1))
        tb.addSeparator()
        tb.addAction("Import\u2026", self.import_pcap)
        tb.addAction("Export\u2026", self.export_pcap)
        tb.addSeparator()
        tb.addAction("Checksum", self.recalc_checksums)
        tb.addAction("Send\u2026", self.send_packets)
        tb.addSeparator()
        tb.addWidget(QLabel(" Interface: "))
        self.iface_combo = QComboBox()
        ifaces = get_if_list()
        self.iface_combo.addItems(ifaces)
        non_lo = [i for i in ifaces if i != "lo"]
        if non_lo:
            self.iface_combo.setCurrentText(non_lo[0])
        tb.addWidget(self.iface_combo)
        tb.addSeparator()
        self.auto_chk = QCheckBox("Auto checksum/length")
        self.auto_chk.setChecked(True)
        tb.addWidget(self.auto_chk)

        # Packet list
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["No.", "Name", "Summary", "Length", "Delta (ms)"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.verticalHeader().setVisible(False)
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setColumnWidth(0, 50)
        self.table.setColumnWidth(1, 170)
        self.table.setColumnWidth(3, 70)
        self.table.setColumnWidth(4, 90)
        self.table.itemSelectionChanged.connect(self.on_selection_changed)
        self.table.itemChanged.connect(self.on_table_changed)

        # Decode editor
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Field", "Value", "Description"])
        self.tree.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.tree.setColumnWidth(0, 170)
        self.tree.setColumnWidth(1, 200)
        self.tree.itemDoubleClicked.connect(self.on_tree_double_click)
        self.tree.itemChanged.connect(self.on_tree_changed)
        decode_w = QWidget()
        dv = QVBoxLayout(decode_w)
        dv.setContentsMargins(0, 0, 0, 0)
        dv.addWidget(QLabel("<b>Decode Editor</b> (double-click a value to edit)"))
        dv.addWidget(self.tree)

        # Hex editor
        self.hex_edit = QPlainTextEdit()
        self.hex_edit.setFont(mono)
        self.hex_edit.setLineWrapMode(QPlainTextEdit.NoWrap)
        apply_btn = QPushButton("Apply Hex")
        apply_btn.clicked.connect(self.apply_hex)
        hex_w = QWidget()
        hv = QVBoxLayout(hex_w)
        hv.setContentsMargins(0, 0, 0, 0)
        hv.addWidget(QLabel("<b>Hex Editor</b>"))
        hv.addWidget(self.hex_edit)
        hv.addWidget(apply_btn)

        bottom = QSplitter(Qt.Horizontal)
        bottom.addWidget(decode_w)
        bottom.addWidget(hex_w)
        bottom.setSizes([620, 520])

        main = QSplitter(Qt.Vertical)
        main.addWidget(self.table)
        main.addWidget(bottom)
        main.setSizes([260, 460])
        self.setCentralWidget(main)
        self.statusBar().showMessage("Ready")

    # ----- model helpers ---------------------------------------------------
    def selected_rows(self):
        return sorted({i.row() for i in self.table.selectedIndexes()})

    def current_row(self):
        rows = self.selected_rows()
        return rows[0] if rows else None

    def current_item(self):
        r = self.current_row()
        return self.items[r] if r is not None and r < len(self.items) else None

    def msg(self, text, ms=5000):
        self.statusBar().showMessage(text, ms)

    # ----- table -----------------------------------------------------------
    def refresh_table(self, select=None):
        self._updating = True
        self.table.setRowCount(len(self.items))
        for r, it in enumerate(self.items):
            cells = [str(r + 1), it.name, safe_summary(it.pkt),
                     str(len(bytes(it.pkt))), str(it.delta)]
            for c, text in enumerate(cells):
                cell = QTableWidgetItem(text)
                if c not in (1, 4):
                    cell.setFlags(cell.flags() & ~Qt.ItemIsEditable)
                self.table.setItem(r, c, cell)
        if select is not None and 0 <= select < len(self.items):
            self.table.clearSelection()
            self.table.selectRow(select)
        self._updating = False
        self.show_views(self.current_item())

    def on_selection_changed(self):
        if not self._updating:
            self.show_views(self.current_item())

    def on_table_changed(self, cell):
        if self._updating:
            return
        r, c = cell.row(), cell.column()
        if r >= len(self.items):
            return
        it = self.items[r]
        if c == 1:
            it.name = cell.text()
        elif c == 4:
            try:
                value = int(cell.text())
                if value < 0:
                    raise ValueError
                it.delta = value
            except ValueError:
                self.msg("Delta time must be a non-negative whole number (ms).")
            self._updating = True
            cell.setText(str(it.delta))
            self._updating = False

    # ----- decode / hex views ----------------------------------------------
    def show_views(self, item):
        self._updating = True
        self.tree.clear()
        self.hex_edit.clear()
        if item is not None:
            for idx, layer in enumerate(iter_layers(item.pkt)):
                try:
                    summary = layer.mysummary()
                except Exception:
                    summary = ""
                top = QTreeWidgetItem([layer.name, "", summary])
                font = top.font(0)
                font.setBold(True)
                top.setFont(0, font)
                self.tree.addTopLevelItem(top)
                for f in layer.fields_desc:
                    if ConditionalField and isinstance(f, ConditionalField):
                        try:
                            if not f._evalcond(layer):
                                continue
                        except Exception:
                            continue
                    text, editable = field_value_text(layer, f)
                    child = QTreeWidgetItem(
                        top, [f.name, text, field_description(layer, f, text)])
                    child.setData(0, Qt.UserRole, (idx, f.name))
                    child.setData(1, Qt.UserRole, editable)
                top.setExpanded(True)
            self.hex_edit.setPlainText(hexdump(bytes(item.pkt)))
            self.msg(f"{item.name}: {len(bytes(item.pkt))} bytes", 0)
        self._updating = False
        self.update_status()

    def update_status(self):
        if self.current_item() is None:
            self.statusBar().showMessage(f"{len(self.items)} packet(s)")

    def on_tree_double_click(self, node, col):
        if col == 1 and node.data(0, Qt.UserRole) and node.data(1, Qt.UserRole):
            node.setFlags(node.flags() | Qt.ItemIsEditable)
            self.tree.editItem(node, 1)

    def on_tree_changed(self, node, col):
        if self._updating or col != 1:
            return
        data = node.data(0, Qt.UserRole)
        item = self.current_item()
        if not data or item is None:
            return
        layer_idx, fname = data
        try:
            item.pkt = self.apply_field_edit(item.pkt, layer_idx, fname, node.text(1))
        except Exception as e:
            self.msg(f"Invalid value for '{fname}': {e}")
        self.refresh_table(select=self.current_row())

    def apply_field_edit(self, pkt, layer_idx, fname, text):
        p = normalize(pkt)
        layer = p
        for _ in range(layer_idx):
            layer = layer.payload
        current = layer.getfieldval(fname)
        text = text.strip() if not is_payload_layer(layer) else text
        if is_payload_layer(layer) and fname == "load":
            value = bytes.fromhex("".join(text.split()))
        elif (isinstance(current, int) and not isinstance(current, bool)) or (
                FlagValue and isinstance(current, FlagValue)):
            try:
                value = int(text, 0)
            except ValueError:
                value = text        # enum name or flag letters; scapy resolves it
        else:
            value = text
        layer.setfieldval(fname, value)
        if self.auto_chk.isChecked():
            strip_auto(p, keep=(layer, fname))
        return normalize(p)

    def apply_hex(self):
        item = self.current_item()
        if item is None:
            return
        try:
            data = parse_hexdump(self.hex_edit.toPlainText())
            if not data:
                raise ValueError("no bytes")
            item.pkt = item.pkt.__class__(data)
        except Exception as e:
            self.msg(f"Invalid hex data: {e}")
            return
        self.refresh_table(select=self.current_row())

    # ----- list operations -------------------------------------------------
    def add_template(self, name):
        mac, ip = interface_defaults(self.iface_combo.currentText())
        pkt = normalize(TEMPLATES[name](mac, ip))
        self.items.append(PacketItem(name, pkt))
        self.refresh_table(select=len(self.items) - 1)

    def copy_item(self):
        r = self.current_row()
        if r is None:
            return
        src = self.items[r]
        self.items.insert(r + 1, PacketItem(src.name + " (copy)", normalize(src.pkt), src.delta))
        self.refresh_table(select=r + 1)

    def delete_items(self):
        rows = self.selected_rows()
        if not rows:
            return
        for r in reversed(rows):
            del self.items[r]
        self.refresh_table(select=min(rows[0], len(self.items) - 1))

    def move_item(self, step):
        r = self.current_row()
        if r is None or not 0 <= r + step < len(self.items):
            return
        self.items[r], self.items[r + step] = self.items[r + step], self.items[r]
        self.refresh_table(select=r + step)

    def recalc_checksums(self):
        rows = self.selected_rows() or range(len(self.items))
        for r in rows:
            p = normalize(self.items[r].pkt)
            strip_auto(p)
            self.items[r].pkt = normalize(p)
        self.refresh_table(select=self.current_row())
        self.msg("Checksums and lengths recalculated.")

    # ----- pcap import / export --------------------------------------------
    def import_pcap(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Import packets", "", "Capture files (*.pcap *.cap);;All files (*)")
        if path:
            self.load_pcap_file(path)

    def load_pcap_file(self, path, replace=False):
        try:
            pkts = rdpcap(path)
        except Exception as e:
            QMessageBox.critical(self, "Import failed", str(e))
            return
        if replace:
            self.items = []
        limit = 10000
        prev = None
        for i, pkt in enumerate(pkts[:limit]):
            t = float(pkt.time)
            delta = 0 if prev is None else max(0, int(round((t - prev) * 1000)))
            prev = t
            self.items.append(PacketItem(f"Packet {i + 1}", pkt, delta))
        extra = f" (first {limit} of {len(pkts)})" if len(pkts) > limit else ""
        self.refresh_table(select=len(self.items) - 1)
        self.msg(f"Imported {min(len(pkts), limit)} packet(s){extra}.")

    def export_pcap(self):
        if not self.items:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export packets", "packets.pcap", "PCAP files (*.pcap)")
        if not path:
            return
        try:
            count = self.save_pcap_file(path)
        except Exception as e:
            QMessageBox.critical(self, "Export failed", str(e))
            return
        self.msg(f"Exported {count} packet(s) to {path}")

    def save_pcap_file(self, path):
        t = time.time()
        out = []
        for n, it in enumerate(self.items):
            p = normalize(it.pkt)
            if n:
                t += it.delta / 1000.0
            p.time = t
            out.append(p)
        wrpcap(path, out)
        return len(out)

    # ----- sending ---------------------------------------------------------
    def send_packets(self):
        if not self.items:
            return
        if self.worker is not None and self.worker.isRunning():
            self.msg("A send is already in progress.")
            return
        if not has_raw_privilege():
            self.offer_admin_relaunch()
            return
        iface = self.iface_combo.currentText()
        if not iface:
            QMessageBox.warning(self, "No interface", "No network interface available.")
            return
        sel = self.selected_rows()
        dlg = SendDialog(self, len(sel), len(self.items), iface)
        if dlg.exec_() != QDialog.Accepted:
            return
        rows = sel if dlg.send_selected() else list(range(len(self.items)))
        entries = [(normalize(self.items[r].pkt), self.items[r].delta) for r in rows]
        if (iface != "lo" and "lo" in get_if_list() and entries and all(
                p.haslayer(IP) and p[IP].dst.startswith("127.") for p, _ in entries)):
            iface = "lo"    # loopback traffic never leaves through a real NIC
            self.msg("Destination is 127.x.x.x, so sending on the 'lo' interface.")
        loops = dlg.loops.value()
        total = len(entries) * loops

        self.worker = SendWorker(iface, entries, loops, dlg.fixed_ms())
        self.progress_dlg = QProgressDialog("Sending packets\u2026", "Stop", 0, total, self)
        self.progress_dlg.setWindowTitle("Sending")
        self.progress_dlg.setWindowModality(Qt.WindowModal)
        self.progress_dlg.setMinimumDuration(0)
        self.progress_dlg.setValue(0)
        self.progress_dlg.canceled.connect(self.worker.stop)
        self.worker.progress.connect(self.progress_dlg.setValue)
        self.worker.result.connect(self.on_send_result)
        self.worker.start()

    def on_send_result(self, ok, message):
        if self.progress_dlg is not None:
            self.progress_dlg.reset()
        if ok:
            self.msg(message, 8000)
        else:
            QMessageBox.critical(self, "Send failed", message)

    def offer_admin_relaunch(self):
        answer = QMessageBox.question(
            self, "Administrator rights needed",
            "Sending raw packets needs administrator rights.\n\n"
            "Restart Packet Builder with administrator rights now?\n"
            "Your packet list will be kept.",
            QMessageBox.Yes | QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        session = os.path.join(tempfile.gettempdir(), f"packet_builder_{os.getpid()}.pcap")
        try:
            self.save_pcap_file(session)
            os.chmod(session, 0o644)
        except Exception:
            session = None
        error, proc = launch_admin(session)
        if error:
            QMessageBox.warning(self, "Could not restart", error)
            return
        self._admin_proc = proc
        self.hide()
        self._admin_timer = QTimer(self)
        self._admin_timer.timeout.connect(self._check_admin_proc)
        self._admin_timer.start(500)

    def _check_admin_proc(self):
        rc = self._admin_proc.poll()
        if rc is None:
            return                      # elevated copy is still running
        self._admin_timer.stop()
        if rc == 0:
            QApplication.quit()         # user closed the elevated copy
        else:
            self.show()
            QMessageBox.warning(
                self, "Not started",
                "Administrator authorisation was cancelled or failed, "
                "so sending is still unavailable.")

    def closeEvent(self, event):
        if self.worker is not None and self.worker.isRunning():
            self.worker.stop()
            self.worker.wait(2000)
        super().closeEvent(event)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = MainWindow()
    if "--load" in sys.argv:
        try:
            window.load_pcap_file(sys.argv[sys.argv.index("--load") + 1], replace=True)
        except IndexError:
            pass
    window.show()
    sys.exit(app.exec_())
