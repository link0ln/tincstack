"""
transports_panel.py — editor for the transport / circumvention options
(backend/transports.py is the schema; this is only the widgets).

`load(options)` fills the widgets from the file's values (daemon defaults for
absent keys); `changes()` returns exactly the keys the user changed, so the
save path writes nothing else (the daemon owns the file and its defaults).
"""

from __future__ import annotations

from typing import Any

from PySide6 import QtCore, QtWidgets

import transports as tr


class TransportsPanel(QtWidgets.QWidget):
    changed = QtCore.Signal()

    def __init__(self, parent: QtWidgets.QWidget | None = None) -> None:
        super().__init__(parent)
        self._loaded: dict[str, Any] = {}
        root = QtWidgets.QVBoxLayout(self)

        # -- negotiation: accept list + dial preference --
        neg = QtWidgets.QGroupBox("Transport negotiation  (ARCHITECTURE §4 — one side's tick is enough)")
        ng = QtWidgets.QGridLayout(neg)
        ng.addWidget(QtWidgets.QLabel("<b>Accept</b> (Transports) — what this node's listener answers:"), 0, 0)
        ng.addWidget(QtWidgets.QLabel("<b>Prefer</b> (PreferredTransports) — what this node dials, in order:"), 0, 1)
        self.accept: dict[str, QtWidgets.QCheckBox] = {}
        abox = QtWidgets.QVBoxLayout()
        for c in tr.CARRIERS:
            cb = QtWidgets.QCheckBox(c)
            cb.setToolTip(tr.CARRIER_HELP[c])
            cb.toggled.connect(self.changed)
            self.accept[c] = cb
            abox.addWidget(cb)
        abox.addStretch()
        ng.addLayout(abox, 1, 0)
        pbox = QtWidgets.QHBoxLayout()
        self.prefer = QtWidgets.QListWidget()
        self.prefer.setToolTip("Checked carriers are tried top to bottom; the first one in the peer's "
                               "accept list wins. Tick 'quic' and move it up to prefer QUIC.")
        for c in tr.PREFER_CARRIERS:
            it = QtWidgets.QListWidgetItem(c)
            it.setFlags(it.flags() | QtCore.Qt.ItemIsUserCheckable)
            it.setCheckState(QtCore.Qt.Unchecked)
            it.setToolTip(tr.CARRIER_HELP[c])
            self.prefer.addItem(it)
        self.prefer.itemChanged.connect(lambda _it: self.changed.emit())
        pbox.addWidget(self.prefer)
        ud = QtWidgets.QVBoxLayout()
        self.up_btn = QtWidgets.QPushButton("▲")
        self.down_btn = QtWidgets.QPushButton("▼")
        self.up_btn.clicked.connect(lambda: self._move(-1))
        self.down_btn.clicked.connect(lambda: self._move(+1))
        ud.addWidget(self.up_btn)
        ud.addWidget(self.down_btn)
        ud.addStretch()
        pbox.addLayout(ud)
        ng.addLayout(pbox, 1, 1)
        root.addWidget(neg)

        # -- multipath / multi-WAN --
        mp = QtWidgets.QGroupBox("Multipath && Multi-WAN (application-level multi-flow / multi-interface)")
        mf = QtWidgets.QFormLayout(mp)
        mp_row = QtWidgets.QHBoxLayout()
        self.multipath_mode = QtWidgets.QComboBox()
        self.multipath_mode.setToolTip(tr.SPEC_BY_NAME["MultipathMode"].help)
        for m in tr.MULTIPATH_MODES:
            self.multipath_mode.addItem(m)
        self.multipath_desc = QtWidgets.QLabel("")
        self.multipath_desc.setStyleSheet("color:#9aa0a6;")
        self.multipath_mode.currentTextChanged.connect(self._on_multipath_mode_changed)
        mp_row.addWidget(self.multipath_mode)
        mp_row.addWidget(self.multipath_desc, stretch=1)
        mf.addRow("MultipathMode:", mp_row)

        mp_conn_spec = tr.SPEC_BY_NAME["MultipathConnections"]
        self.multipath_conns = QtWidgets.QSpinBox()
        self.multipath_conns.setRange(mp_conn_spec.minimum, mp_conn_spec.maximum)
        self.multipath_conns.setToolTip(mp_conn_spec.help)
        self.multipath_conns.valueChanged.connect(self.changed)
        mf.addRow("MultipathConnections:", self.multipath_conns)

        self.multipath_iface = QtWidgets.QLineEdit()
        self.multipath_iface.setPlaceholderText("iface[:ip[:weight[:backup[:mark]]]]  (e.g. Ethernet:192.168.1.2:100:0)")
        self.multipath_iface.setToolTip(tr.SPEC_BY_NAME["MultipathInterface"].help)
        self.multipath_iface.textChanged.connect(self.changed)
        mf.addRow("MultipathInterface:", self.multipath_iface)

        self.tcp_auto_pacing = QtWidgets.QCheckBox("AIMD auto TCP pacing ceiling (default on, 15m +10% canary)")
        self.tcp_auto_pacing.setToolTip(tr.SPEC_BY_NAME["TcpAutoPacing"].help)
        self.tcp_auto_pacing.toggled.connect(self.changed)
        mf.addRow("TcpAutoPacing:", self.tcp_auto_pacing)

        self.tcp_max_pacing = QtWidgets.QSpinBox()
        self.tcp_max_pacing.setRange(0, 250_000_000)
        self.tcp_max_pacing.setSingleStep(500_000)
        self.tcp_max_pacing.setSpecialValueText("unlimited (0)")
        self.tcp_max_pacing.setSuffix(" B/s")
        self.tcp_max_pacing.setToolTip(tr.SPEC_BY_NAME["TcpMaxPacingRate"].help)
        self.tcp_max_pacing.valueChanged.connect(self.changed)
        mf.addRow("TcpMaxPacingRate:", self.tcp_max_pacing)

        self.exit_node = QtWidgets.QLineEdit()
        self.exit_node.setPlaceholderText("auto or peer name (e.g. euvds)")
        self.exit_node.setToolTip(tr.SPEC_BY_NAME["ExitNode"].help)
        self.exit_node.textChanged.connect(self.changed)
        mf.addRow("ExitNode:", self.exit_node)
        root.addWidget(mp)

        # -- obfs --
        obfs = QtWidgets.QGroupBox("Obfuscated UDP (carrier 'obfs')")
        of = QtWidgets.QFormLayout(obfs)
        self.spins: dict[str, QtWidgets.QSpinBox] = {}
        for name in ("ObfsJunkPacketCount", "ObfsJunkPacketMinSize", "ObfsJunkPacketMaxSize",
                     "ObfsInitHeaderJunkSize"):
            spec = tr.SPEC_BY_NAME[name]
            sb = QtWidgets.QSpinBox()
            sb.setRange(spec.minimum, spec.maximum)
            sb.setToolTip(spec.help)
            sb.valueChanged.connect(self.changed)
            self.spins[name] = sb
            of.addRow(name + ":", sb)
        self.magic = QtWidgets.QLineEdit()
        self.magic.setPlaceholderText("0 = off, or 32-bit int 1..2147483647")
        self.magic.setToolTip(tr.SPEC_BY_NAME["ObfsInitMagicHeader"].help)
        self.magic.textChanged.connect(self.changed)
        of.addRow("ObfsInitMagicHeader:", self.magic)
        root.addWidget(obfs)

        # -- https front --
        https = QtWidgets.QGroupBox("HTTPS front (carrier 'https'; the decoy on the listen port is default-on)")
        hf = QtWidgets.QFormLayout(https)
        self.https_port = QtWidgets.QSpinBox()
        self.https_port.setRange(-1, 65535)
        self.https_port.setSpecialValueText("auto (off on leaf / 443 on server)")
        self.https_port.setToolTip(tr.SPEC_BY_NAME["HttpsPort"].help)
        self.https_port.valueChanged.connect(self.changed)
        hf.addRow("HttpsPort:", self.https_port)
        self.https_proxy_proto = QtWidgets.QCheckBox("Expect HAProxy PROXY protocol v1/v2 on HttpsPort (behind local reverse proxy)")
        self.https_proxy_proto.setToolTip(tr.SPEC_BY_NAME["HttpsProxyProtocol"].help)
        self.https_proxy_proto.stateChanged.connect(self.changed)
        hf.addRow("", self.https_proxy_proto)
        self.paths: dict[str, QtWidgets.QLineEdit] = {}
        for name in ("TlsCert", "TlsKey", "HttpsDecoyRoot"):
            row = QtWidgets.QHBoxLayout()
            le = QtWidgets.QLineEdit()
            le.setPlaceholderText(tr.SPEC_BY_NAME[name].help)
            le.textChanged.connect(self.changed)
            b = QtWidgets.QPushButton("…")
            b.setFixedWidth(28)
            b.clicked.connect(lambda _c, n=name: self._browse(n))
            row.addWidget(le, stretch=1)
            row.addWidget(b)
            self.paths[name] = le
            hf.addRow(name + ":", row)
        self.decoy_upstream = QtWidgets.QLineEdit()
        self.decoy_upstream.setPlaceholderText(tr.SPEC_BY_NAME["HttpsDecoyUpstream"].help)
        self.decoy_upstream.textChanged.connect(self.changed)
        hf.addRow("HttpsDecoyUpstream:", self.decoy_upstream)
        root.addWidget(https)

        # -- quic --
        quic = QtWidgets.QGroupBox("QUIC (carrier 'quic'; certificate shared with the HTTPS front)")
        qf = QtWidgets.QFormLayout(quic)
        self.quic_port = QtWidgets.QSpinBox()
        self.quic_port.setRange(-1, 65535)
        self.quic_port.setSpecialValueText("auto (off on leaf / 443 on server)")
        self.quic_port.setToolTip(tr.SPEC_BY_NAME["QuicPort"].help)
        self.quic_port.valueChanged.connect(self.changed)
        qf.addRow("QuicPort:", self.quic_port)
        root.addWidget(quic)
        root.addStretch()
        self.load({})

    # -- helpers --
    def _on_multipath_mode_changed(self, mode: str) -> None:
        m = (mode or "off").strip().lower()
        self.multipath_desc.setText(tr.MULTIPATH_MODE_HELP.get(m, ""))
        self.changed.emit()

    def _browse(self, name: str) -> None:
        path, _ = QtWidgets.QFileDialog.getOpenFileName(self, name) if name != "HttpsDecoyRoot" \
            else (QtWidgets.QFileDialog.getExistingDirectory(self, name), "")
        if path:
            self.paths[name].setText(path)

    def _move(self, delta: int) -> None:
        r = self.prefer.currentRow()
        if r < 0 or not (0 <= r + delta < self.prefer.count()):
            return
        it = self.prefer.takeItem(r)
        self.prefer.insertItem(r + delta, it)
        self.prefer.setCurrentRow(r + delta)
        self.changed.emit()

    def _set_prefer(self, order: list[str]) -> None:
        """Rebuild the preference list: checked carriers in `order` first, then
        the rest unchecked in canonical order."""
        self.prefer.blockSignals(True)
        self.prefer.clear()
        for c in list(order) + [c for c in tr.PREFER_CARRIERS if c not in order]:
            if c not in tr.PREFER_CARRIERS:
                continue
            it = QtWidgets.QListWidgetItem(c)
            it.setFlags(it.flags() | QtCore.Qt.ItemIsUserCheckable)
            it.setCheckState(QtCore.Qt.Checked if c in order else QtCore.Qt.Unchecked)
            it.setToolTip(tr.CARRIER_HELP[c])
            self.prefer.addItem(it)
        self.prefer.blockSignals(False)

    # -- public API --
    def load(self, options: dict) -> None:
        self._loaded = dict(options)
        eff = tr.effective(options)
        self.blockSignals(True)
        for c, cb in self.accept.items():
            cb.setChecked(c in eff["Transports"])
        self._set_prefer(eff["PreferredTransports"])
        mp_mode = str(eff.get("MultipathMode", "off") or "off").strip().lower()
        idx = self.multipath_mode.findText(mp_mode)
        self.multipath_mode.setCurrentIndex(idx if idx >= 0 else 0)
        self.multipath_desc.setText(tr.MULTIPATH_MODE_HELP.get(self.multipath_mode.currentText(), ""))
        mp_conns = eff.get("MultipathConnections", 1)
        self.multipath_conns.setValue(int(mp_conns) if str(mp_conns).lstrip("-").isdigit() else 1)
        self.multipath_iface.setText(str(eff.get("MultipathInterface") or ""))
        auto_p = tr._as_bool(eff.get("TcpAutoPacing", True))
        self.tcp_auto_pacing.setChecked(True if auto_p is None else auto_p)
        max_p = eff.get("TcpMaxPacingRate", 0)
        self.tcp_max_pacing.setValue(int(max_p) if str(max_p).lstrip("-").isdigit() else 0)
        self.exit_node.setText(str(eff.get("ExitNode") or ""))
        for name, sb in self.spins.items():
            v = eff[name]
            sb.setValue(int(v) if str(v).lstrip("-").isdigit() else sb.minimum())
        self.magic.setText(str(eff["ObfsInitMagicHeader"]))
        hp_raw = str(eff["HttpsPort"]).strip()
        self.https_port.setValue(int(hp_raw) if hp_raw.isdigit() else -1)
        hpp = tr._as_bool(eff.get("HttpsProxyProtocol", False))
        self.https_proxy_proto.setChecked(False if hpp is None else hpp)
        for name, le in self.paths.items():
            le.setText(str(eff[name] or ""))
        self.decoy_upstream.setText(str(eff["HttpsDecoyUpstream"] or ""))
        qp_raw = str(eff["QuicPort"]).strip()
        self.quic_port.setValue(int(qp_raw) if qp_raw.isdigit() else -1)
        self.blockSignals(False)

    def preferred(self) -> list[str]:
        out = []
        for i in range(self.prefer.count()):
            it = self.prefer.item(i)
            if it.checkState() == QtCore.Qt.Checked:
                out.append(it.text())
        return out

    def set_prefer_quic(self, on: bool) -> None:
        """The 'tick QUIC' knob (decision 2): put quic first in the dial
        preference (keeping plain as the fallback) or drop it."""
        order = [c for c in self.preferred() if c != "quic"]
        if on:
            order = ["quic"] + order
            if "plain" not in order:
                order.append("plain")
        self._set_prefer(order or ["plain"])
        self.changed.emit()

    def edited(self) -> dict[str, Any]:
        """Every transport option as the widgets show it now."""
        hp_val = self.https_port.value()
        qp_val = self.quic_port.value()
        out: dict[str, Any] = {
            "Transports": [c for c in tr.CARRIERS if self.accept[c].isChecked()],
            "PreferredTransports": self.preferred(),
            "MultipathMode": self.multipath_mode.currentText().strip().lower() or "off",
            "MultipathConnections": self.multipath_conns.value(),
            "MultipathInterface": self.multipath_iface.text().strip(),
            "TcpAutoPacing": bool(self.tcp_auto_pacing.isChecked()),
            "TcpMaxPacingRate": self.tcp_max_pacing.value(),
            "ExitNode": self.exit_node.text().strip(),
            "ObfsInitMagicHeader": self.magic.text().strip() or "0",
            "HttpsPort": "" if hp_val < 0 else hp_val,
            "HttpsProxyProtocol": bool(self.https_proxy_proto.isChecked()),
            "HttpsDecoyUpstream": self.decoy_upstream.text().strip(),
            "QuicPort": "" if qp_val < 0 else qp_val,
        }
        for name, sb in self.spins.items():
            out[name] = sb.value()
        for name, le in self.paths.items():
            out[name] = le.text().strip()
        m = out["ObfsInitMagicHeader"]
        if m.isdigit():
            out["ObfsInitMagicHeader"] = int(m)
        return out

    def errors(self) -> list[str]:
        return tr.validate(self.edited())

    def changes(self) -> dict[str, Any]:
        """Only what the user changed relative to the loaded options."""
        return tr.changes(self._loaded, self.edited())
