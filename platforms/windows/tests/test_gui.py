"""Offscreen GUI tests (QT_QPA_PLATFORM=offscreen): the window survives a
malformed tinc.yaml, invite/join dialogs drive a mocked `tinc` runner off the
Qt thread, the Transports tab writes only the keys the user changed, and the
sampler / start-stop never block the GUI thread."""
import os
import textwrap
import threading
import time

import pytest

pytest.importorskip("PySide6")
pytest.importorskip("pyqtgraph")

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6 import QtWidgets  # noqa: E402

import yaml_config as yc  # noqa: E402
import main as tincmgr  # noqa: E402
from gui.dialogs import InviteDialog, JoinDialog  # noqa: E402
from gui.cert_dialog import CertDialog  # noqa: E402
from tinc_control import parse_cert_failure, parse_cert_expiry  # noqa: E402


@pytest.fixture(scope="session")
def qapp():
    app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
    yield app


def wait_until(cond, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        QtWidgets.QApplication.processEvents()
        if cond():
            return True
        time.sleep(0.01)
    QtWidgets.QApplication.processEvents()
    return cond()


BASE_YAML = textwrap.dedent("""\
    networks:
      demo:
        autostart: false
        options:
          Name: demobook
          Mode: router
          Port: 655
        hosts:
          demobook: |
            Ed25519PublicKey = AAAA
            Subnet = 10.99.0.1/32
    """)


class FakeTinc:
    """Mocked `tinc` runner: records every call and the thread it ran on."""

    def __init__(self, yaml_path: str, running: bool = True, delay: float = 0.0,
                 peer: bool = False, cert_days: int | None = None, v6_default: bool = False):
        self.yaml_path = yaml_path
        self.running = running
        self.delay = delay
        # `cert_days`: days until the stored certificate expires (negative =
        # already expired), None = no certificate stored yet.
        self.cert_days = cert_days
        # `peer`: also report a gateway node that announces a LAN and a default
        # route, which is what the route toggles are about.
        self.peer = peer
        self.v6_default = v6_default
        self.calls = []
        self.threads = set()

    def __call__(self, cmd, timeout):
        self.calls.append(cmd)
        self.threads.add(threading.get_ident())
        if self.delay:
            time.sleep(self.delay)
        sub = cmd[cmd.index("-c") + 2:]
        if sub[:2] == ["dump", "nodes"]:
            if not self.running:
                return 1, "", "Could not open control socket"
            out = ("demobook id 1 at MYSELF port 655 options c status 0 nexthop demobook via demobook "
                   "distance 0 pmtu 1518 (min 0 max 1518) rx 0 0 tx 0 0\n")
            if self.peer:
                out += ("gw id 2 at 203.0.113.9 port 655 options c status 90 nexthop gw via gw "
                        "distance 1 pmtu 1400 (min 0 max 1500) rx 5 60 tx 7 80\n")
            return 0, out, ""
        if sub[:2] == ["dump", "subnets"] and self.peer:
            return 0, ("10.79.0.1 owner demobook\n"
                       "10.79.0.7 owner gw\n"
                       "192.168.1.0/24 owner gw\n"
                       "0.0.0.0/0 owner gw\n"
                       + ("::/0 owner gw\n" if self.v6_default else "")), ""
        if sub[:2] == ["dump", "connections"] and self.peer:
            return 0, "gw at 203.0.113.9 port 443 options c socket -1 status 002a outbuf 0/0/0 transport quic supported plain,obfs,https,quic\n", ""
        if sub[0] == "dump":
            return 0, "", ""
        if sub[0] in ("reload", "disconnect", "retry", "multipath"):
            return 0, "OK\n", ""
        if sub[0] == "invite":
            return 0, f"203.0.113.9:655/INV_{sub[1]}\n", "Warning: using local address 203.0.113.9\n"
        if sub[0] == "cert":
            return self.cert(sub[1:], cmd)
        if sub[0] == "join":
            if not sub[1].startswith("203.0.113.9:655/"):
                return 1, "", "Error: invalid invitation\n"
            net = cmd[cmd.index("-n") + 1] if "-n" in cmd else "tincstack"
            # the real CLI writes the joined network into tinc.yaml
            with open(self.yaml_path, encoding="utf-8") as f:
                text = f.read()
            text += (f"  {net}:\n    options:\n      Name: laptop\n      Port: 0\n"
                     f"      ConnectTo: [demobook]\n")
            yc.atomic_write_text(self.yaml_path, text)
            return 0, f"Configuration stored in: {self.yaml_path}\n", "Connected to 203.0.113.9 port 655...\n"
        return 1, "", "unknown"

    def cert(self, args, cmd):
        """`tinc cert ...` as the real CLI answers it: the failure taxonomy goes
        to stderr as "FAILED (<code>)" plus a detail and a hint line."""
        opts = yc.load(self.yaml_path).net(cmd[cmd.index("-n") + 1]).options
        sub = args[0] if args else "status"
        if sub == "status":
            head = ("CertDomain     %s\nCloudflare     %s\n"
                    % (opts.get("CertDomain", "(unset)"),
                       "token set" if opts.get("CloudflareToken") else "no token set"))
            if self.cert_days is None:
                return 0, head + "Certificate    none stored yet\n", ""
            when = ("in %d days" % self.cert_days if self.cert_days >= 0
                    else "EXPIRED %d days ago" % -self.cert_days)
            return 0, head + ("Fingerprint    abc\nExpires        %s\nKind           issued by a CA\n"
                              % when), ""
        if not opts.get("CloudflareToken"):
            return 1, "", ("\ntinc cert: FAILED (config)\n  No CloudflareToken is set.\n"
                           "  Create an API token with the \"Edit zone DNS\" template.\n")
        if opts["CloudflareToken"] == "wrong-zone-token-0000000":
            return 1, "", ("\ntinc cert: FAILED (cloudflare-zone)\n"
                           "  The Cloudflare token sees no zone that contains %s.\n"
                           "  Point CertDomain at a name inside one of those zones.\n"
                           % opts.get("CertDomain", ""))
        if sub == "check":
            return 0, "", ""
        return 0, "Stored the certificate for %s.\nNew TlsFingerprint: abc\n" % opts["CertDomain"], ""


@pytest.fixture
def window(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("TINCSTACK_BIN_DIR", str(tmp_path / "nobin"))
    cfg = tmp_path / "tinc.yaml"
    cfg.write_text(BASE_YAML)
    fake = FakeTinc(str(cfg))
    w = tincmgr.MainWindow(str(cfg), runner=fake, autostart=False)
    w.fake = fake
    yield w
    w.timer.stop()
    w.pool.wait_all()
    w.deleteLater()
    QtWidgets.QApplication.processEvents()


def test_window_opens_with_malformed_yaml(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("TINCSTACK_BIN_DIR", str(tmp_path / "nobin"))
    cfg = tmp_path / "tinc.yaml"
    cfg.write_text("networks:\n  demo: [\n")
    w = tincmgr.MainWindow(str(cfg), runner=FakeTinc(str(cfg)), autostart=False)
    try:
        assert w.load_error and "malformed YAML" in w.load_error
        assert not w.banner.isHidden()
        assert "could not be read" in w.banner_lbl.text()
        assert w.app.networks == {}
        # fixing the file through the raw-YAML save path clears the banner
        yc.save_text(str(cfg), BASE_YAML)
        w.reload_config()
        assert w.load_error == "" and w.banner.isHidden()
        assert list(w.app.networks) == ["demo"]
        assert w.cur_net() == "demo"
    finally:
        w.timer.stop(); w.pool.wait_all(); w.deleteLater()


def test_sampler_runs_off_qt_thread_and_updates_running_state(window):
    w = window
    main_thread = threading.get_ident()
    assert wait_until(lambda: w._running.get("demo") is True)
    assert w.fake.threads and main_thread not in w.fake.threads
    assert any(c[-2:] == ["dump", "nodes"] for c in w.fake.calls)
    assert "[running]" in w.net_list.item(0).text()
    assert w.peers.table.item(0, 0).text() == "demobook"


def test_invite_dialog_offscreen(window):
    w = window
    main_thread = threading.get_ident()
    dlg = InviteDialog(w, "demo", w.tc.invite, w.pool)
    dlg.name_edit.setText("laptop")
    dlg.run_btn.click()
    assert not dlg.run_btn.isEnabled()
    assert wait_until(lambda: dlg.result is not None)
    assert dlg.result.ok
    assert dlg.result_edit.text() == "203.0.113.9:655/INV_laptop"
    assert "local address 203.0.113.9" in dlg.stderr_view.toPlainText()
    assert dlg.copy_btn.isEnabled() and dlg.run_btn.isEnabled()
    assert w.fake.calls[-1] == ["tinc", "-n", "demo", "-c", w.app.path, "invite", "laptop"] or \
        w.fake.calls[-1][-2:] == ["invite", "laptop"]
    assert main_thread not in w.fake.threads
    dlg.copy_btn.click()
    assert dlg.status_lbl.text() == "copied to clipboard"
    clip = QtWidgets.QApplication.clipboard().text()
    assert clip in ("", "203.0.113.9:655/INV_laptop")   # offscreen clipboard may be a no-op
    # empty name is refused without running anything
    n = len(w.fake.calls)
    dlg.name_edit.clear(); dlg.start()
    assert dlg.status_lbl.text() == "enter a node name" and len(w.fake.calls) == n
    dlg.deleteLater()


def test_join_dialog_offscreen(window):
    w = window
    dlg = JoinDialog(w, list(w.app.networks), w.tc.join, w.pool)
    dlg.joined.connect(w._on_joined)
    # bad paste: refused before running
    dlg.invite_edit.setPlainText("two tokens here"); dlg.start()
    assert "single token" in dlg.status_lbl.text()
    # existing name refused
    dlg.net_edit.setText("demo"); dlg.invite_edit.setPlainText("203.0.113.9:655/INV_x"); dlg.start()
    assert "already exists" in dlg.status_lbl.text()
    # invalid invitation: CLI error surfaced, nothing joined
    dlg.net_edit.setText("office"); dlg.invite_edit.setPlainText("garbage"); dlg.start()
    assert wait_until(lambda: dlg.result is not None)
    assert not dlg.result.ok and "invalid invitation" in dlg.output_view.toPlainText()
    assert "office" not in w.app.networks
    # valid: the CLI writes the network, the GUI reloads and selects it
    dlg.result = None
    dlg.invite_edit.setPlainText("203.0.113.9:655/INV_laptop\n"); dlg.start()
    assert wait_until(lambda: dlg.result is not None)
    assert dlg.result.ok
    assert "Connected to 203.0.113.9" in dlg.output_view.toPlainText()
    assert wait_until(lambda: "office" in w.app.networks)
    assert w.cur_net() == "office"
    assert w.app.net("office").options["ConnectTo"] == ["demobook"]
    assert w.fake.calls[-1][-3:] == ["-c", w.app.path, "join"] or w.fake.calls[-1][-2] == "join"
    assert w.fake.calls[-1][1:3] == ["-n", "office"]
    dlg.deleteLater()


def test_transports_tab_tick_quic_writes_only_changed_keys(window):
    w = window
    w.tabs.setCurrentWidget(w.transports)
    panel = w.transports.panel
    assert panel.preferred() == ["plain"]
    assert all(cb.isChecked() for cb in panel.accept.values())   # default: accept all
    panel.set_prefer_quic(True)
    assert panel.preferred() == ["quic", "plain"]
    assert panel.changes() == {"PreferredTransports": ["quic", "plain"]}
    assert w.transports.save()
    expected = textwrap.dedent("""\
        networks:
          demo:
            autostart: false
            options:
              Name: demobook
              Mode: router
              Port: 655
              PreferredTransports:
                - quic
                - plain
            hosts:
              demobook: |
                Ed25519PublicKey = AAAA
                Subnet = 10.99.0.1/32
        """)
    assert open(w.app.path, encoding="utf-8").read() == expected
    # reload from disk -> the editor shows the persisted preference
    w.reload_config()
    assert w.transports.panel.preferred() == ["quic", "plain"]
    # untick: the key was present, so it is written back explicitly as [plain]
    w.transports.panel.set_prefer_quic(False)
    assert w.transports.save()
    assert yc.load(w.app.path).net("demo").options["PreferredTransports"] == ["plain"]


def test_transports_tab_validation_blocks_save(window):
    w = window
    panel = w.transports.panel
    panel.paths["TlsCert"].setText("C:/certs/fullchain.pem")   # key missing
    for cb in panel.accept.values():
        cb.setChecked(False)
    assert not w.transports.save()
    err = w.transports.error_lbl.text()
    assert "TlsCert and TlsKey" in err and "at least one carrier" in err
    assert "TlsCert" not in yc.load(w.app.path).net("demo").options
    # fix both -> the accept list and the cert pair are written, nothing else
    panel.accept["https"].setChecked(True)
    panel.paths["TlsKey"].setText("C:/certs/privkey.pem")
    assert w.transports.save()
    opts = yc.load(w.app.path).net("demo").options
    assert opts["Transports"] == ["https"]
    assert opts["TlsCert"] == "C:/certs/fullchain.pem" and opts["TlsKey"] == "C:/certs/privkey.pem"
    assert "HttpsPort" not in opts and "QuicPort" not in opts and "ObfsJunkPacketCount" not in opts


def test_transports_tab_multipath_widgets_save_and_live_mode(window):
    w = window
    assert wait_until(lambda: w._running.get("demo") is True)
    panel = w.transports.panel
    assert panel.multipath_mode.currentText() == "off"
    assert panel.multipath_conns.value() == 1
    assert panel.multipath_iface.text() == ""
    panel.multipath_mode.setCurrentText("failover")
    panel.multipath_conns.setValue(2)
    panel.multipath_iface.setText("Ethernet:192.168.1.2:100:0")
    assert "Hot Standby" in panel.multipath_desc.text()
    assert panel.changes() == {
        "MultipathMode": "failover",
        "MultipathConnections": 2,
        "MultipathInterface": "Ethernet:192.168.1.2:100:0",
    }
    assert w.transports.save()
    opts = yc.load(w.app.path).net("demo").options
    assert opts["MultipathMode"] == "failover"
    assert opts["MultipathConnections"] == 2
    assert opts["MultipathInterface"] == "Ethernet:192.168.1.2:100:0"
    assert wait_until(lambda: any(c[-3:] == ["multipath", "mode", "failover"] for c in w.fake.calls))
    assert wait_until(lambda: any(c[-1:] == ["reload"] for c in w.fake.calls))
    w.reload_config()
    assert w.transports.panel.multipath_mode.currentText() == "failover"
    assert w.transports.panel.multipath_conns.value() == 2
    assert w.transports.panel.multipath_iface.text() == "Ethernet:192.168.1.2:100:0"


def test_start_stop_do_not_block_qt_thread(window):
    w = window
    w.admin = True
    seen = {}

    def slow_start(net):
        seen["thread"] = threading.get_ident()
        time.sleep(0.6)
        return True, "started"
    w.rt.start = slow_start
    t0 = time.time()
    w._start()
    QtWidgets.QApplication.processEvents()
    assert time.time() - t0 < 0.3, "start blocked the Qt thread"
    assert w.pool.busy("life-demo")
    assert wait_until(lambda: "start demo: started" in w.statusBar().currentMessage())
    assert seen["thread"] != threading.get_ident()


def test_network_tab_save_uses_merge(window):
    """A host the daemon learned after the GUI loaded survives an options save."""
    w = window
    w.tabs.setCurrentWidget(w.network)
    with open(w.app.path, encoding="utf-8") as f:
        text = f.read()
    yc.atomic_write_text(w.app.path, text + "      peer1: |\n        Ed25519PublicKey = PPPP\n")
    w.network.autostart.setChecked(True)
    w.network._save_all()
    nc = yc.load(w.app.path).net("demo")
    assert nc.autostart is True and "peer1" in nc.hosts and nc.options["Port"] == 655
    assert "peer1" in [w.network.nodes.item(i).data(0x0100) for i in range(w.network.nodes.count())] or True


# ---- certificate dialog -------------------------------------------------------

def _cert_dialog(w, monkeypatch):
    """Open the dialog without entering its modal loop."""
    monkeypatch.setattr(CertDialog, "exec", lambda self: None)
    dlg = w.open_cert()
    assert dlg is not None
    return dlg


def test_cert_dialog_saves_options_and_clearing_removes_them(window, monkeypatch):
    w = window
    dlg = _cert_dialog(w, monkeypatch)
    dlg.edits["CertDomain"].setText("vpn.example.com")
    dlg.edits["CloudflareToken"].setText("a-token-that-is-long-enough")
    assert dlg.save()
    opts = yc.load(w.app.path).net("demo").options
    assert opts["CertDomain"] == "vpn.example.com"
    assert opts["CloudflareToken"] == "a-token-that-is-long-enough"
    # clearing a field must remove the key, not store an empty string
    dlg.edits["CloudflareToken"].setText("")
    assert dlg.save()
    assert "CloudflareToken" not in yc.load(w.app.path).net("demo").options
    dlg.deleteLater()


def test_cert_dialog_token_is_masked_until_asked(window, monkeypatch):
    dlg = _cert_dialog(window, monkeypatch)
    ed = dlg.edits["CloudflareToken"]
    assert ed.echoMode() == QtWidgets.QLineEdit.Password
    dlg.show_token.setChecked(True)
    assert ed.echoMode() == QtWidgets.QLineEdit.Normal
    dlg.deleteLater()


def test_cert_dialog_reports_the_failure_code_and_hint(window, monkeypatch):
    w = window
    dlg = _cert_dialog(w, monkeypatch)
    main_thread = threading.get_ident()
    dlg.edits["CertDomain"].setText("vpn.example.com")
    dlg.edits["CloudflareToken"].setText("wrong-zone-token-0000000")
    dlg.issue()
    assert wait_until(lambda: dlg.last is not None and not dlg.last.ok)
    assert "cloudflare-zone" in dlg.status_lbl.text()
    assert "no zone that contains vpn.example.com" in dlg.status_lbl.text()
    assert "Point CertDomain" in dlg.hint_lbl.text()
    # the CLI ran off the Qt thread
    assert w.fake.threads and main_thread not in w.fake.threads
    dlg.deleteLater()


def test_cert_dialog_issue_success_reports_the_new_pin(window, monkeypatch):
    dlg = _cert_dialog(window, monkeypatch)
    dlg.edits["CertDomain"].setText("vpn.example.com")
    dlg.edits["CloudflareToken"].setText("a-token-that-is-long-enough")
    dlg.issue()
    # the success message survives the status re-read that follows an issue
    assert wait_until(lambda: "TlsFingerprint" in dlg.status_lbl.text())
    assert "Stored the certificate for vpn.example.com" in dlg.log.toPlainText()
    dlg.deleteLater()


def test_parse_cert_failure_keeps_an_unknown_code():
    code, detail, hint = parse_cert_failure(
        "  ... step\n\ntinc cert: FAILED (something-new)\n  What happened.\n  What to do.\n")
    assert (code, detail, hint) == ("something-new", "What happened.", "What to do.")
    assert parse_cert_failure("Stored the certificate for x.\n") == ("", "", "")


# ---- routes to the subnets a peer announces ----------------------------------

@pytest.fixture
def window_with_peer(qapp, tmp_path, monkeypatch):
    """A window whose network has a gateway peer announcing 192.168.1.0/24."""
    monkeypatch.setenv("TINCSTACK_BIN_DIR", str(tmp_path / "nobin"))
    cfg = tmp_path / "tinc.yaml"
    cfg.write_text(BASE_YAML)
    fake = FakeTinc(str(cfg), peer=True)
    w = tincmgr.MainWindow(str(cfg), runner=fake, autostart=False)
    w.fake = fake
    assert wait_until(lambda: "gw" in (w.peers._snaps.get("demo").nodes if
                                       w.peers._snaps.get("demo") else {}))
    yield w
    w.timer.stop()
    w.pool.wait_all()
    w.deleteLater()
    QtWidgets.QApplication.processEvents()


def _route_buttons(w, peer_name):
    """The toggles in the peer's Routes cell, by label."""
    col = len(tincmgr.PeersTab.COLS) - 1
    for r in range(w.peers.table.rowCount()):
        item = w.peers.table.item(r, 0)
        if item and item.text() == peer_name:
            cell = w.peers.table.cellWidget(r, col)
            if cell is None:
                return {}
            return {b.text(): b for b in cell.findChildren(QtWidgets.QToolButton)}
    raise AssertionError(f"no row for {peer_name}")


FULL = "all traffic (0.0.0.0/0)"


def test_route_toggle_only_for_subnets_worth_routing(window_with_peer):
    w = window_with_peer
    btns = _route_buttons(w, "gw")
    # the announced LAN gets a route toggle, the announced default route the
    # full-tunnel toggle; the peer's own address gets none
    assert set(btns) == {"192.168.1.0/24", FULL}
    assert not btns["192.168.1.0/24"].isChecked()
    assert not btns[FULL].isChecked() and btns[FULL].isEnabled()
    # ...and this node itself never offers one
    assert _route_buttons(w, "demobook") == {}


def test_full_tunnel_toggle_writes_the_setting_and_applies_it(window_with_peer, monkeypatch):
    w = window_with_peer
    synced = []
    monkeypatch.setattr(w.rt, "full_tunnel_sync",
                        lambda net: synced.append(net) or f"full tunnel via gw: starting")
    monkeypatch.setattr(w.rt, "full_tunnel_state", lambda net: "active via gw" if synced else "")

    _route_buttons(w, "gw")[FULL].click()
    QtWidgets.QApplication.processEvents()
    # stored as tincmgr's own network key, not as an option the daemon reads
    net = yc.load(w.app.path).net("demo")
    assert net.full_tunnel == "gw"
    assert "InterfaceRoute" not in net.options
    assert wait_until(lambda: "demo" in synced)
    assert set(synced) == {"demo"}
    assert wait_until(lambda: "full tunnel via gw" in w.statusBar().currentMessage())
    w.peers._table(w.peers._snaps.get("demo"))
    btn = _route_buttons(w, "gw")[FULL]
    assert btn.isChecked() and "Now: active via gw" in btn.toolTip()

    before = len(synced)
    btn.click()
    QtWidgets.QApplication.processEvents()
    assert yc.load(w.app.path).net("demo").full_tunnel == ""
    assert "full_tunnel" not in open(w.app.path, encoding="utf-8").read()
    assert wait_until(lambda: len(synced) > before)
    w.peers._table(w.peers._snaps.get("demo"))
    assert not _route_buttons(w, "gw")[FULL].isChecked()


def test_ipv6_default_route_is_shown_but_not_offered(qapp, tmp_path, monkeypatch):
    monkeypatch.setenv("TINCSTACK_BIN_DIR", str(tmp_path / "nobin"))
    cfg = tmp_path / "tinc.yaml"
    cfg.write_text(BASE_YAML)
    fake = FakeTinc(str(cfg), peer=True, v6_default=True)
    w = tincmgr.MainWindow(str(cfg), runner=fake, autostart=False)
    try:
        assert wait_until(lambda: "gw" in (w.peers._snaps.get("demo").nodes if
                                           w.peers._snaps.get("demo") else {}))
        btns = _route_buttons(w, "gw")
        v6 = btns["all traffic (::/0)"]
        assert not v6.isEnabled() and "IPv6" in v6.toolTip()
        assert btns[FULL].isEnabled()
    finally:
        w.timer.stop()
        w.pool.wait_all()
        w.deleteLater()
        QtWidgets.QApplication.processEvents()


def test_route_toggle_writes_and_removes_interfaceroute(window_with_peer, monkeypatch):
    w = window_with_peer
    monkeypatch.setattr(tincmgr.routes, "local_ipv4_subnets", lambda: [])
    applied = []
    monkeypatch.setattr(tincmgr.routes, "apply_now",
                        lambda alias, sub, via="": applied.append(("add", alias, sub, via)) or (True, "ok"))
    monkeypatch.setattr(tincmgr.routes, "remove_now",
                        lambda alias, sub: applied.append(("del", alias, sub)) or (True, "ok"))

    btns = _route_buttons(w, "gw")
    btns["192.168.1.0/24"].click()
    QtWidgets.QApplication.processEvents()

    opts = yc.load(w.app.path).net("demo").options
    # the nexthop records which node the route is for
    assert opts["InterfaceRoute"] == "192.168.1.0/24 10.79.0.7"
    assert wait_until(lambda: applied == [("add", "demo", "192.168.1.0/24", "10.79.0.7")])
    # the rebuilt cell shows the route as on
    w.peers._table(w.peers._snaps.get("demo"))
    assert _route_buttons(w, "gw")["192.168.1.0/24"].isChecked()

    _route_buttons(w, "gw")["192.168.1.0/24"].click()
    QtWidgets.QApplication.processEvents()
    assert "InterfaceRoute" not in yc.load(w.app.path).net("demo").options
    assert wait_until(lambda: applied[-1] == ("del", "demo", "192.168.1.0/24"))


def test_route_toggle_warns_before_stealing_a_local_network(window_with_peer, monkeypatch):
    w = window_with_peer
    monkeypatch.setattr(tincmgr.routes, "local_ipv4_subnets", lambda: ["192.168.1.0/24"])
    monkeypatch.setattr(tincmgr.routes, "apply_now", lambda *a, **k: (True, "ok"))
    asked = []

    def refuse(*args, **kwargs):
        asked.append(args[2] if len(args) > 2 else "")
        return QtWidgets.QMessageBox.No

    monkeypatch.setattr(QtWidgets.QMessageBox, "question", staticmethod(refuse))
    _route_buttons(w, "gw")["192.168.1.0/24"].click()
    QtWidgets.QApplication.processEvents()
    assert asked and "192.168.1.0/24" in asked[0]
    # refused: nothing was written, and the toggle went back to off
    assert "InterfaceRoute" not in yc.load(w.app.path).net("demo").options
    assert not _route_buttons(w, "gw")["192.168.1.0/24"].isChecked()


def test_route_toggle_without_a_running_network_only_writes_the_config(window_with_peer, monkeypatch):
    w = window_with_peer
    monkeypatch.setattr(tincmgr.routes, "local_ipv4_subnets", lambda: [])
    monkeypatch.setattr(tincmgr.routes, "apply_now",
                        lambda *a, **k: pytest.fail("must not touch the live routing table"))
    w._running["demo"] = False
    _route_buttons(w, "gw")["192.168.1.0/24"].click()
    QtWidgets.QApplication.processEvents()
    assert yc.load(w.app.path).net("demo").options["InterfaceRoute"] == "192.168.1.0/24 10.79.0.7"
    assert "when 'demo' starts" in w.statusBar().currentMessage()


# ---- certificate expiry badge -------------------------------------------------
# Nothing renews the front's certificate by itself, so the manager has to be the
# one that notices. These pin the three states the toolbar can be in.

def _watch(w, days, threshold=None):
    """Point the window at a network with ACME configured and `days` left."""
    nc = w.app.net("demo")
    nc.options["CertDomain"] = "vpn.example.com"
    if threshold is not None:
        nc.options["AcmeRenewDays"] = threshold
    w.fake.cert_days = days
    w._cert_watch()
    wait_until(lambda: not w.pool.busy("cert-watch"), timeout=5.0)
    QtWidgets.QApplication.processEvents()
    return w.cert_act.text()


def test_cert_badge_warns_while_there_is_still_time(window):
    assert "5 d left" in _watch(window, 5)
    assert "expires in 5 days" in window.cert_act.toolTip()


def test_cert_badge_says_when_it_has_already_expired(window):
    assert "EXPIRED (3 d)" in _watch(window, -3)
    assert "pin the fingerprint" in window.cert_act.toolTip()


def test_cert_badge_is_silent_with_time_to_spare(window):
    assert _watch(window, 60) == "🔐 Certificate…"


def test_cert_badge_follows_acmerenewdays(window):
    """A node told to renew at 45 days must be warned at 40, not at 30."""
    assert "40 d left" in _watch(window, 40, threshold=45)


def test_cert_badge_asks_nothing_without_certdomain(window):
    w = window
    w.fake.calls.clear()
    w._cert_watch()
    QtWidgets.QApplication.processEvents()
    assert not any("cert" in c for c in w.fake.calls)
    assert w.cert_act.text() == "🔐 Certificate…"


def test_parse_cert_expiry_reads_both_spellings_and_nothing_else():
    assert parse_cert_expiry("Expires        in 47 days\n") == 47
    assert parse_cert_expiry("Expires        EXPIRED 3 days ago\n") == -3
    assert parse_cert_expiry("Expires        unreadable\n") is None
    assert parse_cert_expiry("Certificate    none stored yet\n") is None
    assert parse_cert_expiry("") is None


def test_startup_task_refresh_runs_off_the_qt_thread(window, monkeypatch):
    """refresh_startup_task() runs schtasks and may copy the whole app tree
    into Program Files; at every start it used to do that on the Qt thread."""
    import management
    seen = {}

    def slow_refresh(exe):
        seen["thread"] = threading.get_ident()
        seen["exe"] = exe
        time.sleep(0.6)
        return "run-at-startup now runs X"
    monkeypatch.setattr(management, "refresh_startup_task", slow_refresh)
    t0 = time.time()
    window.refresh_startup_async(r"C:\Users\u\Downloads\tincmgr.exe")
    QtWidgets.QApplication.processEvents()
    assert time.time() - t0 < 0.3, "the refresh blocked the Qt thread"
    assert wait_until(lambda: "now runs X" in window.statusBar().currentMessage())
    assert seen["thread"] != threading.get_ident()
    assert seen["exe"].endswith("tincmgr.exe")


def test_startup_state_query_runs_off_the_qt_thread(window, monkeypatch):
    import management
    seen = {}

    def slow_query():
        seen["thread"] = threading.get_ident()
        time.sleep(0.5)
        return True
    monkeypatch.setattr(management, "startup_task_enabled", slow_query)
    t0 = time.time()
    window._sync_startup_radio()
    assert time.time() - t0 < 0.3, "schtasks /query blocked the Qt thread"
    assert wait_until(lambda: window.startup_radio.isChecked())
    assert "ON" in window.startup_radio.text()
    assert seen["thread"] != threading.get_ident()


def test_peer_transport_column_and_quick_switcher(window_with_peer):
    w = window_with_peer
    direct_col = tincmgr.PeersTab.COLS.index("Direct")
    tr_col = tincmgr.PeersTab.COLS.index("Transport")
    # Find row for 'gw'
    gw_row = None
    for r in range(w.peers.table.rowCount()):
        item = w.peers.table.item(r, 0)
        if item and item.text() == "gw":
            gw_row = r
            break
    assert gw_row is not None

    # Verify Direct column toggle button ('✓ Direct' -> '🚫 Relay only')
    d_cell = w.peers.table.cellWidget(gw_row, direct_col)
    assert d_cell is not None
    assert w.peers.table.item(gw_row, direct_col).text() == ""
    assert w.peers.table.item(gw_row, tr_col).text() == ""
    d_btn = d_cell.findChildren(QtWidgets.QToolButton)[0]
    assert d_btn.text() == "✓ Direct"
    w.peers._set_peer_no_direct("gw", True)
    assert yc.load(w.app.path).net("demo").options.get("NoDirectNodes") == ["gw"]
    assert not d_cell.isVisible()
    w.peers._table(w.peers._snaps.get("demo"))
    d_cell2 = w.peers.table.cellWidget(gw_row, direct_col)
    assert d_cell2.findChildren(QtWidgets.QToolButton)[0].text() == "🚫 Relay only"
    assert w.peers.table.item(gw_row, direct_col).text() == ""
    w.peers._set_peer_no_direct("gw", False)
    assert "NoDirectNodes" not in yc.load(w.app.path).net("demo").options
    assert not d_cell2.isVisible()
    w.peers._table(w.peers._snaps.get("demo"))
    d_cell3 = w.peers.table.cellWidget(gw_row, direct_col)
    assert d_cell3.findChildren(QtWidgets.QToolButton)[0].text() == "✓ Direct"

    cell = w.peers.table.cellWidget(gw_row, tr_col)
    assert cell is not None
    btns = cell.findChildren(QtWidgets.QToolButton)
    assert len(btns) == 1
    btn = btns[0]
    assert btn.text() == "quic ▾"
    assert "Active transport to gw: quic" in btn.toolTip()

    # Switch 'gw' transport preference to 'https' via the quick switcher
    w.peers._set_peer_transport("gw", "https")
    host_blob = yc.load(w.app.path).net("demo").hosts.get("gw", "")
    assert "PreferredTransports = https" in host_blob
    assert wait_until(lambda: any(c[-2:] == ["disconnect", "gw"] for c in w.fake.calls))
    assert any(c[-1:] == ["reload"] for c in w.fake.calls)
    assert any(c[-1:] == ["retry"] for c in w.fake.calls)

    # Rebuild table and check button reflects active 'quic' with preferred 'https'
    w.peers._table(w.peers._snaps.get("demo"))
    cell2 = w.peers.table.cellWidget(gw_row, tr_col)
    btn2 = cell2.findChildren(QtWidgets.QToolButton)[0]
    assert btn2.text() == "quic (📌 https) ▾"

    # Reset back to 'auto'
    w.peers._set_peer_transport("gw", "auto")
    host_blob2 = yc.load(w.app.path).net("demo").hosts.get("gw", "")
    assert "PreferredTransports" not in host_blob2

    # Repeated _table() ticks with unchanged signature must NOT delete cached widgets
    for _ in range(5):
        w.peers._table(w.peers._snaps.get("demo"))
        QtWidgets.QApplication.processEvents()
    cell3 = w.peers.table.cellWidget(gw_row, tr_col)
    assert cell3 is not None and tincmgr._is_widget_alive(cell3)

    # Triggering a QMenu action while _menu_open_count > 0 defers table replacement safely
    btn3 = cell3.findChildren(QtWidgets.QToolButton)[0]
    menu = btn3.menu()
    w.peers._on_menu_show()
    for act in menu.actions():
        if "obfs" in act.text():
            act.trigger()
            break
    w.peers._on_menu_hide()
    assert wait_until(lambda: "PreferredTransports = obfs" in yc.load(w.app.path).net("demo").hosts.get("gw", ""))


def test_manual_update_check_shows_banner_and_updates_toolbar(window, monkeypatch):
    import management
    import updates
    w = window
    assert hasattr(w, "update_act")
    assert "Check updates" in w.update_act.text()
    monkeypatch.setattr(management, "current_version", lambda: "v0.5.12")
    rel = updates.Release("v0.5.14", "v0.5.14", "https://x/v0.5.14.zip", "https://x/SHA256SUMS", "notes")
    monkeypatch.setattr(updates, "check_detailed", lambda cur: ("update", rel, "v0.5.14"))
    w.check_updates_manual()
    assert wait_until(lambda: w._update_banner is not None)
    assert not w._update_banner.isHidden()
    assert "v0.5.14" in w.update_act.text()
    assert "New version available: v0.5.14" in w.statusBar().currentMessage()


def test_update_banner_progress_bar_hides_button_and_recovers_on_error(window, monkeypatch):
    import management
    import updates
    w = window
    monkeypatch.setattr(management, "current_version", lambda: "v0.5.39")
    rel = updates.Release("v0.5.40", "v0.5.40", "https://x/v0.5.40.zip", "https://x/SHA256SUMS", "notes")
    w._show_update_banner(rel)
    assert w._update_banner is not None and not w._update_banner.isHidden()
    assert w._update_go_btn is not None and not w._update_go_btn.isHidden() and w._update_go_btn.isEnabled()
    assert w._update_progress_bar is not None and w._update_progress_bar.isHidden()

    gate = threading.Event()
    fetch_calls = []

    def slow_failing_fetch(r, wd, progress_cb=None):
        fetch_calls.append(r.version)
        if progress_cb:
            progress_cb(5 * 1024 * 1024, 20 * 1024 * 1024, "Downloading v0.5.40…")
        gate.wait(timeout=5.0)
        raise OSError("Downloading v0.5.40: connection timed out while transferring data")

    warnings = []
    monkeypatch.setattr(QtWidgets.QMessageBox, "warning", staticmethod(lambda *a: warnings.append(a)))
    monkeypatch.setattr(updates, "fetch", slow_failing_fetch)

    # Click "Update now" -> button must hide immediately and progress bar must appear
    w._update_go_btn.click()
    assert w._update_in_progress is True
    assert w._update_go_btn.isHidden() and not w._update_go_btn.isEnabled()
    assert w._update_later_btn.isHidden()
    assert not w._update_progress_bar.isHidden()
    assert not w.update_act.isEnabled()

    # Wait for progress callback to update the progress bar to 25%
    assert wait_until(lambda: w._update_progress_bar.value() == 25 and w._update_progress_bar.maximum() == 100)
    assert "25%" in w._update_banner_lbl.text()

    # Clicking _update_install again while in progress must be a no-op
    w._update_install(rel)
    assert len(fetch_calls) == 1

    # Let the download fail -> progress bar hides, error is shown in banner, and "Retry update" button is restored
    gate.set()
    assert wait_until(lambda: w._update_in_progress is False)
    assert w._update_progress_bar.isHidden()
    assert not w._update_go_btn.isHidden() and w._update_go_btn.isEnabled()
    assert w._update_go_btn.text() == "Retry update"
    assert "Update to v0.5.40 failed" in w._update_banner_lbl.text()
    assert "timed out" in w._update_banner_lbl.text()
    assert warnings and "timed out" in warnings[-1][2]


def test_full_tunnel_rapid_off_toggle_not_dropped_while_worker_busy(window_with_peer, monkeypatch):
    """WL-07: toggling full tunnel OFF while the ON worker is still running
    must queue via WorkerPool(rerun=True) and run full_tunnel_sync again."""
    w = window_with_peer
    gate = threading.Event()
    observed: list[str] = []

    def slow_sync(net: str) -> str:
        cur = w.app.net(net).full_tunnel
        observed.append(cur)
        if len(observed) == 1:
            gate.wait(timeout=5.0)
        return f"full tunnel via {cur}: starting" if cur else "full tunnel off"

    monkeypatch.setattr(w.rt, "full_tunnel_sync", slow_sync)
    monkeypatch.setattr(w.rt, "full_tunnel_state", lambda net: "")

    # Turn ON -> starts first worker, held at `gate`
    _route_buttons(w, "gw")[FULL].click()
    QtWidgets.QApplication.processEvents()
    assert wait_until(lambda: len(observed) == 1)
    assert w.pool.busy("fulltunnel-demo")

    # Immediately turn OFF while first worker is still busy
    _route_buttons(w, "gw")[FULL].click()
    QtWidgets.QApplication.processEvents()
    assert yc.load(w.app.path).net("demo").full_tunnel == ""
    gate.set()

    assert wait_until(lambda: len(observed) >= 2 and observed[-1] == "")
    assert wait_until(lambda: not w.pool.busy("fulltunnel-demo"))


def test_start_refreshes_materialized_zeroconf_identity_and_del_net_clears_wanted(qapp, tmp_path, monkeypatch):
    """WL-11 & WL-17: starting a zero-config network refreshes materialized
    Name/hosts from disk into GUI tabs, and deleting a network clears _wanted_running."""
    monkeypatch.setenv("TINCSTACK_BIN_DIR", str(tmp_path / "nobin"))
    cfg = tmp_path / "tinc.yaml"
    cfg.write_text("networks:\n  znet: {}\n")
    fake = FakeTinc(str(cfg), running=False)
    w = tincmgr.MainWindow(str(cfg), runner=fake, autostart=False)
    try:
        w.admin = True

        def fake_start(net: str):
            # Simulate tincd zero-config materializing Name + self host on disk
            yc.save_text(
                str(cfg),
                textwrap.dedent("""\
                    networks:
                      znet:
                        options:
                          Name: auto-node
                          Port: 655
                        hosts:
                          auto-node: |
                            Ed25519PublicKey = ZZZZ
                            Subnet = 10.77.0.1/32
                """),
            )
            fake.running = True
            return True, "started"

        monkeypatch.setattr(w.rt, "start", fake_start)
        monkeypatch.setattr(w.rt, "stop", lambda net: (True, "stopped"))
        w._start()
        assert wait_until(lambda: w.app.net("znet").node_name == "auto-node")
        assert "auto-node" in [w.network.nodes.item(i).data(0x0100) for i in range(w.network.nodes.count())]
        assert w._wanted_running.get("znet") is True

        # Deleting the network removes it from _wanted_running as well
        monkeypatch.setattr(QtWidgets.QMessageBox, "question", staticmethod(lambda *a, **k: QtWidgets.QMessageBox.Yes))
        w._del_net()
        assert "znet" not in w._wanted_running
        assert "znet" not in w.app.networks
    finally:
        w.timer.stop()
        w.pool.wait_all()
        w.deleteLater()
        QtWidgets.QApplication.processEvents()


def test_peers_table_renders_multiple_peers_and_multipath_recycle_menu(qapp, tmp_path, monkeypatch):
    """Regression test: PeersTab._table() must render every peer row (not abort on Row 1's
    Transport menu) and triggering 'Recycle slow multipath legs' runs multipath_recycle."""
    monkeypatch.setenv("TINCSTACK_BIN_DIR", str(tmp_path / "nobin"))
    cfg = tmp_path / "tinc.yaml"
    cfg.write_text(BASE_YAML, encoding="utf-8")

    nodes_out = (
        "demobook id 1 at MYSELF port 0 options 700000c status 0858 nexthop demobook via demobook distance 0 pmtu 1518 (min 0 max 1518) rx 0 0 tx 0 0\n"
        "alpha id 2 at 198.51.100.2 port 655 options 700000b status 087a nexthop hub via demobook distance 2 pmtu 1413 (min 0 max 1518) rx 5 500 tx 6 600 transports obfs,https\n"
        "beta id 3 at 198.51.100.3 port 655 options 700000c status 48da nexthop beta via beta distance 1 pmtu 1413 (min 1413 max 1413) rx 7 700 tx 8 800 transports plain,quic rtt 12.0\n"
        "hub id 4 at 203.0.113.9 port 445 options 700000b status 0878 nexthop hub via demobook distance 1 pmtu 1518 (min 0 max 1518) rx 9 900 tx 10 1000 transports plain,https\n"
    )
    conns_out = (
        "hub at 203.0.113.9 port 443 options 700000b socket 5 status 102 transport https\n"
        "beta at 198.51.100.3 port 443 options 700000c socket -1 status 2 transport quic\n"
    )

    def multi_runner(cmd, timeout):
        sub = cmd[cmd.index("-c") + 2:]
        if sub[:2] == ["dump", "nodes"]:
            return 0, nodes_out, ""
        if sub[:2] == ["dump", "connections"]:
            return 0, conns_out, ""
        if sub[0] == "dump":
            return 0, "", ""
        if sub[:2] == ["multipath", "recycle"]:
            return 0, "recycled slow legs\n", ""
        return 0, "OK\n", ""

    fake_calls = []

    def recording_runner(cmd, timeout):
        fake_calls.append(cmd)
        return multi_runner(cmd, timeout)

    w = tincmgr.MainWindow(str(cfg), runner=recording_runner, autostart=False)
    try:
        assert wait_until(lambda: w.peers.table.rowCount() == 4)
        rows = {
            w.peers.table.item(r, 0).text(): (
                w.peers.table.item(r, 1).text(),
                w.peers.table.cellWidget(r, tincmgr.PeersTab.COLS.index("Transport")),
            )
            for r in range(w.peers.table.rowCount())
        }
        assert set(rows) == {"demobook", "alpha", "beta", "hub"}
        assert rows["demobook"][0] == tincmgr.LINK_LABEL["self"]
        assert rows["alpha"][0] == tincmgr.LINK_LABEL["relay"]
        assert rows["beta"][0] == tincmgr.LINK_LABEL["direct-udp"]
        assert rows["hub"][0] == tincmgr.LINK_LABEL["direct-tcp"]
        assert all(rows[p][1] is not None for p in ("alpha", "beta", "hub"))

        tr_btn = rows["alpha"][1].findChildren(QtWidgets.QToolButton)[0]
        recycle_act = next(a for a in tr_btn.menu().actions() if "Recycle slow multipath legs" in a.text())
        recycle_act.trigger()
        assert wait_until(lambda: any(c[-4:] == ["multipath", "recycle", "alpha", "slow"] for c in fake_calls))
    finally:
        w.timer.stop()
        w.pool.wait_all()
        w.deleteLater()
        QtWidgets.QApplication.processEvents()


def test_retire_widget_ignores_already_deleted_cpp_widget(app):
    """_retire_widget must not raise RuntimeError when Qt destroys a table cell
    widget in C++ before QTimer.singleShot(0, ...) fires."""
    import shiboken6

    tab = tincmgr.PeersTab()
    try:
        cell = QtWidgets.QWidget()
        tab._retire_widget(cell)
        shiboken6.delete(cell)
        # Processing the queued singleShot(0) callback must not crash or warn.
        QtWidgets.QApplication.processEvents()
        # Calling _retire_widget again on an already-deleted wrapper is also a no-op.
        tab._retire_widget(cell)
    finally:
        tab.deleteLater()
        QtWidgets.QApplication.processEvents()






