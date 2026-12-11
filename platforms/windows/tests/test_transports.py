"""transports: validation and the write-only-what-changed rule."""
import transports as tr


def test_defaults_match_schema():
    eff = tr.effective({})
    assert eff["Transports"] == ["plain", "sf", "sftcp", "obfs", "https", "quic"]
    assert eff["PreferredTransports"] == ["plain"]
    assert eff["HttpsPort"] == "" and "HttpsFront" not in eff
    assert eff["QuicPort"] == "" and eff["ObfsJunkPacketCount"] == 0
    assert eff["ObfsPort"] == 0


def test_validate_ok_for_absent_and_sane():
    assert tr.validate({}) == []
    assert tr.validate({"Transports": ["quic", "sftcp", "sf", "plain"],
                        "PreferredTransports": "ws, h3, quic, plain",
                        "ObfsJunkPacketCount": 3, "ObfsInitMagicHeader": 1000,
                        "ObfsTransportMagicHeader": 0x7FFFFFFF,
                        "HttpsPort": 8443,
                        "TlsCert": "/c.pem", "TlsKey": "/k.pem",
                        "HttpsDecoyUpstream": "example.org:443", "QuicPort": 443}) == []
    assert tr.validate({"HttpsDecoyUpstream": "[2001:db8::1]:8443",
                        "HttpsPort": "", "QuicPort": ""}) == []


def test_validate_errors():
    errs = tr.validate({"Transports": [], "PreferredTransports": ["tcp", "plain", "plain"],
                        "ObfsJunkPacketCount": "x", "ObfsJunkPacketMinSize": 500,
                        "ObfsJunkPacketMaxSize": 100, "ObfsInitMagicHeader": "1000-2000",
                        "ObfsTransportMagicHeader": 0x80000000,
                        "HttpsPort": 70000,
                        "TlsCert": "/c.pem", "HttpsDecoyUpstream": "not a host", "QuicPort": -1})
    joined = "\n".join(errs)
    for needle in ("Transports: must list at least one", "unknown carrier(s) tcp", "duplicate carrier",
                   "ObfsJunkPacketCount: must be an integer", "MinSize must be <=",
                   "ObfsInitMagicHeader: must be a single integer between 0 and 2147483647",
                   "ObfsTransportMagicHeader: must be a single integer between 0 and 2147483647",
                   "HttpsPort: must be between 0 and 65535", "TlsCert and TlsKey",
                   "HttpsDecoyUpstream: expected", "QuicPort: must be between"):
        assert needle in joined, needle
    for bad_decoy in ("http://example.org:443", "https://127.0.0.1:8443/path", "[2001:db8::1]", "example.org:0"):
        d_errs = tr.validate({"HttpsDecoyUpstream": bad_decoy})
        assert any("HttpsDecoyUpstream" in e for e in d_errs), bad_decoy


def test_changes_writes_only_user_edits():
    loaded = {"Name": "a", "Transports": ["plain", "sf", "sftcp", "quic"]}
    edited = {"Transports": ["plain", "sf", "sftcp", "quic"],  # unchanged -> nothing
              "PreferredTransports": ["quic", "plain"],        # absent, non-default -> write
              "HttpsPort": "",                                 # absent, default ("") -> stay absent
              "QuicPort": "",                                  # absent, default ("") -> stay absent
              "TlsCert": "",                                   # absent, empty -> stay absent
              "ObfsJunkPacketCount": 4}                        # absent, non-default -> write
    assert tr.changes(loaded, edited) == {"PreferredTransports": ["quic", "plain"],
                                          "ObfsJunkPacketCount": 4}


def test_changes_present_key_back_to_default_is_explicit():
    loaded = {"PreferredTransports": ["quic", "plain"]}
    assert tr.changes(loaded, {"PreferredTransports": ["plain"]}) == {"PreferredTransports": ["plain"]}
    # string form in the file, list in the editor: compared semantically
    assert tr.changes({"Transports": "plain, quic"}, {"Transports": ["plain", "quic"]}) == {}


def test_apply_changes_removes_on_none():
    opts = {"Name": "a", "QuicPort": 4433}
    tr.apply_changes(opts, {"QuicPort": None, "HttpsPort": 0})
    assert opts == {"Name": "a", "HttpsPort": 0}


def test_front_ports_zero_is_off_not_an_error():
    # The core reads 0 as "no front" (transport_front_port); the editor must let it through.
    assert tr.validate({"HttpsPort": 0, "QuicPort": 0, "ObfsPort": 0}) == []
    assert tr.changes({}, {"HttpsPort": 0}) == {"HttpsPort": 0}
    assert tr.effective({})["HttpsProxyProtocol"] is False
    assert tr.validate({"HttpsProxyProtocol": True}) == []
    assert tr.changes({}, {"HttpsProxyProtocol": False}) == {}
    assert tr.changes({}, {"HttpsProxyProtocol": True}) == {"HttpsProxyProtocol": True}


def test_host_preferred_transport_read_and_write():
    host_blob = "Address = 203.0.113.9\nSubnet = 10.99.0.2/32\nEd25519PublicKey = BBBB\n"
    assert tr.host_preferred_transport(host_blob) == ""
    updated = tr.set_host_preferred_transport(host_blob, "quic")
    assert tr.host_preferred_transport(updated) == "quic"
    assert "PreferredTransports = quic" in updated
    assert "Ed25519PublicKey = BBBB" in updated
    # Replacing existing preference updates in place without duplicating lines
    updated2 = tr.set_host_preferred_transport(updated, "https")
    assert tr.host_preferred_transport(updated2) == "https"
    assert updated2.count("PreferredTransports") == 1
    # Single-flow UDP (sf) and Single-flow TCP (sftcp)
    for sf_mode in ("sf", "sftcp"):
        u_sf = tr.set_host_preferred_transport(updated2, sf_mode)
        assert tr.host_preferred_transport(u_sf) == sf_mode
    assert tr.validate({"PreferredTransports": ["sf", "sftcp", "plain"]}) == []
    # Setting to "" / auto removes the line cleanly
    cleared = tr.set_host_preferred_transport(updated2, "")
    assert tr.host_preferred_transport(cleared) == ""
    assert "PreferredTransports" not in cleared


def test_multipath_options_validation_and_defaults():
    eff = tr.effective({})
    assert eff["MultipathMode"] == "off"
    assert eff["MultipathConnections"] == 1
    assert tr.validate({"MultipathMode": "flowhash", "MultipathConnections": 4,
                        "MultipathInterface": "eth0:192.168.10.2:100:0"}) == []
    errs = tr.validate({"MultipathMode": "invalid_mode", "MultipathConnections": 99})
    joined = "\n".join(errs)
    assert "MultipathMode: must be one of" in joined
    assert "MultipathConnections: must be between 1 and 8" in joined


def test_peer_no_direct_read_and_write():
    opts = {"Name": "client", "ConnectTo": ["ruvds3", "euvds"]}
    host_blob = "Address = 198.51.100.10\nSubnet = 10.200.240.3/32\nEd25519PublicKey = CCCC\n"
    assert not tr.is_peer_no_direct(opts, host_blob, "euvds")

    # Enable no_direct for euvds — ConnectTo must be preserved as a lower-level setting
    updated_host = tr.set_peer_no_direct(opts, host_blob, "euvds", True)
    assert tr.is_peer_no_direct(opts, updated_host, "euvds")
    assert opts["NoDirectNodes"] == ["euvds"]
    assert opts["ConnectTo"] == ["ruvds3", "euvds"]
    assert "DirectConnect = no" in updated_host
    assert tr.host_no_direct(updated_host)

    # Disable no_direct for euvds — ConnectTo remains intact
    cleared_host = tr.set_peer_no_direct(opts, updated_host, "euvds", False)
    assert not tr.is_peer_no_direct(opts, cleared_host, "euvds")
    assert "NoDirectNodes" not in opts
    assert opts["ConnectTo"] == ["ruvds3", "euvds"]
    assert "DirectConnect" not in cleared_host
    assert not tr.host_no_direct(cleared_host)

    # Host with IndirectData = yes preserves IndirectData when no_direct is toggled
    indirect_blob = host_blob + "IndirectData = yes\n"
    assert not tr.host_no_direct(indirect_blob)
    enabled_indirect = tr.set_host_no_direct(indirect_blob, True)
    assert tr.host_no_direct(enabled_indirect)
    assert "IndirectData = yes" in enabled_indirect
    cleared_indirect = tr.set_host_no_direct(enabled_indirect, False)
    assert not tr.host_no_direct(cleared_indirect)
    assert "IndirectData = yes" in cleared_indirect

    from backend.tinc_control import Node
    node = Node(name="euvds")
    assert not node.no_direct
    node.no_direct = True
    assert node.no_direct
    node.no_direct = False
    assert not node.no_direct


def test_tcp_pacing_and_exit_node_defaults_diff_and_validation():
    eff = tr.effective({})
    assert eff["TcpAutoPacing"] is True
    assert eff["TcpMaxPacingRate"] == 0
    assert eff["ExitNode"] == ""

    assert tr.changes({}, {"TcpAutoPacing": True, "TcpMaxPacingRate": 0, "ExitNode": ""}) == {}
    assert tr.changes({"TcpAutoPacing": "yes"}, {"TcpAutoPacing": True}) == {}
    assert tr.changes({"ExitNode": "exit_a"}, {"ExitNode": ""}) == {"ExitNode": None}

    assert tr.validate({"TcpAutoPacing": False, "TcpMaxPacingRate": 12_500_000, "ExitNode": "auto"}) == []
    errs = tr.validate({"TcpMaxPacingRate": -1}) + tr.validate({"TcpMaxPacingRate": 300_000_000})
    assert len(errs) >= 2





