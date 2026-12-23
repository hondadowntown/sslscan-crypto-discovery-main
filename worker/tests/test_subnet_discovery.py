"""Subnet discovery: two-step port lists, exclusions, UDP IKE / SNMPv3 detection and the host-check items."""
import socket
import threading

import pytest

import worker as w


def test_port_lists_two_steps_do_not_overlap():
    assert len(set(w.SUBNET_PROBE_PORTS)) == len(w.SUBNET_PROBE_PORTS)
    assert len(set(w.SUBNET_EXTRA_PORTS)) == len(w.SUBNET_EXTRA_PORTS)
    assert not set(w.SUBNET_PROBE_PORTS) & set(w.SUBNET_EXTRA_PORTS)
    # the 18 ports the subnet scan used before are all still probed on every address
    old = {443, 8443, 9443, 10443, 80, 8080, 22, 3389, 3306, 5432, 445, 465, 587, 993, 995, 636, 1194, 1723}
    assert old <= set(w.SUBNET_PROBE_PORTS)
    assert len(w.SUBNET_PROBE_PORTS) + len(w.SUBNET_EXTRA_PORTS) >= 60


def test_plain_text_ports_are_not_tls_scanned():
    for p in (23, 5900, 5985):
        assert p in w.NON_TLS_SKIP_PORTS


def test_host_workers_bounded():
    assert 1 <= w.SUBNET_HOST_WORKERS <= 8


def test_parse_exclusions():
    nets = w.parse_exclusions(["192.0.2.5", "192.0.2.64/26", "bad", "", None])
    assert [str(n) for n in nets] == ["192.0.2.5/32", "192.0.2.64/26"]
    assert w.parse_exclusions(None) == []


def _udp_server(handler):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)

    def loop():
        try:
            data, addr = s.recvfrom(65535)
            out = handler(data)
            if out:
                s.sendto(out, addr)
        except OSError:
            pass
        finally:
            s.close()

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def _ike_reply(data: bytes) -> bytes:
    # an IKEv2 responder header with the initiator's SPI and a NO_PROPOSAL_CHOSEN notify
    spi = data[:8]
    notify = bytes([0, 0]) + (8).to_bytes(2, "big") + bytes([0, 0]) + (14).to_bytes(2, "big")
    hdr = spi + b"\x11" * 8 + bytes([41, 0x20, 34, 0x20]) + (0).to_bytes(4, "big") + (28 + len(notify)).to_bytes(4, "big")
    return hdr + notify


def test_udp_ike_answers_on_500_style_port(monkeypatch):
    port = _udp_server(_ike_reply)
    assert w.udp_ike_answers("127.0.0.1", port, timeout=2) is True


def test_udp_ike_natt_marker(monkeypatch):
    seen = {}

    def natt(data):
        seen["marker"] = data[:4]
        return b"\x00\x00\x00\x00" + _ike_reply(data[4:])

    port = _udp_server(natt)
    real = w.udp_ike_answers
    # 4500 is decided by the port number, so map 4500 to the test port
    orig_connect = socket.socket.connect

    def connect(self, addr):
        if addr == ("127.0.0.1", 4500):
            addr = ("127.0.0.1", port)
        return orig_connect(self, addr)

    monkeypatch.setattr(socket.socket, "connect", connect)
    assert real("127.0.0.1", 4500, timeout=2) is True
    assert seen["marker"] == b"\x00\x00\x00\x00"


def test_udp_ike_ignores_other_answers():
    port = _udp_server(lambda d: b"not ike at all, just some bytes back")
    assert w.udp_ike_answers("127.0.0.1", port, timeout=2) is False


def test_udp_ike_no_answer():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    try:
        assert w.udp_ike_answers("127.0.0.1", port, timeout=0.5) is False
    finally:
        s.close()


def test_ber_round_trip():
    blob = w._ber(0x30, w._ber_int(3) + w._ber(0x04, b"x" * 200) + w._ber_int(-1))
    (tag, body), = w._ber_items(blob)
    assert tag == 0x30
    parts = w._ber_items(body)
    assert parts[0] == (0x02, b"\x03")
    assert parts[1] == (0x04, b"x" * 200)
    assert parts[2] == (0x02, b"\xff")


def _snmp_report(request: bytes, engine: bytes, version: int = 3) -> bytes:
    top = w._ber_items(w._ber_items(request)[0][1])
    msg_id = w._ber_items(top[1][1])[0][1]
    usm = w._ber(0x30, w._ber(0x04, engine) + w._ber_int(1) + w._ber_int(2) + w._ber(0x04, b"") * 3)
    pdu = w._ber(0xA8, w._ber_int(0) + w._ber_int(0) + w._ber_int(0) + w._ber(0x30, b""))
    return w._ber(0x30, w._ber_int(version) + w._ber(0x30, w._ber(0x02, msg_id) + w._ber_int(65507) + w._ber(0x04, b"\x00") + w._ber_int(3))
                  + w._ber(0x04, usm) + w._ber(0x30, w._ber(0x04, engine) + w._ber(0x04, b"") + pdu))


def _redirect_161(monkeypatch, port):
    orig_connect = socket.socket.connect

    def connect(self, addr):
        if addr == ("127.0.0.1", 161):
            addr = ("127.0.0.1", port)
        return orig_connect(self, addr)

    monkeypatch.setattr(socket.socket, "connect", connect)


def test_snmpv3_request_has_no_credentials(monkeypatch):
    got = {}

    def agent(data):
        got["req"] = data
        return _snmp_report(data, bytes.fromhex("80001f88800102"))

    _redirect_161(monkeypatch, _udp_server(agent))
    res = w.udp_snmpv3_engine("127.0.0.1", timeout=2)
    assert res == {"version": 3, "engine_id": "80001f88800102"}
    top = w._ber_items(w._ber_items(got["req"])[0][1])
    assert top[0] == (0x02, b"\x03")                      # SNMPv3
    assert w._ber_items(top[1][1])[2] == (0x04, b"\x04")  # reportable, no auth, no privacy
    usm = w._ber_items(w._ber_items(top[2][1])[0][1])
    assert usm[3] == (0x04, b"")                          # empty user name
    assert b"public" not in got["req"]                    # no community string


def test_snmp_v2c_answer_is_not_v3(monkeypatch):
    _redirect_161(monkeypatch, _udp_server(lambda d: _snmp_report(d, b"\x01", version=1)))
    assert w.udp_snmpv3_engine("127.0.0.1", timeout=2) is None


def test_subnet_udp_items():
    ike = {"status": "answered", "ikev2": {"status": "answered"}, "accepted_weak": [], "pqc": {}}
    items = w.subnet_udp_items("192.0.2.7", {"ike": [500], "snmp": {"version": 3, "engine_id": "80ab"}}, ike)
    titles = [i["title"] for i in items]
    assert all(t.startswith("192.0.2.7 · ") for t in titles)
    assert "192.0.2.7 · SNMPv3 · UDP 161" in titles
    snmp = [i for i in items if i["check"] == "snmp"][0]
    assert snmp["status"] == "info" and "80ab" in snmp["summary"]

    only_natt = w.subnet_udp_items("192.0.2.8", {"ike": [4500]}, None)
    assert only_natt == [{"check": "ike", "title": "192.0.2.8 · IKE · UDP 4500", "status": "not_checked",
                          "summary": only_natt[0]["summary"]}]
    assert w.subnet_udp_items("192.0.2.9", {}, None) == []


def test_run_subnet_scan_skips_excluded(monkeypatch):
    probed = []

    def fake_conn(pair, timeout=None):
        probed.append(pair[0])
        raise OSError("closed")

    monkeypatch.setattr(w.socket, "create_connection", fake_conn)
    monkeypatch.setattr(w, "probe_udp_services", lambda ip: probed.append(ip) or {})
    monkeypatch.setattr(w, "log_worker", lambda *a, **k: None)
    parsed, _, _, _ = w.run_subnet_scan("t", {"host": "192.0.2.0/29", "exclusions": ["192.0.2.2", "192.0.2.4/30"]})
    assert set(probed) == {"192.0.2.1", "192.0.2.3"}
    assert parsed["excluded_addresses"] == 4
    assert parsed["live_hosts_count"] == 0
    assert "type_checks" not in parsed
