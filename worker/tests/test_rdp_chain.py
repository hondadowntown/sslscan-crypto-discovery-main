"""RDP security negotiation and certificate-chain parsing (no external servers: a local socket plays RDP)."""
from __future__ import annotations

import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import worker as W  # noqa: E402

CHAIN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1.5" web="http://github.com/rbsec/sslscan">
 <ssltest host="198.51.100.7" sniname="198.51.100.7" port="443">
  <protocol type="tls" version="1.2" enabled="1" />
  <certificates>
   <certificate type="full">
    <certificate-blob>LEAF</certificate-blob>
    <subject><![CDATA[CN=zz-good.example]]></subject>
    <issuer><![CDATA[CN=ZZ Test Intermediate]]></issuer>
    <serial>1000</serial>
    <pk error="false" type="RSA" bits="2048" />
   </certificate>
   <certificate type="full">
    <certificate-blob>INTERMEDIATE</certificate-blob>
    <subject><![CDATA[CN=ZZ Test Intermediate]]></subject>
    <issuer><![CDATA[CN=ZZ Test Root]]></issuer>
    <serial>2000</serial>
    <pk error="false" type="RSA" bits="2048" />
   </certificate>
  </certificates>
  <certificates>
   <certificate type="short">
    <signature-algorithm>sha256WithRSAEncryption</signature-algorithm>
    <subject><![CDATA[zz-good.example]]></subject>
    <altnames><![CDATA[DNS:zz-good.example]]></altnames>
    <issuer><![CDATA[ZZ Test Intermediate]]></issuer>
    <self-signed>false</self-signed>
    <expired>true</expired>
   </certificate>
  </certificates>
 </ssltest>
</document>
"""


def test_chain_is_kept_and_leaf_merged(tmp_path):
    xml = tmp_path / "chain.xml"
    xml.write_text(CHAIN_XML, encoding="utf-8")
    parsed = W.parse_scan_xml(xml, "t1")
    certs = parsed["certificates"]
    assert len(certs) == 2, "the short record merges into the leaf instead of counting as a third certificate"
    assert [c["chain_position"] for c in certs] == [0, 1]
    leaf, inter = certs
    assert leaf["pem"] == "LEAF" and leaf["expired"] is True and leaf["sans"] == ["zz-good.example"]
    assert inter["pem"] == "INTERMEDIATE" and inter["expired"] is False


def test_same_count_merge_unchanged():
    certs = [{"type": "full", "pem": "A", "expired": False}, {"type": "short", "expired": True, "sans": ["a"]}]
    merged = W._merge_full_and_short_certs(certs)
    assert merged == [{"type": "full", "pem": "A", "expired": True, "sans": ["a"]}]


def _serve_once(reply: bytes | None):
    """A one-connection server that reads the X.224 request and sends `reply` (None: close at once)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    seen: dict = {}

    def run():
        conn, _ = srv.accept()
        with conn:
            seen["request"] = conn.recv(64)
            if reply:
                conn.sendall(reply)
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return port, seen


def _cc(neg: bytes = b"") -> bytes:
    x224 = bytes([6 + len(neg), 0xD0, 0, 0, 0x12, 0x34, 0]) + neg
    return bytes([3, 0, 0, 4 + len(x224)]) + x224


def test_rdp_picks_tls_without_nla():
    port, seen = _serve_once(_cc(bytes([2, 0, 8, 0, 1, 0, 0, 0])))
    res = W.probe_rdp_security("127.0.0.1", port)
    assert res["status"] == "tls" and res["selected"] == "TLS" and res["nla"] is False
    assert "Network Level Authentication is not required" in res["summary"]
    # The request offers TLS | CredSSP | CredSSP-EX and carries no credentials.
    assert seen["request"][-4:] == bytes([0x0B, 0, 0, 0]) and len(seen["request"]) == 19


def test_rdp_picks_credssp():
    port, _ = _serve_once(_cc(bytes([2, 0, 8, 0, 2, 0, 0, 0])))
    res = W.probe_rdp_security("127.0.0.1", port)
    assert res["status"] == "tls" and res["nla"] is True


def test_rdp_refuses_tls():
    port, _ = _serve_once(_cc(bytes([3, 0, 8, 0, 2, 0, 0, 0])))
    res = W.probe_rdp_security("127.0.0.1", port)
    assert res["status"] == "no_tls" and "Standard RDP Security" in res["summary"]


def test_rdp_server_without_negotiation():
    port, _ = _serve_once(_cc())
    res = W.probe_rdp_security("127.0.0.1", port)
    assert res["status"] == "no_tls"


def test_not_an_rdp_server():
    port, _ = _serve_once(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    res = W.probe_rdp_security("127.0.0.1", port)
    assert res["status"] == "error"


def test_rdp_no_tls_is_recorded_without_sslscan(monkeypatch):
    monkeypatch.setattr(W, "probe_rdp_security", lambda h, p: {"status": "no_tls", "summary": "only Standard RDP Security is offered"})
    monkeypatch.setattr(W, "run_docker_scan", lambda *a, **k: (_ for _ in ()).throw(AssertionError("sslscan must not run")))
    acc = W.new_port_accumulator()
    W.collect_port_evidence(acc, "198.51.100.7", 3389, {"timeout": 5}, "k", "test")
    fields = W.port_evidence_fields(acc)
    assert fields["rdp"]["3389"]["status"] == "no_tls"
    assert fields["port_probes"]["3389"] == {"status": "failed_handshake", "error": "RDP: only Standard RDP Security is offered"}
    assert any(f["severity"] == "high" for f in acc["findings"])


def test_rdp_tls_runs_sslscan_with_preamble(monkeypatch):
    calls = []
    monkeypatch.setattr(W, "probe_rdp_security", lambda h, p: {"status": "tls", "selected": "TLS", "nla": False, "summary": "x"})

    def fake_scan(key, req):
        calls.append(req)
        return ({"protocols": [{"type": "tls", "version": "1.2", "enabled": True}], "ciphers": [], "certificates": [],
                 "chain_check": {"trusted": True}}, "", 0, 0.1)

    monkeypatch.setattr(W, "run_docker_scan", fake_scan)
    acc = W.new_port_accumulator()
    W.collect_port_evidence(acc, "198.51.100.7", 3389, {"timeout": 5}, "k", "test")
    assert calls and calls[0]["rdp"] is True
    assert acc["per_port"]["3389"]["preamble"] == "rdp" and acc["per_port"]["3389"]["chain_check"] == {"trusted": True}
    assert 3389 in acc["tls_ports"]


def test_revocation_summary_needs_a_signed_answer():
    R = W.revocation_summary
    assert R({"status": "good", "response_verified": True}, {"status": "not_listed"}) == "good"
    assert R({"status": "good", "response_verified": False}, {"status": "error"}) == "unknown"
    assert R({"status": "not_checked"}, {"status": "good", "signature_verified": False}) == "unknown"
    assert R({"status": "not_listed"}, {"status": "good", "signature_verified": True}) == "good"
    assert R({"status": "revoked"}, {"status": "good", "signature_verified": True}) == "revoked"
    assert R({"status": "not_listed"}, {"status": "not_listed"}) == "not_listed"
