"""Baseline regression tests (23-Dec-2026 checkpoint).

They pin behaviour that was verified by hand and fixed in this release, so a later change cannot
silently undo it:
  D1  crypto of a multi-port TLS host stays with its own port (tls_port_views)
  D3  asset-type checks and read-only login results reach the observations / CBOM (crypto_records)
  D4  STARTTLS and SQL Server ports are planned with the right check
  D5  heartbleed / insecure renegotiation / compression from sslscan become findings and risks
plus host-type detection, secret redaction and VPN config parsing.

Synthetic data only: TEST-NET addresses (192.0.2.0/24) and hand-written sslscan XML.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import worker
import scanner_spec


SSLSCAN_XML = """<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.1.4" web="http://github.com/rbsec/sslscan">
 <ssltest host="192.0.2.10" sniname="192.0.2.10" port="{port}">
  <protocol type="ssl" version="3" enabled="0" />
  <protocol type="tls" version="1.0" enabled="1" />
  <protocol type="tls" version="1.2" enabled="1" />
  <protocol type="tls" version="1.3" enabled="0" />
  <renegotiation supported="{reneg}" secure="0" />
  <compression supported="{comp}" />
  <heartbleed sslversion="TLSv1.2" vulnerable="{hb}" />
  <heartbleed sslversion="TLSv1.0" vulnerable="0" />
  <cipher status="preferred" sslversion="TLSv1.2" bits="256" cipher="ECDHE-RSA-AES256-GCM-SHA384" id="0xC030" strength="strong" curve="25519" ecdhebits="253" />
  <cipher status="accepted" sslversion="TLSv1.0" bits="128" cipher="RC4-SHA" id="0x0005" strength="medium" />
  <group sslversion="TLSv1.2" bits="128" name="x25519" id="0x001d" />
  <certificate type="full">
   <subject><![CDATA[CN=zz-baseline.test]]></subject>
   <issuer><![CDATA[CN=zz-baseline.test]]></issuer>
   <signature-algorithm>sha256WithRSAEncryption</signature-algorithm>
   <pk error="false" type="RSA" bits="1024" />
   <self-signed>true</self-signed>
   <expired>false</expired>
   <not-valid-before>Jan  1 00:00:00 2026 GMT</not-valid-before>
   <not-valid-after>Jan  1 00:00:00 2027 GMT</not-valid-after>
  </certificate>
 </ssltest>
</document>
"""


def _parse(tmp_path: Path, *, port: int = 443, hb: int = 0, reneg: int = 0, comp: int = 0) -> dict:
    path = tmp_path / f"zz-baseline-{port}.xml"
    path.write_text(SSLSCAN_XML.format(port=port, hb=hb, reneg=reneg, comp=comp), encoding="utf-8")
    return worker.parse_scan_xml(path, "zz-baseline")


def _rule_ids(parsed: dict) -> set[str]:
    return {r.get("rule_id") for r in worker.evaluate_risks(parsed, None, 0)["risks"]}


# ---------------------------------------------------------------- D5: sslscan weaknesses
def test_d5_weaknesses_are_kept_per_port_and_reported(tmp_path):
    parsed = _parse(tmp_path, port=8443, hb=1, reneg=1, comp=1)
    weak = parsed["tls_weaknesses"]["8443"]
    assert weak["heartbleed_vulnerable"] == ["TLSv1.2"]
    assert weak["renegotiation"] == {"supported": True, "secure": False}
    assert weak["compression"] is True
    messages = " ".join(f["message"] for f in parsed["findings"])
    assert "Heartbleed" in messages and "renegotiation" in messages and "compression" in messages
    assert {"TLS-HEARTBLEED", "TLS-INSECURE-RENEGOTIATION", "TLS-COMPRESSION"} <= _rule_ids(parsed)


def test_d5_clean_server_gives_no_weakness_risks(tmp_path):
    parsed = _parse(tmp_path, hb=0, reneg=0, comp=0)
    assert not parsed["tls_weaknesses"]["443"]["heartbleed_vulnerable"]
    ids = _rule_ids(parsed)
    assert not ids & {"TLS-HEARTBLEED", "TLS-INSECURE-RENEGOTIATION", "TLS-COMPRESSION"}


def test_d5_subnet_keys_host_and_port():
    parsed = {
        "protocols": [{"type": "tls", "version": "1.2", "enabled": True}],
        "ciphers": [], "certificates": [],
        "tls_weaknesses": {"192.0.2.10:443": {"heartbleed_vulnerable": ["TLSv1.2"]},
                           "192.0.2.11:8443": {"compression": True}},
    }
    risks = {r["rule_id"]: r for r in worker.evaluate_risks(parsed, None, 0)["risks"]}
    assert "192.0.2.10:443" in risks["TLS-HEARTBLEED"]["component"]
    assert "192.0.2.11:8443" in risks["TLS-COMPRESSION"]["component"]


def test_baseline_tls_findings_still_raised(tmp_path):
    """Old protocols, weak ciphers and a small self-signed key keep producing findings."""
    parsed = _parse(tmp_path)
    messages = " ".join(f["message"] for f in parsed["findings"])
    assert "Deprecated SSL/TLS protocol" in messages
    assert parsed["certificates"][0]["public_key_bits"] == 1024
    assert parsed["certificates"][0]["self_signed"] is True
    assert "CERT-SELF-SIGNED" in _rule_ids(parsed)


# ---------------------------------------------------------------- D1: crypto per port
def test_d1_each_tls_port_keeps_its_own_crypto():
    entry = {
        "ciphers": [{"cipher": "MIXED"}],
        "per_port": {
            "8443": {"ciphers": [{"cipher": "RC4-SHA"}], "groups": [], "certificates": [{"subject": "CN=legacy"}]},
            "443": {"ciphers": [{"cipher": "TLS_AES_256_GCM_SHA384"}], "groups": [{"name": "X25519MLKEM768"}],
                    "certificates": [{"subject": "CN=modern"}]},
            "80": {"ciphers": [], "groups": [], "certificates": [], "protocols": []},
        },
    }
    views = scanner_spec.tls_port_views(entry, 443)
    assert [v["port"] for v in views] == [443, 8443]
    assert views[0]["groups"][0]["name"] == "X25519MLKEM768"
    assert views[1]["ciphers"][0]["cipher"] == "RC4-SHA"
    assert views[1]["certificates"][0]["subject"] == "CN=legacy"


def test_d1_single_port_result_uses_fallback_port():
    views = scanner_spec.tls_port_views({"ciphers": [{"cipher": "X"}]}, 10443)
    assert [v["port"] for v in views] == [10443]
    assert scanner_spec.tls_port_views({}, 443) == []


# ---------------------------------------------------------------- D3: type checks and logins in the CBOM
def _records(parsed: dict) -> list[dict]:
    return scanner_spec.crypto_records({"target": {"host": "192.0.2.20"}, **parsed})


def test_d3_ike_probe_becomes_records():
    recs = _records({"ike_probe": {
        "status": "answered", "pqc": True, "pqc_kem": "ML-KEM-768",
        "preferred": {"encryption": "AES-GCM-256", "prf": "SHA2-256", "integrity": "SHA2-256", "dh": 19, "dh_name": "ECP-256"},
        "accepted_weak": ["DH group 2 (MODP-1024)", "3DES", "SHA1 integrity / PRF"],
    }})
    by = {(r["function"], r["algorithm"], r["claim_type"]) for r in recs}
    assert ("ike_encryption", "AES-GCM-256", "negotiated") in by
    assert ("ike_key_exchange", "ECP-256", "negotiated") in by
    assert ("ike_key_exchange", "ML-KEM-768", "negotiated") in by
    assert ("ike_key_exchange", "MODP-1024", "accepted") in by
    assert ("ike_encryption", "3DES", "accepted") in by
    assert all(r["port"] == 500 and r["protocol"] == "ike" for r in recs)


def test_d3_dnssec_jwks_and_mssql_records():
    recs = _records({
        "type_checks": {"items": [
            {"check": "dnssec", "zone": "signed.test", "keys": [{"algorithm": "RSASHA256", "role": "KSK", "bits": 2048}]},
            {"check": "jwks", "source": "https://192.0.2.20:9443/jwks", "keys": [
                {"kty": "RSA", "alg": "RS256", "bits": 2048, "kid": "k1"}, {"kty": "oct", "alg": "HS256", "kid": "k2"}]},
        ]},
        "mssql_probe": [{"status": "answered", "port": 1433, "cipher": "ECDHE-RSA-AES256-GCM-SHA384",
                         "certificate": {"key_algorithm": "rsaEncryption", "bits": 2048, "signature": "sha256WithRSAEncryption"}}],
    })
    keyed = {(r["protocol"], r["function"], r["algorithm"]): r for r in recs}
    assert keyed[("dns", "dnssec_signing_key", "RSASHA256")]["params"]["zone"] == "signed.test"
    assert keyed[("https", "jwt_signing_key", "RS256")]["port"] == 9443
    assert keyed[("https", "jwt_signing_key", "HS256")]["primitive"] == "mac"
    assert keyed[("tds", "certificate_public_key", "RSA")]["key_size"] == 2048
    assert keyed[("tds", "cipher", "ECDHE-RSA-AES256-GCM-SHA384")]["primitive"] == "ae"


def test_d3_login_inventory_records_carry_the_config_limitation():
    recs = _records({
        "host_inventory": {"status": "ok", "platform": "windows", "port": 5985,
                           "certificates": [{"thumbprint": "AB12", "key_algorithm": "ECC", "bits": 256}],
                           "cipher_suites": ["TLS_AES_256_GCM_SHA384"], "curves": ["MLKEM768", "nistP256"]},
        "device_inventory": {"status": "ok", "vpn": {"encryption": ["3DES"], "integrity": ["SHA1"],
                                                     "dh_groups": [2], "dh_names": ["MODP-1024"]},
                             "snmp": {"v3_weak": ["DES"]}},
    })
    assert recs and all(r["limitation"] for r in recs)
    algs = {(r["protocol"], r["algorithm"], r["primitive"]) for r in recs}
    assert ("host-config", "EC", "signature") in algs          # ECC normalised to EC
    assert ("host-config", "MLKEM768", "kem") in algs
    assert ("device-config", "MODP-1024", "key-agree") in algs
    assert ("device-config", "DES", "block-cipher") in algs


def test_d3_no_records_for_subnet_targets():
    assert scanner_spec.crypto_records({"target": {"host": "192.0.2.0/24"}, "ike_probe": {"status": "answered"}}) == []


@pytest.mark.parametrize("raw, expected", [
    ("rsaEncryption", "RSA"), ("id-ecPublicKey", "EC"), ("ECC", "EC"), ("dsaEncryption", "DSA"), ("Ed25519", "Ed25519")])
def test_key_algorithm_names(raw, expected):
    assert scanner_spec._key_alg_name(raw) == expected


@pytest.mark.parametrize("name, prim", [
    ("AES-GCM-256", "ae"), ("ChaCha20", "ae"), ("RC4-SHA", "stream-cipher"), ("3DES", "block-cipher")])
def test_cipher_primitive(name, prim):
    assert scanner_spec._cipher_primitive(name) == prim


# ---------------------------------------------------------------- D4: check plan per port
def test_d4_starttls_and_mssql_ports_are_routed():
    assert {25, 587, 110, 143, 389}.issubset(worker.STARTTLS_PORTS)
    assert scanner_spec.classify_port_service(25) == "starttls_service"
    assert scanner_spec.classify_port_service(1433) == "mssql_service"
    tools = {"openssl": {"available": True}, "testssl": {"available": False}}
    plan = scanner_spec.plan_checks_for_port(25, tools)
    assert plan and all(row["tool"] != "sslscan" for row in plan)
    mssql = scanner_spec.plan_checks_for_port(1433, tools)
    assert any(row["tool"] == "built-in" and row["status"] == "queued" for row in mssql)


# ---------------------------------------------------------------- host type, redaction, VPN parsing
@pytest.mark.parametrize("ports, expected", [
    ([3306], "Database"), ([1194], "VPN Gateway"), ([25, 443], "Mail Server"),
    ([3389], "Endpoint / Workstation"), ([445], "Storage / File Server"), ([443], "Web / App Server"), ([22], "Server")])
def test_detect_asset_type_from_ports(ports, expected):
    assert worker.detect_asset_type(open_ports=ports) == expected


def test_redact_secrets_hides_passwords():
    out = worker.redact_secrets("snmp-server user zz auth sha secret123 priv aes secret456\nset psksecret ENC abcdef")
    assert "secret123" not in out or "<hidden>" in out
    assert "abcdef" not in out


def test_vpn_config_parsing_names_algorithms():
    v = worker.analyze_vpn_crypto("ike=aes256-sha256-modp2048,3des-sha1-modp1024!\nesp=aes128gcm16-sha256!")
    assert "3DES" in v["encryption"] and "AES-256" in v["encryption"]
    assert 14 in v["dh_groups"] and 2 in v["dh_groups"]
    assert "MODP-1024" in v.get("dh_names", [])
