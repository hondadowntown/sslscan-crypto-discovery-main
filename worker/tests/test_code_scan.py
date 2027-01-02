"""Source code crypto scan: synthetic files only."""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from code_scan import CodeScanError, list_folders, resolve_folder, scan_folder  # noqa: E402


def write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def found(result: dict, file: str) -> set:
    return {f["algorithm"] for f in result["findings"] if f["file"] == file}


@pytest.fixture()
def root(tmp_path):
    (tmp_path / "app").mkdir()
    return tmp_path


def test_common_algorithms_in_several_languages(root):
    write(root, "app/a.py", "key = rsa.generate_private_key(2048)\nh = hashlib.md5(x)\nrequests.get(u, verify=False)\n")
    write(root, "app/b.js", "crypto.createHash('sha1')\ncreateCipheriv('aes-128-cbc', k, iv)\n{ rejectUnauthorized: false }\n")
    write(root, "app/C.java", 'Cipher.getInstance("DESede/ECB/PKCS5Padding");\nKeyPairGenerator.getInstance("EC"); // secp256r1\n')
    write(root, "app/d.go", "conf := &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}\nk, _ := NewRSAKey()\n")
    write(root, "app/e.conf", "ssl_protocols SSLv3 TLSv1.1;\nssl_ecdh_curve X25519MLKEM768;\n")
    result = scan_folder(root, "app")
    assert found(result, "a.py") == {"RSA", "MD5", "Certificate check off"}
    assert found(result, "b.js") == {"SHA-1", "AES-128", "Certificate check off"}
    assert {"3DES", "ECB mode", "ECC"} <= found(result, "C.java")
    assert found(result, "d.go") == {"TLS 1.0 / 1.1", "Certificate check off", "RSA"}
    assert {"SSL 2.0 / 3.0", "TLS 1.0 / 1.1", "ML-KEM"} <= found(result, "e.conf")
    assert "Ed25519 / X25519" not in found(result, "e.conf")  # the hybrid group is not plain X25519
    assert result["files_scanned"] == 5


def test_ordinary_words_are_not_findings(root):
    write(root, "app/words.py", "description = 'vice versa, the designer decides; persand'\nnodes = describe(items)\n"
                                "checksum = sha256(data)\nversion = 'TLSv1.2 and TLSv1.3'\nd = dsalt + adsact\n")
    assert scan_folder(root, "app")["findings"] == []


def test_comments_are_marked_and_left_out_of_the_summary(root):
    write(root, "app/a.py", "# we stopped using MD5 here\nx = 1\n")
    result = scan_folder(root, "app")
    assert [(f["algorithm"], f["severity"], f["in_comment"]) for f in result["findings"]] == [("MD5", "Info", True)]
    assert result["summary"] == []


def test_private_key_is_located_but_never_returned(root):
    write(root, "app/id.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAzzzzSECRETzzzz\n-----END RSA PRIVATE KEY-----\n")
    write(root, "app/s.py", "password = 'TOPSECRET'; h = md5(password)\n")
    result = scan_folder(root, "app")
    text = json.dumps(result)
    assert "SECRET" not in text and "TOPSECRET" not in text
    assert [(f["file"], f["line"], f["severity"]) for f in result["findings"] if f["algorithm"] == "Private key"] == [("id.pem", 1, "Critical")]


def test_libraries_come_from_manifests_only(root):
    write(root, "app/requirements.txt", "cryptography==41.0.3\nrequests==2.0\n")
    write(root, "app/package.json", '{"dependencies": {"jsonwebtoken": "^9.0.2", "react": "19.0.0"}}\n')
    write(root, "app/notes.py", "import cryptography\n")
    libs = {(l["name"], l["version"]) for l in scan_folder(root, "app")["libraries"]}
    assert libs == {("cryptography", "41.0.3"), ("jsonwebtoken", "9.0.2")}


def test_skips_dependencies_binaries_and_large_files(root):
    write(root, "app/node_modules/x/a.js", "md5()\n")
    write(root, "app/.git/config.ini", "md5\n")
    (root / "app" / "blob.py").write_bytes(b"\0\1md5")
    write(root, "app/big.py", "md5\n" * 400000)
    result = scan_folder(root, "app")
    assert result["findings"] == [] and result["files_skipped"] == 2


def test_folder_cannot_leave_the_code_root(root, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    write(outside, "secret.py", "md5\n")
    for bad in ("..", "../x", "app/../..", str(outside), "C:/Windows", "a//b"):
        with pytest.raises(CodeScanError):
            resolve_folder(root / "app", bad)
    with pytest.raises(CodeScanError):
        resolve_folder(root, "missing")
    try:
        os.symlink(outside, root / "app" / "link", target_is_directory=True)
    except OSError:
        return  # this machine may not allow symlinks
    assert scan_folder(root, "app")["findings"] == []
    with pytest.raises(CodeScanError):
        resolve_folder(root / "app", "link")


def test_list_folders(root):
    (root / "billing").mkdir()
    (root / "node_modules").mkdir()
    assert list_folders(root) == ["app", "billing"]
    assert list_folders(root / "nope") == []


def _found(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    report = scan_folder(tmp_path)
    (tmp_path / name).unlink()
    return {(f["algorithm"], f["line"]) for f in report["findings"] if not f["in_comment"]}


def test_dockerfile_switches_protection_off(tmp_path):
    found = _found(tmp_path, "Dockerfile", "\n".join([
        "RUN curl -fsSLk https://x.example/a.sh",
        "RUN wget --no-check-certificate https://x.example/b",
        "RUN pip install --trusted-host pypi.example pkg",
        "ENV GIT_SSL_NO_VERIFY=1",
        "RUN apt-get install -y --allow-unauthenticated pkg",
        "RUN curl -fsSL https://x.example/ok.sh | tar -xk",
        "# RUN curl -k https://x.example",
    ]))
    assert found == {("Certificate check off", 1), ("Certificate check off", 2), ("Certificate check off", 3),
                     ("Certificate check off", 4), ("Unsigned packages allowed", 5)}


def test_terraform_settings(tmp_path):
    found = _found(tmp_path, "main.tf", "\n".join([
        'resource "aws_db_instance" "a" {',
        '  engine = "mysql"',
        '}',
        'resource "aws_db_instance" "b" {',
        '  tags = { Name = "b" }',
        '  storage_encrypted = true',
        '}',
        'resource "aws_ebs_volume" "c" {',
        '  encrypted = false',
        '}',
        'min_tls_version = "TLS1_0"',
        'ssl_policy = "ELBSecurityPolicy-2016-08"',
        'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"',
        'minimum_protocol_version = "TLSv1.2_2021"',
        'minimum_protocol_version = "TLSv1_2016"',
        'viewer_protocol_policy = "allow-all"',
        'enable_key_rotation = false',
    ]))
    assert found == {("Encryption not set", 1), ("Encryption turned off", 9), ("Old TLS allowed", 11),
                     ("Old TLS allowed", 12), ("Old TLS allowed", 15), ("Plain HTTP allowed", 16), ("Key rotation off", 17)}


def test_connection_strings_and_server_config(tmp_path):
    assert _found(tmp_path, "app.env.yml", "url: postgres://u@h/db?sslmode=disable\nssl: false\nssl: true\n") == {
        ("Connection without TLS", 1), ("Connection without TLS", 2)}
    assert _found(tmp_path, "nginx.conf", "ssl_protocols TLSv1 TLSv1.2;\nssl_protocols TLSv1.2 TLSv1.3;\n") == {
        ("Old TLS allowed", 1)}


def test_names_that_are_switched_off_are_not_findings(tmp_path):
    assert _found(tmp_path, "ssl.conf", "\n".join([
        "ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES;",
        "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1",
    ])) == set()
    # what stays switched on is still reported
    assert ("3DES", 1) in _found(tmp_path, "ssl.conf", "ssl_ciphers ECDHE-RSA-DES-CBC3-SHA:3DES:!MD5;\n")
