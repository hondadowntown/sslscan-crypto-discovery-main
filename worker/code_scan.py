"""Source code crypto scan: reads a folder and reports where cryptography is mentioned, and settings in
Dockerfiles, Terraform and config files that switch protection off.

Files are only read, never built or run. A finding carries the file, line number and algorithm; the text
of the line is never returned, so no source code or key leaves this machine. Matching is by pattern, so a
finding means "mentioned here", not "proven to be used".
"""

from __future__ import annotations

import os
import re
from pathlib import Path

MAX_FILES = 5000
MAX_FILE_BYTES = 1024 * 1024
MAX_FINDINGS = 2000

SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", "bower_components", "vendor", "venv", ".venv", "env",
             "__pycache__", "dist", "build", "target", "bin", "obj", "coverage", ".idea", ".vs", ".next"}
CODE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".scala", ".cs", ".go",
             ".php", ".rb", ".rs", ".c", ".h", ".cpp", ".cc", ".hpp", ".m", ".swift", ".sql", ".sh", ".ps1"}
CONFIG_EXTS = {".yml", ".yaml", ".json", ".toml", ".conf", ".cfg", ".cnf", ".ini", ".properties", ".xml",
               ".tf", ".tfvars", ".env", ".config"}
KEY_EXTS = {".pem", ".key", ".crt", ".cer"}
NAMED_FILES = {"dockerfile", "makefile", "gemfile", "go.mod", ".env", ".htaccess", "sshd_config", "ssh_config"}
# Generated dependency locks repeat every package name and hash; the manifest beside them is enough.
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "cargo.lock", "poetry.lock"}

# quantum: "vulnerable" (broken by a large quantum computer), "weak" (already weak today),
# "review" (smaller safety margin), "safe" (a post-quantum algorithm)
ADVICE = {
    "public_key": "Plan a move to ML-KEM (key exchange) or ML-DSA (signatures).",
    "hash": "Use SHA-256 or stronger.",
    "cipher": "Use AES-256-GCM or ChaCha20-Poly1305.",
    "aes128": "Prefer AES-256 for data that must stay secret for many years.",
    "mode": "ECB leaks patterns. Use an authenticated mode such as GCM.",
    "protocol": "Use TLS 1.2 or TLS 1.3.",
    "verify": "Certificate checking is switched off. Turn it on.",
    "pqc": "Post-quantum algorithm already in use.",
    "key": "A private key is stored in the code. Remove it, rotate it and keep it in a secrets store.",
}


def _rule(algorithm: str, pattern: str, quantum: str, severity: str, advice: str, flags: int = 0):
    return (algorithm, re.compile(pattern, flags), quantum, severity, ADVICE[advice])


def _word(*forms: str) -> str:
    """A name that stands alone or starts a camelCase part: RSA_2048, rsa.generate, NewRSAKey, but not 'versa'."""
    upper = "|".join(f for f in forms if f[0].isupper())
    every = "|".join(forms)
    return rf"(?:(?<![A-Za-z])(?:{every})|(?<=[a-z])(?:{upper}))(?![a-z])"


RULES = (
    _rule("RSA", _word("RSA", "Rsa", "rsa") + r"|\bRS(?:256|384|512)\b|\bPS(?:256|384|512)\b", "vulnerable", "High", "public_key"),
    _rule("ECC", r"(?i:ecdsa|ecdhe?(?![a-z])|secp(?:192|224|256|384|521)[rk]1|prime256v1|brainpoolP\d+|elliptic.?curve)|\bES(?:256|384|512)\b|\bECC\b", "vulnerable", "High", "public_key"),
    _rule("Ed25519 / X25519", r"(?i:(?<![a-z])(?:ed25519|x25519|ed448|x448|curve25519))(?!(?i:mlkem))", "vulnerable", "Medium", "public_key"),
    _rule("Diffie-Hellman", r"(?i:diffie.?hellman|\bdhparam\b|\bffdhe\d+|\bDHE[-_])", "vulnerable", "High", "public_key"),
    _rule("DSA", r"(?<![A-Za-z-])(?:DSA|Dsa|dsa)(?![A-Za-z])", "vulnerable", "High", "public_key"),
    _rule("MD5", r"(?i:(?<![a-z])md5(?![0-9]))", "weak", "High", "hash"),
    _rule("SHA-1", r"(?i:(?<![a-z])sha-?1(?![0-9]))", "weak", "Medium", "hash"),
    _rule("3DES", r"(?i:3des|triple.?des|desede|des-ede3)", "weak", "High", "cipher"),
    _rule("DES", r"(?<![A-Za-z0-9_])DES(?![A-Za-z0-9_-])|(?i:\bdes-(?:cbc|ecb)\b)|\bDES\.(?:new|MODE_)", "weak", "High", "cipher"),
    _rule("RC4", r"(?i:(?<![a-z])(?:rc4|arc4|arcfour)(?![0-9]))", "weak", "High", "cipher"),
    _rule("ECB mode", r"(?i:aes[-_/]?(?:128|192|256)?[-_/]ecb|MODE_ECB|CipherMode\.ECB|/ECB/|\bNewECB)", "weak", "High", "mode"),
    _rule("AES-128", r"(?i:aes[-_]?128(?![0-9]))", "review", "Low", "aes128"),
    _rule("SSL 2.0 / 3.0", r"(?i:\bsslv[23](?![0-9.])|PROTOCOL_SSLv[23]|SecurityProtocolType\.Ssl3)", "weak", "High", "protocol"),
    _rule("TLS 1.0 / 1.1", r"(?i:\btlsv?1\.[01](?![0-9])|PROTOCOL_TLSv1(?:_1)?\b|VersionTLS1[01]\b|SecurityProtocolType\.Tls(?:11)?\b|\bTLSv1_(?:0|1)\b)", "weak", "High", "protocol"),
    _rule("Certificate check off", r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|CERT_NONE|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:false|0)\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", "weak", "High", "verify"),
    _rule("ML-KEM", r"(?i:ml[-_]?kem|kyber(?:512|768|1024)?)", "safe", "Info", "pqc"),
    _rule("ML-DSA", r"(?i:ml[-_]?dsa|dilithium)", "safe", "Info", "pqc"),
    _rule("SLH-DSA", r"(?i:slh[-_]?dsa|sphincs)", "safe", "Info", "pqc"),
)

PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
COMMENT_RE = re.compile(r"^\s*(?://|#|\*|/\*|--|<!--)")

# Crypto libraries by the name a dependency manifest uses.
LIBRARIES = (
    "cryptography", "pycryptodome", "pycrypto", "pynacl", "pyopenssl", "paramiko", "pyjwt", "python-jose", "liboqs", "oqs",
    "crypto-js", "node-forge", "jsonwebtoken", "jose", "bcrypt", "bcryptjs", "elliptic", "tweetnacl", "node-rsa", "sshpk",
    "bcprov-jdk18on", "bcprov-jdk15on", "bcpkix-jdk18on", "bcpkix-jdk15on", "conscrypt", "nimbus-jose-jwt", "jjwt",
    "golang.org/x/crypto", "phpseclib/phpseclib", "defuse/php-encryption", "firebase/php-jwt",
    "BouncyCastle.Cryptography", "Portable.BouncyCastle", "System.IdentityModel.Tokens.Jwt", "openssl", "ring", "rustls",
)
MANIFEST_RE = re.compile(r"^(?:requirements[^/]*\.txt|package\.json|pom\.xml|build\.gradle(?:\.kts)?|go\.mod|composer\.json|"
                         r"gemfile|cargo\.toml|pyproject\.toml|[^/]*\.csproj|packages\.config)$", re.I)
_LIB_RES = tuple((name, re.compile(rf"(?<![A-Za-z0-9._/-]){re.escape(name)}(?![A-Za-z0-9._/-])", re.I)) for name in LIBRARIES)
_VERSION_RE = re.compile(r"(?<![A-Za-z0-9])v?(\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9]+)?)")


# Settings in Dockerfiles, Terraform, server config and connection strings: not an algorithm name, but a
# switch that turns protection off. Same shape as RULES, with its own advice.
def _setting(name: str, pattern: str, severity: str, advice: str, quantum: str = "weak"):
    return (name, re.compile(pattern, re.I), quantum, severity, advice)


SETTING_RULES = (
    _setting("Certificate check off",
             r"\bcurl\b[^|&;#\n]*\s(?:-[a-z]*k[a-z]*|--insecure)(?=\s|$|['\"])|\bwget\b[^|&;#\n]*--no-check-certificate"
             r"|--trusted-host\b|strict-ssl[\s=]+false|GIT_SSL_NO_VERIFY[\s=]+['\"]?(?:1|true)|sslverify[\s=]+['\"]?false"
             r"|TrustServerCertificate\s*=\s*(?:true|yes)|\bproxy_ssl_verify\s+off\b|\bssl\b[^#\n]*\bverify\s+none\b",
             "High", ADVICE["verify"]),
    _setting("Unsigned packages allowed", r"--allow-unauthenticated\b|\[trusted=yes\]", "High",
             "Install only signed packages."),
    _setting("Connection without TLS",
             r"\bsslmode\s*[=:]\s*['\"]?disable\b|\bssl-mode\s*=\s*['\"]?disabled\b|\buseSSL\s*=\s*false\b"
             r"|(?<![\w.-])ssl['\"]?\s*[=:]\s*['\"]?false\b|\bEncrypt\s*=\s*(?:false|no)\b"
             r"|\brequire_secure_transport['\"]?[\s=:,]+(?:value\s*=\s*)?['\"]?(?:off|0)\b"
             r"|\bssl_enforcement_enabled\s*=\s*false\b|\bssl\s*=\s*off\b",
             "High", "Require TLS for this connection."),
    _setting("Plain HTTP allowed",
             r"\b(?:https_only|enable_https_traffic_only|https_traffic_only_enabled)['\"]?\s*[=:]\s*['\"]?false\b"
             r"|\bviewer_?protocol_?policy['\"]?\s*[=:]\s*['\"]?allow-all\b",
             "High", "Allow HTTPS only."),
    _setting("Encryption turned off",
             r"\b(?:storage_?encrypted|at_?rest_?encryption_?enabled|transit_?encryption_?enabled|encryption_?enabled"
             r"|encrypted)['\"]?\s*[=:]\s*['\"]?false\b",
             "High", "Turn encryption on."),
    _setting("Old TLS allowed",
             r"\bmin(?:imum)?_?(?:tls|protocol)_?version['\"]?\s*[=:]\s*['\"]?(?:TLS1_[01]\b|1\.[01]\b|TLS_?1\.[01]"
             r"|TLSv1(?!\.[23]|_[23](?!\d)))|ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-[01]-|FS-2018-06)"
             r"|\bssl_protocols\b[^#;]*\sTLSv1(?![.\d])",
             "High", ADVICE["protocol"]),
    _setting("Key rotation off", r"\benable_?key_?rotation['\"]?\s*[=:]\s*['\"]?false\b", "Medium",
             "Turn on yearly key rotation.", "review"),
)

# Every setting rule needs one of these words, so most lines skip them all.
_SETTING_HINT_RE = re.compile(r"curl|wget|ssl|tls|encrypt|trusted|unauthenticated|https|protocol|rotation|require_secure|ELBSecurity", re.I)

# In a cipher or protocol list, "!MD5" and "-TLSv1.1" switch something off: they are not uses of it.
_LIST_LINE_RE = re.compile(r"ssl_?protocols?|ssl_?ciphers?|SSLCipherSuite|ciphers|ssl-default-", re.I)
_SWITCHED_OFF_RE = re.compile(r"(?<![A-Za-z0-9_])[!-][A-Za-z0-9][A-Za-z0-9_.+]*(?:-[A-Za-z0-9_.+]+)*")
_INI_COMMENT_RE = re.compile(r"^\s*;")
_TF_BLOCK_RE = re.compile(r'^[ \t]*resource\s+"(aws_db_instance|aws_rds_cluster|aws_ebs_volume)"\s+"[^"]+"\s*\{', re.M)


def _terraform_unset(text: str) -> list[int]:
    """Line numbers of databases and disks that never mention encryption (off by default in AWS)."""
    lines = []
    for match in _TF_BLOCK_RE.finditer(text):
        depth, end = 1, match.end()
        while end < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        body = text[match.end():end]
        key = "encrypted" if match.group(1) == "aws_ebs_volume" else "storage_encrypted"
        # A copy or replica takes its encryption from the source.
        inherited = r"snapshot_id|snapshot_identifier|replicate_source_db|replication_source_identifier|global_cluster_identifier"
        if not re.search(rf"^[ \t]*(?:{key}|{inherited})[ \t]*=", body, re.M):
            lines.append(text.count("\n", 0, match.start()) + 1)
    return lines


class CodeScanError(ValueError):
    pass


def resolve_folder(root: str | Path, folder: str) -> Path:
    """The folder to scan. It must be inside the code root set on this scanner."""
    base = Path(root).resolve()
    if not base.is_dir():
        raise CodeScanError("This scanner has no code folder. Create the 'code' folder next to its docker-compose.yml.")
    name = str(folder or "").replace("\\", "/").strip().strip("/")
    if name in ("", "."):
        return base
    if ":" in name or any(part in ("..", "") for part in name.split("/")):
        raise CodeScanError("Give a folder name inside the scanner's code folder, without '..' or a drive letter.")
    target = (base / name).resolve()
    if target != base and base not in target.parents:
        raise CodeScanError("That folder is outside the scanner's code folder.")
    if not target.is_dir():
        raise CodeScanError(f"Folder '{name}' was not found in the scanner's code folder.")
    return target


def list_folders(root: str | Path, limit: int = 100) -> list[str]:
    """Top-level folders of the code root, offered in the app."""
    base = Path(root)
    if not base.is_dir():
        return []
    return sorted(p.name for p in base.iterdir() if p.is_dir() and not p.is_symlink() and p.name not in SKIP_DIRS)[:limit]


def _wanted(name: str) -> bool:
    low = name.lower()
    if low in SKIP_FILES or low.endswith((".min.js", ".min.css", ".map")):
        return False
    ext = os.path.splitext(low)[1]
    return (ext in CODE_EXTS or ext in CONFIG_EXTS or ext in KEY_EXTS or low in NAMED_FILES
            or low.startswith(("dockerfile.", ".env.")) or bool(MANIFEST_RE.match(low)))


def scan_folder(root: str | Path, folder: str = "", *, should_stop=None) -> dict:
    base = resolve_folder(root, folder)
    findings: list[dict] = []
    libraries: list[dict] = []
    scanned = skipped = 0
    truncated = False

    for current, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d.lower() not in SKIP_DIRS and not os.path.islink(os.path.join(current, d)))
        for name in sorted(files):
            if should_stop:
                should_stop()
            path = Path(current) / name
            if path.is_symlink() or not _wanted(name):
                continue
            if scanned >= MAX_FILES or len(findings) >= MAX_FINDINGS:
                truncated = True
                break
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
                raw = path.read_bytes()
            except OSError:
                skipped += 1
                continue
            if b"\0" in raw[:8192]:
                skipped += 1
                continue
            scanned += 1
            rel = path.relative_to(base).as_posix()
            manifest = bool(MANIFEST_RE.match(name.lower()))
            certificate_file = os.path.splitext(name.lower())[1] in KEY_EXTS
            config = os.path.splitext(name.lower())[1] in CONFIG_EXTS
            text = raw.decode("utf-8", errors="replace")
            if name.lower().endswith(".tf"):
                findings.extend({"file": rel, "line": number, "algorithm": "Encryption not set", "quantum": "weak",
                                 "severity": "High", "advice": "Set storage_encrypted / encrypted = true.", "in_comment": False}
                                for number in _terraform_unset(text))
            for number, line in enumerate(text.split("\n"), start=1):
                if len(line) > 2000:  # minified or encoded data, not code a person wrote
                    continue
                if PRIVATE_KEY_RE.search(line):
                    findings.append({"file": rel, "line": number, "algorithm": "Private key", "quantum": "exposed",
                                     "severity": "Critical", "advice": ADVICE["key"], "in_comment": False})
                    continue
                if certificate_file:
                    continue  # base64 certificate text would only give chance matches
                comment = bool(COMMENT_RE.match(line) or (config and _INI_COMMENT_RE.match(line)))
                checked = _SWITCHED_OFF_RE.sub(" ", line) if _LIST_LINE_RE.search(line) else line
                seen = set()
                rules = RULES + SETTING_RULES if _SETTING_HINT_RE.search(checked) else RULES
                for algorithm, pattern, quantum, severity, advice in rules:
                    if algorithm not in seen and pattern.search(checked):
                        seen.add(algorithm)
                        findings.append({"file": rel, "line": number, "algorithm": algorithm, "quantum": quantum,
                                         "severity": "Info" if comment else severity, "advice": advice, "in_comment": comment})
                if manifest:
                    for library, pattern in _LIB_RES:
                        found = pattern.search(line)
                        if found:
                            version = _VERSION_RE.search(line[found.end():])
                            libraries.append({"file": rel, "line": number, "name": library, "version": version.group(1) if version else ""})
        if truncated:
            break

    if len(findings) > MAX_FINDINGS:
        findings, truncated = findings[:MAX_FINDINGS], True

    summary: dict[str, dict] = {}
    for item in findings:
        if item["in_comment"]:
            continue
        row = summary.setdefault(item["algorithm"], {"algorithm": item["algorithm"], "quantum": item["quantum"],
                                                     "severity": item["severity"], "count": 0, "files": set()})
        row["count"] += 1
        row["files"].add(item["file"])
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    rows = sorted(({**row, "files": len(row["files"])} for row in summary.values()),
                  key=lambda r: (order[r["severity"]], -r["count"], r["algorithm"]))
    return {
        "folder": str(folder or "").replace("\\", "/").strip("/"),
        "files_scanned": scanned,
        "files_skipped": skipped,
        "truncated": truncated,
        "summary": rows,
        "findings": findings,
        "libraries": libraries[:500],
    }
