"""MySQL / MariaDB / PostgreSQL encryption settings, read with a read-only database login.

Only SHOW / SELECT statements are sent. No table data is read. The login is used over TLS only: when the
server offers no TLS, the password is not sent at all.
"""
from __future__ import annotations

import re
import ssl

MYSQL, PGSQL = "mysql", "postgresql"
NAMES = {MYSQL: "MySQL", PGSQL: "PostgreSQL"}
DEFAULT_PORTS = {MYSQL: 3306, PGSQL: 5432}
_SYSTEM_SCHEMAS = "'mysql','sys','performance_schema','information_schema'"


def engine_of(value) -> str:
    """'MySQL / MariaDB' -> mysql, 'PostgreSQL' -> postgresql, anything else -> ''."""
    v = str(value or "").lower()
    if "mysql" in v or "maria" in v:
        return MYSQL
    return PGSQL if "postgres" in v else ""


def engines_for(db_engine, open_ports) -> list[tuple[str, int]]:
    """Which engines to log in to: the chosen one, or (Any engine) whichever default port is open."""
    chosen = str(db_engine or "").strip()
    if chosen and chosen.lower() != "any engine":
        engine = engine_of(chosen)
        return [(engine, DEFAULT_PORTS[engine])] if engine else []
    return [(e, p) for e, p in DEFAULT_PORTS.items() if p in open_ports]


def _item(check: str, title: str, status: str, summary: str, rule: str = "", likelihood: int = 3) -> dict:
    it = {"check": check, "title": title, "status": status, "summary": summary, "source": "database login (read-only queries)"}
    if rule:
        it.update({"rule_id": rule, "channel": "Classical", "likelihood": likelihood})
    return it


def _try(query, sql):
    """Rows, or None when the server refuses the statement (no permission, unknown table)."""
    try:
        return list(query(sql))
    except Exception:
        return None


def _old_versions(value: str) -> list[str]:
    return [v for v in (p.strip() for p in str(value or "").split(",")) if v in ("TLSv1", "TLSv1.0", "TLSv1.1")]


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _schema_name(raw) -> str:
    # InnoDB file names encode special characters, e.g. my@002ddb for my-db.
    return re.sub(r"@([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), str(raw))


def mysql_items(query, where: str) -> list[dict]:
    names = ("version", "require_secure_transport", "tls_version", "default_authentication_plugin",
             "default_table_encryption", "innodb_redo_log_encrypt", "innodb_undo_log_encrypt",
             "binlog_encryption", "innodb_encrypt_tables", "innodb_encrypt_log", "encrypt_binlog")
    sql = "SHOW GLOBAL VARIABLES WHERE Variable_name IN (%s)" % ",".join(f"'{n}'" for n in names)
    var = {str(k).lower(): str(v) for k, v in query(sql)}
    session = {str(k).lower(): str(v) for k, v in (_try(query, "SHOW SESSION STATUS LIKE 'Ssl\\_%'") or [])}
    version = var.get("version", "")
    maria = "mariadb" in version.lower()
    label = "MariaDB" if maria else "MySQL"
    items = []

    required = var.get("require_secure_transport", "").upper()
    tls = var.get("tls_version", "")
    used = " ".join(x for x in (session.get("ssl_version"), session.get("ssl_cipher")) if x)
    text = f"Version {version}. " + (f"This login used {used}. " if used else "") + (f"Allowed: {tls}. " if tls else "")
    if required in ("ON", "1"):
        items.append(_item("db_tls", f"{label} TLS · {where}", "ok", text + "Every connection must use TLS."))
    elif required in ("OFF", "0"):
        items.append(_item("db_tls", f"{label} TLS · {where}", "risk",
                           text + "require_secure_transport is OFF: clients may connect without encryption.", "DB-TLS-NOT-REQUIRED", 3))
    else:
        items.append(_item("db_tls", f"{label} TLS · {where}", "unknown",
                           text + "This version does not report whether TLS is required for all connections."))
    old = _old_versions(tls)
    if old:
        items.append(_item("db_tls_versions", f"{label} TLS versions · {where}", "risk",
                           f"Old TLS versions are allowed: {', '.join(old)}.", "DB-OLD-TLS", 4))

    plugin = var.get("default_authentication_plugin", "")
    if plugin:
        weak = plugin == "mysql_native_password"
        items.append(_item("db_auth", f"{label} password hashing · {where}", "risk" if weak else "ok",
                           f"Default for new accounts: {plugin}" + (" (SHA-1 based)." if weak else "."),
                           "DB-WEAK-PASSWORD-HASH" if weak else "", 3))

    items.append(_mysql_at_rest(query, var, label, where, maria))
    return items


def _mysql_at_rest(query, var: dict, label: str, where: str, maria: bool) -> dict:
    title = f"{label} data at rest · {where}"
    logs = [f"{n} = {var[n]}" for n in ("default_table_encryption", "innodb_encrypt_tables", "innodb_redo_log_encrypt",
                                        "innodb_undo_log_encrypt", "innodb_encrypt_log", "binlog_encryption", "encrypt_binlog")
            if n in var]
    tail = f" Settings: {'; '.join(logs)}." if logs else ""
    keyring = [str(r[0]) for r in (_try(query, "SELECT PLUGIN_NAME FROM information_schema.PLUGINS WHERE "
                                   "PLUGIN_STATUS = 'ACTIVE' AND (PLUGIN_NAME LIKE 'keyring%' OR PLUGIN_NAME LIKE '%key_management')") or [])]
    status = _try(query, "SELECT STATUS_VALUE FROM performance_schema.keyring_component_status WHERE STATUS_KEY = 'Component_name'")
    keyring += [str(r[0]) for r in status or []]
    if keyring:
        tail += f" Key store: {', '.join(keyring)}."
    if maria and var.get("innodb_encrypt_tables", "").upper() in ("ON", "FORCE"):
        return _item("db_at_rest", title, "ok", "InnoDB tables are encrypted by the server setting." + tail)

    # INNODB_TABLESPACES (needs PROCESS) covers every table without access to any data.
    every = True
    rows = _try(query, "SELECT SUBSTRING_INDEX(NAME, '/', 1), ENCRYPTION, COUNT(*) FROM information_schema.INNODB_TABLESPACES "
                       f"WHERE NAME LIKE '%/%' AND SUBSTRING_INDEX(NAME, '/', 1) NOT IN ({_SYSTEM_SCHEMAS}) GROUP BY 1, 2")
    if not rows:
        every = False
        rows = _try(query, "SELECT TABLE_SCHEMA, CASE WHEN UPPER(CREATE_OPTIONS) LIKE '%ENCRYPTION=_Y_%' "
                           "OR UPPER(CREATE_OPTIONS) LIKE '%ENCRYPTED%=YES%' THEN 'Y' ELSE 'N' END, COUNT(*) "
                           "FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' "
                           f"AND TABLE_SCHEMA NOT IN ({_SYSTEM_SCHEMAS}) GROUP BY 1, 2")
    if not rows:
        return _item("db_at_rest", title, "not_checked",
                     "This login can see no application tables. Grant it PROCESS (GRANT PROCESS ON *.* TO ...) so it can see "
                     "which table files are encrypted without reading any data." + tail)
    per_db: dict[str, list[int]] = {}
    for schema, enc, count in rows:
        pair = per_db.setdefault(_schema_name(schema), [0, 0])
        pair[0 if str(enc).upper() == "Y" else 1] += int(count)
    encrypted = sum(p[0] for p in per_db.values())
    plain = sum(p[1] for p in per_db.values())
    scope = "application tables" if every else "tables this login can see"
    head = f"{encrypted} of {encrypted + plain} {scope} are encrypted in {_plural(len(per_db), 'database')}."
    if plain:
        worst = sorted((s for s, p in per_db.items() if p[1]), key=lambda s: -per_db[s][1])
        head += f" Not encrypted: {', '.join(f'{s} ({per_db[s][1]})' for s in worst[:10])}" + (" …" if len(worst) > 10 else "") + "."
        it = _item("db_at_rest", title, "risk", head + tail, "DB-DATA-NOT-ENCRYPTED", 3)
    else:
        it = _item("db_at_rest", title, "ok", head + tail)
    it["details"] = [f"{s}: {p[0]} encrypted, {p[1]} not encrypted" for s, p in sorted(per_db.items())][:50]
    return it


def _is_local(address: str) -> bool:
    return address in ("::1", "localhost", "samehost") or address.startswith("127.")


def pgsql_items(query, where: str) -> list[dict]:
    names = ("server_version", "ssl", "ssl_min_protocol_version", "ssl_ciphers", "password_encryption")
    sql = "SELECT name, setting FROM pg_settings WHERE name IN (%s)" % ",".join(f"'{n}'" for n in names)
    var = {str(k): str(v) for k, v in query(sql)}
    own = _try(query, "SELECT version, cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid() AND ssl") or []
    used = " ".join(str(x) for x in own[0] if x) if own else ""
    # Readable by superusers, or with an explicit grant.
    hba = _try(query, "SELECT type, address, auth_method FROM pg_hba_file_rules WHERE error IS NULL ORDER BY line_number")
    items = []

    minimum = var.get("ssl_min_protocol_version", "")
    text = f"Version {var.get('server_version', '')}. " + (f"This login used {used}. " if used else "") + (f"Minimum: {minimum}. " if minimum else "")
    title = f"PostgreSQL TLS · {where}"
    if hba is None:
        items.append(_item("db_tls", title, "unknown",
                           text + "This login may not read pg_hba.conf, so it is not known whether clients can connect without TLS. "
                                  "To allow it: GRANT SELECT ON pg_hba_file_rules and GRANT EXECUTE ON FUNCTION pg_hba_file_rules()."))
    else:
        remote = [(str(t), str(a or ""), str(m)) for t, a, m in hba if str(t).startswith("host")]
        remote = [r for r in remote if not _is_local(r[1]) and r[2] != "reject"]
        clear = [r for r in remote if r[0] in ("host", "hostnossl", "hostgssenc", "hostnogssenc")]
        if clear:
            items.append(_item("db_tls", title, "risk",
                               text + f"pg_hba.conf has {_plural(len(clear), 'rule')} for remote clients that {'allows' if len(clear) == 1 else 'allow'} no TLS (use hostssl).",
                               "DB-TLS-NOT-REQUIRED", 3))
        else:
            items.append(_item("db_tls", title, "ok", text + "pg_hba.conf accepts remote clients only with TLS."))
        trust = sum(1 for r in remote if r[2] == "trust")
        if trust:
            items.append(_item("db_auth_trust", f"PostgreSQL logins without password · {where}", "risk",
                               f"pg_hba.conf has {_plural(trust, 'remote rule')} with method trust: no password is asked.",
                               "DB-TRUST-AUTH", 5))
        weak = sorted({r[2] for r in remote if r[2] in ("password", "md5")})
        if weak:
            items.append(_item("db_auth_method", f"PostgreSQL login method · {where}", "risk",
                               f"pg_hba.conf allows {', '.join(weak)} for remote clients (use scram-sha-256).",
                               "DB-WEAK-PASSWORD-HASH", 3))
    if minimum in ("TLSv1", "TLSv1.1"):
        items.append(_item("db_tls_versions", f"PostgreSQL TLS versions · {where}", "risk",
                           f"ssl_min_protocol_version = {minimum}: old TLS versions are allowed.", "DB-OLD-TLS", 4))

    hashing = var.get("password_encryption", "")
    if hashing:
        weak_hash = hashing != "scram-sha-256"
        items.append(_item("db_auth", f"PostgreSQL password hashing · {where}", "risk" if weak_hash else "ok",
                           f"New passwords are stored as {'MD5' if hashing in ('md5', 'on') else hashing}.",
                           "DB-WEAK-PASSWORD-HASH" if weak_hash else "", 3))

    ext = [str(r[0]) for r in (_try(query, "SELECT extname FROM pg_extension WHERE extname IN ('pgcrypto', 'pg_tde')") or [])]
    items.append(_item("db_at_rest", f"PostgreSQL data at rest · {where}", "info",
                       "Standard PostgreSQL has no built-in table encryption, so data files are only protected by disk "
                       "encryption on the server (not checked here)."
                       + (f" Installed in the connected database: {', '.join(ext)}." if ext else "")))
    return items


def _tls_context() -> ssl.SSLContext:
    # The settings are being inspected, so a self-signed or old-version server must still be readable.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    return ctx


def _connect(engine: str, host: str, port: int, user: str, password: str, database: str, timeout: int):
    """-> (query(sql) -> rows, close). Raises ImportError when the driver is not installed."""
    if engine == MYSQL:
        import pymysql

        conn = pymysql.connect(host=host, port=port, user=user, password=password.encode("utf-8"), ssl=_tls_context(),
                               connect_timeout=timeout, read_timeout=timeout, write_timeout=timeout)

        def query(sql):
            with conn.cursor() as cur:
                cur.execute(sql)
                return cur.fetchall()
    else:
        import pg8000.native

        conn = pg8000.native.Connection(user=user, host=host, port=port, password=password or None,
                                        database=database or "postgres", ssl_context=_tls_context(), timeout=timeout)
        conn.run("SET default_transaction_read_only = on")

        def query(sql):
            return conn.run(sql)
    return query, conn.close


def _no_tls(exc: Exception) -> bool:
    text = str(exc)
    return "Server refuses SSL" in text or "server doesn't support it" in text


def _reason(exc: Exception) -> str:
    # Driver errors: pymysql has (code, message), pg8000 has a dict with the message under "M".
    args = getattr(exc, "args", ())
    if args and isinstance(args[0], dict):
        return str(args[0].get("M") or "")[:200]
    if len(args) > 1:
        return str(args[1])[:200]
    return str(exc)[:200] or type(exc).__name__


def run_db_check(engine: str, host: str, port: int, cred: dict, database: str = "", timeout: int = 15) -> list[dict]:
    name = NAMES[engine]
    where = f"{host}:{port}"
    title = f"{name} login · {where}"
    try:
        query, close = _connect(engine, host, port, str(cred.get("username") or ""), str(cred.get("password") or ""),
                                database, timeout)
    except ImportError:
        return [_item("db_login", title, "not_checked", f"The {name} driver is not installed on this scanner. Update the scanner.")]
    except Exception as exc:  # a database problem must not fail the scan
        if _no_tls(exc):
            return [_item("db_tls", f"{name} TLS · {where}", "risk",
                          "The server offers no TLS, so data and logins cross the network in clear text. "
                          "The password was not sent and no settings were read.", "DB-NO-TLS", 5)]
        return [_item("db_login", title, "unknown", f"Could not log in: {_reason(exc)}")]
    try:
        return (mysql_items if engine == MYSQL else pgsql_items)(query, where)
    except Exception as exc:
        return [_item("db_login", title, "unknown", f"Logged in, but the settings could not be read: {_reason(exc)}")]
    finally:
        try:
            close()
        except Exception:
            pass
