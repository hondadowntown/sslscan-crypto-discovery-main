"""MySQL / PostgreSQL settings check, with made-up query results."""
import json

import db_check
import worker


def fake(answers):
    def query(sql):
        for key, rows in answers.items():
            if key in sql:
                if isinstance(rows, Exception):
                    raise rows
                return rows
        return []
    return query


def by_check(items):
    return {i["check"]: i for i in items}


def test_mysql_weak_settings():
    items = by_check(db_check.mysql_items(fake({
        "SHOW GLOBAL VARIABLES": [("version", "5.7.44"), ("require_secure_transport", "OFF"),
                                  ("tls_version", "TLSv1,TLSv1.1,TLSv1.2"),
                                  ("default_authentication_plugin", "mysql_native_password")],
        "INNODB_TABLESPACES": [("shop", "N", 3), ("shop", "Y", 1), ("my@002dapp", "N", 1)],
    }), "db:3306"))
    assert items["db_tls"]["rule_id"] == "DB-TLS-NOT-REQUIRED"
    assert items["db_tls_versions"]["rule_id"] == "DB-OLD-TLS"
    assert items["db_auth"]["rule_id"] == "DB-WEAK-PASSWORD-HASH"
    assert items["db_at_rest"]["rule_id"] == "DB-DATA-NOT-ENCRYPTED"
    assert "1 of 5 application tables" in items["db_at_rest"]["summary"]
    assert "my-app (1)" in items["db_at_rest"]["summary"]


def test_mysql_good_settings_raise_no_risk():
    items = db_check.mysql_items(fake({
        "SHOW GLOBAL VARIABLES": [("version", "8.4.0"), ("require_secure_transport", "ON"), ("tls_version", "TLSv1.2,TLSv1.3")],
        "INNODB_TABLESPACES": [("shop", "Y", 4)],
    }), "db:3306")
    assert not [i for i in items if i["status"] == "risk"]
    assert {i["status"] for i in items} == {"ok"}


def test_mysql_without_visible_tables_is_not_reported_as_safe():
    items = by_check(db_check.mysql_items(fake({
        "SHOW GLOBAL VARIABLES": [("version", "8.0.36"), ("require_secure_transport", "ON")],
        "INNODB_TABLESPACES": PermissionError("PROCESS privilege needed"),
    }), "db:3306"))
    assert items["db_at_rest"]["status"] == "not_checked"


def test_pg_rules_for_remote_clients():
    items = by_check(db_check.pgsql_items(fake({
        "pg_settings": [("server_version", "14.1"), ("password_encryption", "md5"), ("ssl_min_protocol_version", "TLSv1")],
        "pg_hba_file_rules": [("host", "127.0.0.1", "trust"), ("local", None, "peer"), ("host", "10.0.0.0", "md5"),
                              ("host", "all", "trust"), ("host", "192.0.2.0", "reject")],
    }), "db:5432"))
    assert "2 rules" in items["db_tls"]["summary"] and items["db_tls"]["rule_id"] == "DB-TLS-NOT-REQUIRED"
    assert "1 remote rule" in items["db_auth_trust"]["summary"]
    assert items["db_auth_method"]["rule_id"] == "DB-WEAK-PASSWORD-HASH"
    assert items["db_auth"]["rule_id"] == "DB-WEAK-PASSWORD-HASH"
    assert items["db_tls_versions"]["rule_id"] == "DB-OLD-TLS"
    assert items["db_at_rest"]["status"] == "info"


def test_pg_unreadable_hba_is_unknown():
    items = by_check(db_check.pgsql_items(fake({
        "pg_settings": [("server_version", "16.9"), ("password_encryption", "scram-sha-256")],
        "pg_hba_file_rules": PermissionError("permission denied"),
    }), "db:5432"))
    assert items["db_tls"]["status"] == "unknown"


def test_password_is_not_in_any_result(monkeypatch):
    def boom(*args, **kwargs):
        raise OSError(1, "connection refused")
    monkeypatch.setattr(db_check, "_connect", boom)
    items = db_check.run_db_check("mysql", "db", 3306, {"username": "u", "password": "s3cret-value"})
    assert items[0]["status"] == "unknown"
    assert "s3cret-value" not in json.dumps(items)


def test_engine_choice():
    assert db_check.engines_for("PostgreSQL", set()) == [("postgresql", 5432)]
    assert db_check.engines_for("Any engine", {22, 3306}) == [("mysql", 3306)]
    assert db_check.engines_for("", {22}) == []
    assert db_check.engines_for("Oracle", {3306}) == []


def test_saved_login_from_credentials_file(tmp_path, monkeypatch):
    creds = tmp_path / "credentials.json"
    creds.write_text(json.dumps({
        "pg-ro": {"type": "postgresql", "username": "scanner", "password_env": "ZQ_TEST_PW", "port": 6432},
        "ssh-ro": {"username": "scanner", "key_file": "k"},
    }), encoding="utf-8")
    monkeypatch.setattr(worker, "CREDENTIALS_FILE", creds)
    monkeypatch.setenv("ZQ_TEST_PW", "from-env")
    seen = []
    monkeypatch.setattr(worker, "run_db_check", lambda *a: seen.append(a) or [])
    monkeypatch.setattr(worker, "log_worker", lambda *a: None)

    assert worker.db_credential_names() == ["pg-ro"]
    assert worker.ssh_credential_names() == ["ssh-ro"]
    worker._db_login_items("db", {"db_credential": "pg-ro"}, set(), "w1")
    engine, host, port, cred, database = seen[0]
    assert (engine, host, port, cred["password"]) == ("postgresql", "db", 6432, "from-env")

    missing = worker._db_login_items("db", {"db_credential": "nope"}, set(), "w1")
    assert missing[0]["status"] == "unknown"
    assert worker._db_login_items("db", {}, {3306}, "w1") == []


def test_risks_are_built_from_the_items():
    items = db_check.mysql_items(fake({
        "SHOW GLOBAL VARIABLES": [("version", "8.0.36"), ("require_secure_transport", "OFF")],
        "INNODB_TABLESPACES": [("shop", "N", 2)],
    }), "db:3306")
    risks = worker._evaluate_type_risks({"type_checks": {"items": items}}, 3)
    assert sorted(r["rule_id"] for r in risks) == ["DB-DATA-NOT-ENCRYPTED", "DB-TLS-NOT-REQUIRED"]
