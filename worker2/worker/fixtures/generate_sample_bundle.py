"""Generate a synthetic fixture sample bundle under samples/RUN-fixture-sample/."""

from __future__ import annotations

import socket
import ssl
import tempfile
import threading
from pathlib import Path

from cryptoinv_agent.config import AgentConfig
from cryptoinv_agent.engine import execute_scan_job
from cryptoinv_agent.models import AssetInput, LocationInfo, ScanProfile, ScanRequest
from cryptoinv_agent.runner import detect_external_tools, run_tool
from cryptoinv_agent.storage import SQLiteJobStore


def main() -> int:
    tools = detect_external_tools()
    openssl_cap = tools.get("openssl")
    assert openssl_cap is not None and openssl_cap.path is not None

    with tempfile.TemporaryDirectory() as td:
        tp = Path(td)
        crt, key = tp / "s.crt", tp / "s.key"
        gen = run_tool(
            [
                openssl_cap.path,
                "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(crt),
                "-days", "1", "-subj", "/CN=fixture.internal",
            ],
            timeout=15.0,
        )
        assert gen.exit_code == 0, gen.stderr

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(crt), keyfile=str(key))
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        tls_port = s.getsockname()[1]
        s.listen(16)
        s.settimeout(0.2)

        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.bind(("127.0.0.1", 0))
        closed_port = c.getsockname()[1]
        c.close()

        stop = threading.Event()

        def serve() -> None:
            while not stop.is_set():
                try:
                    conn, _ = s.accept()
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as sc:
                            sc.settimeout(1.0)
                            try:
                                sc.recv(32)
                            except OSError:
                                pass
                    except OSError:
                        pass
                    finally:
                        conn.close()
                except TimeoutError:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            out = Path(__file__).resolve().parent.parent / "samples"
            cfg = AgentConfig(
                db_path=str(tp / "sample.db"),
                output_dir=str(out),
                port_protocol_map={tls_port: "tls_endpoint"},
            )
            store = SQLiteJobStore(Path(cfg.db_path))
            req = ScanRequest(
                assets=[
                    AssetInput(target="127.0.0.1", port=tls_port, source_asset_id="SA-TLS-01", sni="fixture.internal"),
                    AssetInput(target="127.0.0.1", port=closed_port, source_asset_id="SA-CLOSED-01"),
                ],
                profile=ScanProfile.STANDARD,
                authorisation_ref="SOW-FIXTURE-001",
                client_id="fixture-client",
                engagement_id="ENG-FIXTURE-001",
                location=LocationInfo(location_id="lab-dc1", site="LAB", zone="test", environment="staging"),
                timeout=10,
            )
            store.create("RUN-fixture-sample", req.assets, req.sink, "", str(out))
            rec = execute_scan_job(store, "RUN-fixture-sample", req, default_output_dir=out, tools=tools, config=cfg)
            print(f"SAMPLE_BUNDLE: status={rec.status.value} cbom={rec.cbom_path}")
        finally:
            stop.set()
            s.close()
            t.join(timeout=2.0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
