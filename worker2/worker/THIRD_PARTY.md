# Third-Party Components & Licences

This document lists all upstream scanning tools, schemas, and Python libraries used or detected by **cryptoinv-agent**, including pinned versions/tags, licences, upstream URLs, and redistribution rules.

## External Scanning Tools (Invoked via `subprocess`, Never Reimplemented)

| Component | Pinned Version / Tag | Licence | Upstream Source | Redistribution / Packaging Note |
| --- | --- | --- | --- | --- |
| **OpenSSL** | `3.5.9` (Debian/Ubuntu package) | Apache-2.0 | https://github.com/openssl/openssl | Installed from OS repository; used for TLS handshake & negotiation evidence. |
| **ssh-audit** | `v3.3.0` (tagged release) | MIT | https://github.com/jtesta/ssh-audit | Permissive MIT licence; safe to install from tagged release. |
| **testssl.sh** | `v3.2.0` (tagged release) | GPL-2.0 | https://github.com/testssl/testssl.sh | Copyleft GPL-2.0; invoked as an external process only (never linked or copied into `cryptoinv_agent` source). |
| **Nmap** | Client-installed (`>=7.94`) | NPSL (Nmap Public Source License) | https://github.com/nmap/nmap | **Not bundled by default** in commercial distributions due to NPSL restrictions. Detected at startup if client-installed; marked `unsupported` if absent. |
| **pqcscan (pqcutils)** | `0.8.0` (tagged release) | Apache-2.0 | https://github.com/anvilsecure/pqcutils | Installed from official tagged Linux release on `amd64` (detected at startup; `unsupported` if absent on other arch). |
| **sslscan** | `2.2.3-static` | GPL-3.0 (with OpenSSL exception) | https://github.com/rbsec/sslscan | Invoked as an external process only (never linked into Python code). |
| **CBOMkit-theia** | `v1.1.2` (optional client-installed) | Apache-2.0 | https://github.com/cbomkit/cbomkit-theia | File/artifact CBOM collector; detected at startup and invoked via `run_cbomkit_theia_check` if installed, else marked `unsupported`. |
| **CBOMkit** | Optional external server | Apache-2.0 | https://github.com/cbomkit/cbomkit | Optional external CBOM storage & viewer; consumes the agent's CycloneDX 1.7 `cbom.json`. |

## CBOM Schema & Standards

| Component | Pinned Version | Licence | Upstream Source | Usage |
| --- | --- | --- | --- | --- |
| **CycloneDX Specification (JSON Schema)** | `1.7` | Apache-2.0 | https://github.com/CycloneDX/specification | Vendored `bom-1.7.schema.json` in `cryptoinv_agent/schemas/` for CBOM schema reference. |

## Python Application Libraries (Hash-Pinned in `requirements.lock`)

| Library | Pinned Version | Licence | Upstream Source |
| --- | --- | --- | --- |
| **FastAPI** | `0.115.6` | MIT | https://github.com/fastapi/fastapi |
| **Uvicorn** | `0.34.0` | BSD-3-Clause | https://github.com/encode/uvicorn |
| **Pydantic** | `2.10.4` | MIT | https://github.com/pydantic/pydantic |
| **Typer** | `0.15.1` | MIT | https://github.com/fastapi/typer |
| **jsonschema** | `4.23.0` | MIT | https://github.com/python-jsonschema/jsonschema |
| **PyYAML** | `6.0.2` | MIT | https://github.com/yaml/pyyaml |
| **pytest** (dev/test) | `8.3.4` | MIT | https://github.com/pytest-dev/pytest |
| **mypy** (dev/test) | `1.14.1` | MIT | https://github.com/python/mypy |
| **httpx** (dev/test) | `0.28.1` | BSD-3-Clause | https://github.com/encode/httpx |

## Policy Compliance
- All Python dependencies and transitive dependencies are pinned with SHA-256 hashes in `requirements.lock` and installed with `pip install --require-hashes`.
- Upstream binary/script tarballs (`testssl.sh v3.2.0`: `f3969c152c0fe99a2a90e8c8675ab677d77608ac77c957a95497387c36363c32`, `pqcscan 0.8.0`: `6a12ce7b35e2a54f715deb892dcbb14093d0db0c935b20623a3a7244492b9573`) are verified via `sha256sum -c` during Docker build.
- Upstream scanning tools are built/installed from tagged releases, never default branches, and invoked strictly via `subprocess` argument lists.
- No upstream tool source code is copied into `cryptoinv_agent`.
