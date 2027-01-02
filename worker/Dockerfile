FROM python:3.12-slim

ARG INSTALL_NMAP=false
ARG TESTSSL_TAG=v3.2.0
ARG TESTSSL_SHA256=f3969c152c0fe99a2a90e8c8675ab677d77608ac77c957a95497387c36363c32
ARG SSH_AUDIT_VERSION=3.3.0
ARG PQCSCAN_VERSION=0.8.0
ARG PQCSCAN_SHA256=6a12ce7b35e2a54f715deb892dcbb14093d0db0c935b20623a3a7244492b9573

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Install OS dependencies (OpenSSL Apache-2.0 + runtime tools for testssl.sh).
# Nmap is NOT bundled by default due to NPSL commercial-redistribution restrictions;
# detect a client-installed copy on the host or opt-in via --build-arg INSTALL_NMAP=true.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl sslscan ca-certificates curl bash procps bsdextrautils dnsutils openssh-client sshpass \
    && if [ "$INSTALL_NMAP" = "true" ]; then apt-get install -y --no-install-recommends nmap; fi \
    && rm -rf /var/lib/apt/lists/*

# Install tagged testssl.sh release (GPL-2.0, invoked as external process only) with SHA-256 verification
RUN curl -fsSL "https://github.com/testssl/testssl.sh/archive/refs/tags/${TESTSSL_TAG}.tar.gz" -o /tmp/testssl.tar.gz \
    && echo "${TESTSSL_SHA256}  /tmp/testssl.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/testssl \
    && tar -xzf /tmp/testssl.tar.gz --strip-components=1 -C /opt/testssl \
    && ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && rm -f /tmp/testssl.tar.gz

# Install tagged ssh-audit release (MIT licence)
RUN pip install "ssh-audit==${SSH_AUDIT_VERSION}"

# Install tagged pqcscan (pqcutils) release on amd64 (Apache-2.0 licence) with SHA-256 verification
RUN ARCH="$(uname -m)" \
    && if [ "$ARCH" = "x86_64" ]; then \
         curl -fsSL "https://github.com/anvilsecure/pqcutils/releases/download/${PQCSCAN_VERSION}/pqcscan-${PQCSCAN_VERSION}-x86_64-unknown-linux-musl.tar.gz" -o /tmp/pqcscan.tar.gz \
         && echo "${PQCSCAN_SHA256}  /tmp/pqcscan.tar.gz" | sha256sum -c - \
         && tar -xzf /tmp/pqcscan.tar.gz -C /tmp \
         && find /tmp -maxdepth 3 -type f -name pqcscan -exec install -m 0755 {} /usr/local/bin/pqcscan \; \
         && rm -rf /tmp/pqcscan* ; \
       fi

WORKDIR /app

COPY requirements.lock /app/requirements.lock
RUN pip install --require-hashes -r /app/requirements.lock

COPY pyproject.toml README.md THIRD_PARTY.md /app/
COPY cryptoinv_agent /app/cryptoinv_agent
COPY worker.py scanner_spec.py standalone.py code_scan.py db_check.py cloud_check.py /app/
COPY tests /app/tests
COPY deploy /app/deploy

RUN pip install --no-deps . \
    && mkdir -p /app/scans

CMD ["python", "-u", "worker.py"]
