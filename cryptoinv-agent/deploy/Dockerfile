FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv nmap openssl openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --shell /usr/sbin/nologin cryptoinv

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip3 install --no-cache-dir --break-system-packages .

USER cryptoinv
EXPOSE 8443
ENTRYPOINT ["cryptoinv"]
CMD ["serve", "--config", "/etc/cryptoinv/agent.yaml"]
