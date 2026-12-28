#!/bin/bash
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then echo "Node.js 18 or later is required."; exit 1; fi
PORT="${ZENO_DASHBOARD_PORT:-8787}"
(sleep 1; open "http://127.0.0.1:$PORT") &
exec node server.mjs
