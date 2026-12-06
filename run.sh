#!/bin/sh
set -eu
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
if [ -x .venv-ids/bin/python ]; then
    exec ./run-ids.sh
fi
if [ ! -x .venv/bin/python ]; then
    python3 -m venv .venv
fi
if ! .venv/bin/python -c "import flask, flask_socketio, numpy, pandas, scipy, scapy, psutil, joblib, plotly, sklearn" >/dev/null 2>&1; then
    .venv/bin/python -m pip install -r requirements.txt
fi
exec .venv/bin/python application/app.py
