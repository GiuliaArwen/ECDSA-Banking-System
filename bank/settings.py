"""Shared runtime settings (server port / base URL), configurable by env vars.

Defaults are chosen so that `python -m bank.server` and the CLI/attack scripts
agree out of the box; `demo/run_demo.sh` overrides ECDSA_PORT to pick a free
port automatically.
"""

import os

PORT = int(os.environ.get("ECDSA_PORT", "5000"))
URL = os.environ.get("ECDSA_BANK_URL", f"http://127.0.0.1:{PORT}")
