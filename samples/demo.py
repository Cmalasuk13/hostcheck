"""Run hostcheck against servers this script starts on your own machine, so the demo
works offline and its results are known in advance.

    python samples/demo.py            # text report
    python samples/demo.py html       # also writes samples/demo-report.html
"""

from __future__ import annotations

import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from hostcheck.cli import main  # noqa: E402


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(0.4)
        code = {"/ok": 200, "/slow": 200, "/boom": 500}.get(self.path, 404)
        self.send_response(code)
        self.end_headers()

    def log_message(self, *args):
        pass


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main_demo() -> int:
    http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    port = http.server_address[1]

    inventory = f"""
[settings]
timeout = 2
warn_ms = 250

[[check]]
name = "Web app health page"
type = "http"
url = "http://127.0.0.1:{port}/ok"

[[check]]
name = "Reports page (slow)"
type = "http"
url = "http://127.0.0.1:{port}/slow"

[[check]]
name = "Billing API"
type = "http"
url = "http://127.0.0.1:{port}/boom"

[[check]]
name = "Web server port"
type = "tcp"
host = "127.0.0.1"
port = {port}

[[check]]
name = "Database port (nothing listening)"
type = "tcp"
host = "127.0.0.1"
port = {closed_port()}

[[check]]
name = "Local DNS"
type = "dns"
host = "localhost"

[[check]]
name = "Disk space on /"
type = "disk"
path = "/"
warn_percent = 99.9
crit_percent = 100
"""
    with tempfile.TemporaryDirectory() as tmp:
        inv = Path(tmp) / "inventory.toml"
        inv.write_text(inventory, encoding="utf-8")
        args = ["run", str(inv)]
        if len(sys.argv) > 1 and sys.argv[1] == "html":
            out = Path(__file__).parent / "demo-report.html"
            args += ["--format", "html", "-o", str(out)]
        code = main(args)
    http.shutdown()
    print(f"\nexit status {code} (2 = at least one CRIT)")
    return 0


if __name__ == "__main__":
    sys.exit(main_demo())
