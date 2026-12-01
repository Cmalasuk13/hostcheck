import shutil
import socket
import ssl
import subprocess
import threading
from collections import namedtuple

import pytest

from hostcheck import checks
from hostcheck.models import CRIT, OK, UNKNOWN, WARN, Check, Settings

S = Settings(timeout=2)


def c(kind, **params):
    return Check(kind=kind, name=f"{kind} test", params=params)


# ---------------------------------------------------------------------------- tcp

def test_tcp_open(open_port):
    r = checks.check_tcp(c("tcp", host="127.0.0.1", port=open_port), S)
    assert r.status == OK and r.latency_ms is not None


def test_tcp_refused(closed_port):
    r = checks.check_tcp(c("tcp", host="127.0.0.1", port=closed_port), S)
    assert r.status == CRIT and "refused" in r.detail


def test_tcp_unresolvable_host():
    r = checks.check_tcp(c("tcp", host="no-such-host.invalid", port=80), S)
    assert r.status == CRIT


def test_tcp_slow_threshold_is_a_warning(open_port):
    r = checks.check_tcp(c("tcp", host="127.0.0.1", port=open_port, warn_ms=0.0001), S)
    assert r.status == WARN


# --------------------------------------------------------------------------- http

def test_http_ok(http_base):
    assert checks.check_http(c("http", url=http_base + "/ok"), S).status == OK


def test_http_wrong_status_is_critical(http_base):
    r = checks.check_http(c("http", url=http_base + "/boom"), S)
    assert r.status == CRIT and "got 500" in r.detail


def test_http_expected_error_status_passes(http_base):
    assert checks.check_http(c("http", url=http_base + "/missing", expect_status=404), S).status == OK


def test_http_follows_redirects(http_base):
    assert checks.check_http(c("http", url=http_base + "/redirect"), S).status == OK


def test_http_slow_is_warning(http_base):
    assert checks.check_http(c("http", url=http_base + "/slow", warn_ms=100), S).status == WARN


def test_http_timeout_is_critical(http_base):
    r = checks.check_http(c("http", url=http_base + "/slow", timeout=0.05), S)
    assert r.status == CRIT and "timed out" in r.detail


def test_http_connection_refused(closed_port):
    assert checks.check_http(c("http", url=f"http://127.0.0.1:{closed_port}/"), S).status == CRIT


# ---------------------------------------------------------------------------- tls

@pytest.mark.parametrize("days, expected", [
    (-1, CRIT), (0, CRIT), (7, CRIT), (7.5, WARN), (21, WARN), (21.5, OK), (400, OK),
])
def test_cert_day_boundaries(days, expected):
    assert checks.classify_cert_days(days, warn_days=21, crit_days=7)[0] == expected


def test_days_until_parses_openssl_dates():
    now = ssl.cert_time_to_seconds("Jun  1 00:00:00 2030 GMT")
    assert checks.days_until("Jun 11 00:00:00 2030 GMT", now=now) == pytest.approx(10)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_self_signed_certificate_is_rejected(tmp_path):
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(crt), "-days", "30", "-subj", "/CN=localhost"],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(crt), str(key))
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()

    def serve():
        try:
            conn, _ = server.accept()
            with ctx.wrap_socket(conn, server_side=True):
                pass
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    r = checks.check_tls_cert(c("tls_cert", host="localhost", port=server.getsockname()[1]), S)
    server.close()
    assert r.status == CRIT and "verification" in r.detail


# ---------------------------------------------------------------------------- dns

def test_dns_localhost_resolves():
    r = checks.check_dns(c("dns", host="localhost"), S)
    assert r.status == OK
    assert "127.0.0.1" in r.detail or "::1" in r.detail


def test_dns_expected_address_missing():
    r = checks.check_dns(c("dns", host="localhost", expect=["203.0.113.9"]), S)
    assert r.status == CRIT and "203.0.113.9" in r.detail


def test_dns_failure():
    assert checks.check_dns(c("dns", host="no-such-host.invalid"), S).status == CRIT


# --------------------------------------------------------------------------- disk

Usage = namedtuple("Usage", "total used free")


@pytest.mark.parametrize("used, expected", [(79, OK), (80, WARN), (89, WARN), (90, CRIT), (100, CRIT)])
def test_disk_thresholds(monkeypatch, used, expected):
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Usage(100, used, 100 - used))
    assert checks.check_disk(c("disk", path="/"), S).status == expected


def test_disk_override_thresholds(monkeypatch):
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Usage(100, 60, 40))
    assert checks.check_disk(c("disk", path="/", warn_percent=50, crit_percent=70), S).status == WARN


def test_disk_missing_path_is_unknown(tmp_path):
    assert checks.check_disk(c("disk", path=str(tmp_path / "nope")), S).status == UNKNOWN
