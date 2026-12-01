"""The checks. Each takes a Check and the Settings and returns a Result; none raises for an
ordinary failure (a refused connection is a CRIT result, not an exception)."""

from __future__ import annotations

import shutil
import socket
import ssl
import time
import urllib.error
import urllib.request

from .config import describe
from .models import CRIT, OK, UNKNOWN, WARN, Check, Result, Settings

USER_AGENT = "hostcheck/0.1"


def _result(check: Check, status: str, detail: str, latency_ms: float | None = None) -> Result:
    return Result(check.name, check.kind, describe(check.kind, check.params), status, detail,
                  None if latency_ms is None else round(latency_ms, 1))


def _slow(ms: float, limit: float) -> bool:
    return ms > limit


def check_tcp(check: Check, s: Settings) -> Result:
    p = check.params
    timeout, warn_ms = p.get("timeout", s.timeout), p.get("warn_ms", s.warn_ms)
    start = time.perf_counter()
    try:
        with socket.create_connection((p["host"], p["port"]), timeout=timeout):
            pass
    except socket.timeout:
        return _result(check, CRIT, f"timed out after {timeout:g}s")
    except ConnectionRefusedError:
        return _result(check, CRIT, "connection refused (nothing is listening)")
    except socket.gaierror:
        return _result(check, CRIT, "hostname does not resolve")
    except OSError as exc:
        return _result(check, CRIT, f"connection failed: {exc.strerror or exc}")
    ms = (time.perf_counter() - start) * 1000
    if _slow(ms, warn_ms):
        return _result(check, WARN, f"port open but slow ({ms:.0f} ms, limit {warn_ms:g} ms)", ms)
    return _result(check, OK, f"port open ({ms:.0f} ms)", ms)


def check_http(check: Check, s: Settings) -> Result:
    p = check.params
    timeout, warn_ms = p.get("timeout", s.timeout), p.get("warn_ms", s.warn_ms)
    expected = p.get("expect_status", 200)
    request = urllib.request.Request(p["url"], headers={"User-Agent": USER_AGENT})
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:   # body is never read
            status = resp.status
    except urllib.error.HTTPError as exc:       # 4xx / 5xx still tell us the server answered
        status = exc.code
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLCertVerificationError):
            return _result(check, CRIT, f"TLS certificate rejected: {reason.verify_message}")
        if isinstance(reason, socket.timeout) or "timed out" in str(reason):
            return _result(check, CRIT, f"timed out after {timeout:g}s")
        return _result(check, CRIT, f"request failed: {reason}")
    except (socket.timeout, TimeoutError):
        return _result(check, CRIT, f"timed out after {timeout:g}s")
    except (OSError, ValueError) as exc:
        return _result(check, CRIT, f"request failed: {exc}")
    ms = (time.perf_counter() - start) * 1000
    if status != expected:
        return _result(check, CRIT, f"expected HTTP {expected}, got {status}", ms)
    if _slow(ms, warn_ms):
        return _result(check, WARN, f"HTTP {status} but slow ({ms:.0f} ms, limit {warn_ms:g} ms)", ms)
    return _result(check, OK, f"HTTP {status} ({ms:.0f} ms)", ms)


def classify_cert_days(days_left: float, warn_days: int, crit_days: int) -> tuple[str, str]:
    """Pure function so the boundaries are easy to test."""
    if days_left < 0:
        return CRIT, f"certificate expired {abs(days_left):.0f} day(s) ago"
    if days_left <= crit_days:
        return CRIT, f"certificate expires in {days_left:.0f} day(s)"
    if days_left <= warn_days:
        return WARN, f"certificate expires in {days_left:.0f} day(s)"
    return OK, f"certificate valid for {days_left:.0f} more day(s)"


def days_until(not_after: str, now: float | None = None) -> float:
    """Days until an X.509 'notAfter' string such as 'Jun  1 12:00:00 2030 GMT'."""
    return (ssl.cert_time_to_seconds(not_after) - (time.time() if now is None else now)) / 86400


def check_tls_cert(check: Check, s: Settings) -> Result:
    p = check.params
    timeout = p.get("timeout", s.timeout)
    warn_days, crit_days = p.get("warn_days", s.tls_warn_days), p.get("crit_days", s.tls_crit_days)
    host, port = p["host"], p.get("port", 443)
    context = ssl.create_default_context()
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return _result(check, CRIT, f"certificate failed verification: {exc.verify_message}")
    except ssl.SSLError as exc:
        return _result(check, CRIT, f"TLS error: {exc.reason or exc}")
    except socket.timeout:
        return _result(check, CRIT, f"timed out after {timeout:g}s")
    except OSError as exc:
        return _result(check, CRIT, f"connection failed: {exc.strerror or exc}")
    ms = (time.perf_counter() - start) * 1000
    if not cert or "notAfter" not in cert:
        return _result(check, UNKNOWN, "server presented no readable certificate", ms)
    status, detail = classify_cert_days(days_until(cert["notAfter"]), warn_days, crit_days)
    return _result(check, status, detail, ms)


def check_dns(check: Check, s: Settings) -> Result:
    p = check.params
    warn_ms = p.get("warn_ms", s.warn_ms)
    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(p["host"], None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return _result(check, CRIT, f"lookup failed: {exc.strerror or exc}")
    ms = (time.perf_counter() - start) * 1000
    found = sorted({info[4][0] for info in infos})
    expected = p.get("expect")
    if expected:
        missing = sorted(set(expected) - set(found))
        if missing:
            return _result(check, CRIT, f"expected {', '.join(missing)} but got {', '.join(found)}", ms)
    if _slow(ms, warn_ms):
        return _result(check, WARN, f"resolved to {', '.join(found)} but slowly ({ms:.0f} ms)", ms)
    return _result(check, OK, f"resolves to {', '.join(found)} ({ms:.0f} ms)", ms)


def check_disk(check: Check, s: Settings) -> Result:
    p = check.params
    warn, crit = p.get("warn_percent", s.disk_warn_percent), p.get("crit_percent", s.disk_crit_percent)
    try:
        usage = shutil.disk_usage(p["path"])
    except OSError as exc:
        return _result(check, UNKNOWN, f"cannot read {p['path']}: {exc.strerror or exc}")
    if usage.total == 0:
        return _result(check, UNKNOWN, "filesystem reports zero size")
    pct = usage.used / usage.total * 100
    free_gb = usage.free / 1024 ** 3
    text = f"{pct:.0f}% used, {free_gb:.1f} GB free"
    if pct >= crit:
        return _result(check, CRIT, f"{text} (limit {crit:g}%)")
    if pct >= warn:
        return _result(check, WARN, f"{text} (limit {warn:g}%)")
    return _result(check, OK, text)


CHECKS = {
    "tcp": check_tcp,
    "http": check_http,
    "tls_cert": check_tls_cert,
    "dns": check_dns,
    "disk": check_disk,
}
