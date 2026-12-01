"""Shared types."""

from __future__ import annotations

from dataclasses import dataclass

OK, WARN, CRIT, UNKNOWN = "OK", "WARN", "CRIT", "UNKNOWN"
STATUSES = (OK, WARN, CRIT, UNKNOWN)


@dataclass(frozen=True)
class Settings:
    """Defaults for every check. Individual checks may override the ones that apply to them."""

    timeout: float = 5.0            # seconds before a network check gives up
    warn_ms: float = 1000.0         # response time above this is a WARN
    tls_warn_days: int = 21         # certificate expires within this many days: WARN
    tls_crit_days: int = 7          # ...within this many days: CRIT
    disk_warn_percent: float = 80.0
    disk_crit_percent: float = 90.0
    workers: int = 16               # checks run concurrently


@dataclass(frozen=True)
class Check:
    kind: str
    name: str
    params: dict


@dataclass(frozen=True)
class Result:
    name: str
    kind: str
    target: str
    status: str
    detail: str
    latency_ms: float | None = None


def exit_code(results: list[Result]) -> int:
    """Nagios plugin convention: 0 OK, 1 WARN, 2 CRIT, 3 UNKNOWN. CRIT outranks UNKNOWN outranks WARN."""
    seen = {r.status for r in results}
    if CRIT in seen:
        return 2
    if UNKNOWN in seen:
        return 3
    if WARN in seen:
        return 1
    return 0
