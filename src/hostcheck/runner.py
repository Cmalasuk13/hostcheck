"""Run checks concurrently, keeping results in inventory order."""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor

from .checks import CHECKS
from .config import describe
from .models import UNKNOWN, Check, Result, Settings


def _safe(check: Check, settings: Settings) -> Result:
    """A bug in one check must not take down the whole run, so it becomes an UNKNOWN result."""
    try:
        return CHECKS[check.kind](check, settings)
    except Exception as exc:  # noqa: BLE001 - deliberate catch-all, reported to the user
        return Result(check.name, check.kind, describe(check.kind, check.params), UNKNOWN,
                      f"unexpected error: {type(exc).__name__}: {exc}")


def run_checks(checks: Sequence[Check], settings: Settings) -> list[Result]:
    workers = max(1, min(settings.workers, len(checks) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_safe, c, settings) for c in checks]
        return [f.result() for f in futures]
