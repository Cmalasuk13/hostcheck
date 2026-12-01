"""Load and validate an inventory file.

    [settings]
    timeout = 3

    [[check]]
    type = "tcp"
    host = "db-01.example.com"
    port = 5432

Mistakes are reported with the check's position and name, because "invalid config"
is no help in a file with fifty checks. Unknown keys are errors so typos cannot
silently turn a check into one with default thresholds.
"""

from __future__ import annotations

import tomllib
from dataclasses import fields
from pathlib import Path

from .models import Check, Settings


class ConfigError(ValueError):
    pass


# kind -> (required keys, optional keys). Every kind also accepts "name".
_SCHEMA: dict[str, tuple[set[str], set[str]]] = {
    "tcp":      ({"host", "port"},  {"timeout", "warn_ms"}),
    "http":     ({"url"},           {"expect_status", "timeout", "warn_ms"}),
    "tls_cert": ({"host"},          {"port", "timeout", "warn_days", "crit_days"}),
    "dns":      ({"host"},          {"expect", "timeout", "warn_ms"}),
    "disk":     ({"path"},          {"warn_percent", "crit_percent"}),
}


def _validate_settings(s: Settings) -> None:
    if s.timeout <= 0:
        raise ConfigError("settings.timeout must be greater than 0")
    if s.warn_ms <= 0:
        raise ConfigError("settings.warn_ms must be greater than 0")
    if not 1 <= s.workers <= 128:
        raise ConfigError("settings.workers must be between 1 and 128")
    if s.tls_crit_days > s.tls_warn_days:
        raise ConfigError("settings.tls_crit_days must not exceed tls_warn_days")
    if not 0 < s.disk_warn_percent <= s.disk_crit_percent <= 100:
        raise ConfigError("settings: need 0 < disk_warn_percent <= disk_crit_percent <= 100")


def _check_values(label: str, kind: str, params: dict) -> None:
    def bad(msg: str) -> ConfigError:
        return ConfigError(f"{label}: {msg}")

    if "port" in params and (not isinstance(params["port"], int) or isinstance(params["port"], bool)
                             or not 1 <= params["port"] <= 65535):
        raise bad("port must be a whole number from 1 to 65535")
    for key in ("host", "path", "url"):
        if key in params and (not isinstance(params[key], str) or not params[key].strip()):
            raise bad(f"{key} must be a non-empty string")
    if kind == "http" and not params["url"].lower().startswith(("http://", "https://")):
        raise bad("url must start with http:// or https:// (other schemes are refused on purpose)")
    if "expect_status" in params and not (isinstance(params["expect_status"], int)
                                          and 100 <= params["expect_status"] <= 599):
        raise bad("expect_status must be an HTTP status code such as 200")
    if "expect" in params:
        e = params["expect"]
        if not (isinstance(e, list) and e and all(isinstance(x, str) for x in e)):
            raise bad("expect must be a list of IP address strings")
    for key in ("timeout", "warn_ms", "warn_percent", "crit_percent"):
        if key in params and (isinstance(params[key], bool) or not isinstance(params[key], (int, float))
                              or params[key] <= 0):
            raise bad(f"{key} must be a number greater than 0")
    for key in ("warn_days", "crit_days"):
        if key in params and (isinstance(params[key], bool) or not isinstance(params[key], int)
                              or params[key] < 0):
            raise bad(f"{key} must be a whole number of days, 0 or more")


def describe(kind: str, params: dict) -> str:
    if kind == "tcp":
        return f"{params['host']}:{params['port']}"
    if kind == "http":
        return params["url"]
    if kind == "tls_cert":
        return f"{params['host']}:{params.get('port', 443)}"
    if kind == "dns":
        return params["host"]
    return params["path"]


def load_inventory(path: Path) -> tuple[Settings, list[Check]]:
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except FileNotFoundError:
        raise ConfigError(f"inventory not found: {path}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML ({exc})") from None

    unknown_top = sorted(set(data) - {"settings", "check"})
    if unknown_top:
        raise ConfigError(f"unknown top-level section(s): {', '.join(unknown_top)} (use [settings] and [[check]])")

    raw_settings = data.get("settings", {})
    allowed = {f.name for f in fields(Settings)}
    bad_keys = sorted(set(raw_settings) - allowed)
    if bad_keys:
        raise ConfigError(f"unknown setting(s): {', '.join(bad_keys)}")
    try:
        settings = Settings(**raw_settings)
    except TypeError as exc:
        raise ConfigError(f"settings: {exc}") from None
    _validate_settings(settings)

    raw_checks = data.get("check", [])
    if not isinstance(raw_checks, list) or not raw_checks:
        raise ConfigError("no checks defined: add at least one [[check]] section")

    checks: list[Check] = []
    for i, raw in enumerate(raw_checks, start=1):
        raw = dict(raw)
        kind = raw.pop("type", None)
        name = raw.pop("name", None)
        label = f"check #{i}" + (f" ({name})" if name else "")
        if kind not in _SCHEMA:
            raise ConfigError(f"{label}: type must be one of {', '.join(sorted(_SCHEMA))} (got {kind!r})")
        required, optional = _SCHEMA[kind]
        missing = sorted(required - set(raw))
        if missing:
            raise ConfigError(f"{label}: missing {', '.join(missing)}")
        extra = sorted(set(raw) - required - optional)
        if extra:
            raise ConfigError(f"{label}: unknown key(s) for type {kind}: {', '.join(extra)}")
        _check_values(label, kind, raw)
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise ConfigError(f"{label}: name must be a non-empty string")
        checks.append(Check(kind=kind, name=name or f"{kind} {describe(kind, raw)}", params=raw))
    return settings, checks
