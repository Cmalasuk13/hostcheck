import json
import time
from pathlib import Path

import pytest

from hostcheck import runner
from hostcheck.cli import main
from hostcheck.config import ConfigError, load_inventory
from hostcheck.models import CRIT, OK, UNKNOWN, WARN, Check, Result, Settings, exit_code

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "inventory.example.toml"


def write(tmp_path, text):
    p = tmp_path / "inv.toml"
    p.write_text(text)
    return p


# ------------------------------------------------------------------------ config

def test_example_inventory_is_valid():
    settings, checks = load_inventory(SAMPLE)
    assert len(checks) == 5 and settings.disk_warn_percent == 80


def test_default_name_is_generated(tmp_path):
    _, checks = load_inventory(write(tmp_path, '[[check]]\ntype="tcp"\nhost="h"\nport=22\n'))
    assert checks[0].name == "tcp h:22"


@pytest.mark.parametrize("body, message", [
    ('[[check]]\ntype="ping"\nhost="h"\n', "type must be one of"),
    ('[[check]]\ntype="tcp"\nhost="h"\n', "missing port"),
    ('[[check]]\ntype="tcp"\nhost="h"\nport=70000\n', "1 to 65535"),
    ('[[check]]\ntype="tcp"\nhost="h"\nport=22\nportt=1\n', "unknown key"),
    ('[[check]]\ntype="http"\nurl="file:///etc/passwd"\n', "http:// or https://"),
    ('[[check]]\ntype="http"\nurl="ftp://x"\n', "http:// or https://"),
    ('[[check]]\ntype="http"\nurl="http://x"\nexpect_status=99\n', "expect_status"),
    ('[[check]]\ntype="dns"\nhost="h"\nexpect="1.2.3.4"\n', "list of IP"),
    ('[[check]]\ntype="disk"\npath="/"\nwarn_percent=-5\n', "greater than 0"),
    ('[settings]\ntimout=3\n[[check]]\ntype="tcp"\nhost="h"\nport=1\n', "unknown setting"),
    ('[settings]\ntimeout=0\n[[check]]\ntype="tcp"\nhost="h"\nport=1\n', "timeout"),
    ('[settings]\ntls_warn_days=3\ntls_crit_days=9\n[[check]]\ntype="tcp"\nhost="h"\nport=1\n', "tls_crit_days"),
    ('[settings]\ndisk_warn_percent=95\ndisk_crit_percent=90\n[[check]]\ntype="tcp"\nhost="h"\nport=1\n', "disk_warn"),
    ("[settings]\ntimeout=3\n", "no checks"),
    ('[oops]\nx=1\n', "unknown top-level"),
    ("this = = bad", "invalid TOML"),
])
def test_bad_inventories_are_rejected_with_a_useful_message(tmp_path, body, message):
    with pytest.raises(ConfigError, match=message):
        load_inventory(write(tmp_path, body))


def test_error_names_the_offending_check(tmp_path):
    body = '[[check]]\ntype="tcp"\nhost="a"\nport=1\n[[check]]\nname="DB"\ntype="tcp"\nhost="b"\n'
    with pytest.raises(ConfigError, match=r"check #2 \(DB\)"):
        load_inventory(write(tmp_path, body))


def test_missing_file():
    with pytest.raises(ConfigError, match="not found"):
        load_inventory(Path("/no/such/file.toml"))


# ------------------------------------------------------------------------ runner

def test_results_keep_inventory_order(open_port):
    checks = [Check("tcp", f"c{i}", {"host": "127.0.0.1", "port": open_port}) for i in range(20)]
    results = runner.run_checks(checks, Settings(workers=8))
    assert [r.name for r in results] == [f"c{i}" for i in range(20)]


def test_checks_run_concurrently(monkeypatch):
    def slow(check, settings):
        time.sleep(0.2)
        return Result(check.name, check.kind, "t", OK, "ok")
    monkeypatch.setitem(runner.CHECKS, "tcp", slow)
    checks = [Check("tcp", f"c{i}", {"host": "h", "port": 1}) for i in range(10)]
    start = time.perf_counter()
    runner.run_checks(checks, Settings(workers=10))
    assert time.perf_counter() - start < 1.0          # serial would take 2 seconds


def test_a_crashing_check_becomes_unknown_and_others_still_run(monkeypatch):
    def boom(check, settings):
        raise RuntimeError("kaboom")
    monkeypatch.setitem(runner.CHECKS, "dns", boom)
    checks = [Check("dns", "bad", {"host": "h"}), Check("disk", "good", {"path": "/"})]
    results = runner.run_checks(checks, Settings())
    assert results[0].status == UNKNOWN and "kaboom" in results[0].detail
    assert results[1].status in (OK, WARN, CRIT)


@pytest.mark.parametrize("statuses, code", [
    ([OK], 0), ([OK, WARN], 1), ([WARN, UNKNOWN], 3), ([WARN, CRIT], 2), ([UNKNOWN, CRIT], 2), ([], 0),
])
def test_exit_code_precedence(statuses, code):
    results = [Result("n", "tcp", "t", s, "d") for s in statuses]
    assert exit_code(results) == code


# --------------------------------------------------------------------------- CLI

def inventory_for(tmp_path, http_base, closed_port):
    return write(tmp_path, f'''
[settings]
timeout = 2
[[check]]
name = "good"
type = "http"
url = "{http_base}/ok"
[[check]]
name = "bad"
type = "tcp"
host = "127.0.0.1"
port = {closed_port}
''')


def test_cli_exit_status_and_json(tmp_path, http_base, closed_port, capsys):
    inv = inventory_for(tmp_path, http_base, closed_port)
    assert main(["run", str(inv), "--format", "json"]) == 2
    doc = json.loads(capsys.readouterr().out)
    assert doc["summary"] == {"OK": 1, "WARN": 0, "CRIT": 1, "UNKNOWN": 0}
    assert [r["name"] for r in doc["results"]] == ["good", "bad"]


def test_cli_only_problems(tmp_path, http_base, closed_port, capsys):
    main(["run", str(inventory_for(tmp_path, http_base, closed_port)), "--only-problems"])
    out = capsys.readouterr().out
    assert "bad" in out and "good" not in out


def test_cli_all_ok_exits_zero(tmp_path, http_base, capsys):
    inv = write(tmp_path, f'[[check]]\ntype="http"\nurl="{http_base}/ok"\n')
    assert main(["run", str(inv)]) == 0


def test_cli_config_error_exits_four(tmp_path, capsys):
    assert main(["run", str(write(tmp_path, "[[check]]\ntype='nope'\n"))]) == 4
    assert "error" in capsys.readouterr().err


def test_cli_validate(capsys):
    assert main(["validate", str(SAMPLE)]) == 0
    assert "5 check(s)" in capsys.readouterr().out


def test_html_report_escapes_hostile_names(tmp_path, closed_port):
    evil = "<img src=x onerror=alert(1)>"
    inv = write(tmp_path, f'[[check]]\nname = "{evil}"\ntype = "tcp"\nhost = "127.0.0.1"\nport = {closed_port}\n')
    out = tmp_path / "r.html"
    assert main(["run", str(inv), "--format", "html", "-o", str(out)]) == 2
    page = out.read_text()
    assert evil not in page and "&lt;img src=x onerror=alert(1)&gt;" in page
    assert "Content-Security-Policy" in page
