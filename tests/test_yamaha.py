import pytest

from netmon.events import Severity
from netmon.sources.yamaha import parse


def test_rejected_from_outside():
    # ヤマハの公開資料にある形式
    o = parse("<189>PP[01] Rejected at IN(200030) filter: TCP 198.51.100.7:51234 > 203.0.113.10:23", "RTX1220")
    assert (o.kind, o.src_ip, o.port, o.blocked) == ("不審な接続", "198.51.100.7", 23, True)
    assert (o.target, o.target_name, o.severity) == ("router", "RTX1220", Severity.LOW)


def test_rejected_by_default_filter_and_from_lan():
    o = parse("PP[01] Rejected at OUT(default) filter: TCP 192.168.100.5:1024 > 198.51.100.1:21", "R")
    assert (o.kind, o.src_ip, o.port) == ("LAN内からの通信を遮断", "192.168.100.5", 21)


def test_rejected_icmp_has_no_port():
    o = parse("LAN2 Rejected at IN(1) filter: ICMP 198.51.100.7 > 203.0.113.10 : echo request", "R")
    assert (o.src_ip, o.port) == ("198.51.100.7", None)


@pytest.mark.parametrize("line", [
    "PP[01] [ in] TCP port scan (198.51.100.7 -> 203.0.113.10)",
    "PP[01] TCP port scan 198.51.100.7:4000 > 203.0.113.10:80",
])
def test_intrusion_detection(line):
    o = parse(line, "R")
    assert (o.kind, o.src_ip, o.severity, o.blocked) == ("ポートスキャン", "198.51.100.7", Severity.MEDIUM, None)


def test_logins():
    assert parse("Login succeeded for SSH: 192.168.10.10", "R") is None
    assert parse("Login succeeded for SSH: 198.51.100.7", "R").severity == Severity.HIGH
    assert parse("Login failed for SSH: 192.168.10.10", "R").blocked is True


@pytest.mark.parametrize("line", [
    "",
    "LAN1 Passed at IN(100) filter: TCP 192.168.0.2:1117 > 192.168.0.1:80",
    "[INSPECT] PP[01][out][105] TCP 192.168.1.2:1077 > 198.51.100.2:443 (2026/01/31 18:20:48)",
    "PP[01] Rejected at IN(1) filter: TCP 999.51.100.7:1 > 203.0.113.10:23",
    "TCP port scan",
])
def test_other_lines_are_ignored(line):
    assert parse(line, "R") is None
