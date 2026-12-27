"""ヤマハルーター(RTXシリーズ)のsyslogの解析。

フィルターの行の形式は、ヤマハの公開資料の例に合わせている。
https://www.rtpro.yamaha.co.jp/RT/FAQ/IP-Filter/ip-packet-filter.html
不正アクセス検知の行は、検知名の一覧だけが公開されていて行全体の形式が
わからないため、検知名とIPアドレスの組を探す緩い読み方にしている。
https://www.rtpro.yamaha.co.jp/RT/docs/firewall/index.html
"""

from __future__ import annotations

import re
from ipaddress import AddressValueError, IPv4Address

from ..events import Severity
from ..net import is_internal
from . import Observation

_IP = r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?"
_REJECTED = re.compile(rf"\S+ Rejected at (?:IN|OUT)\([^)]*\) filter: \S+ {_IP} > {_IP}")
_PAIR = re.compile(rf"{_IP}\s*-?>\s*{_IP}")
_LOGIN = re.compile(r"Login (succeeded|failed) for (\S+): (\d{1,3}(?:\.\d{1,3}){3})")

M, H = Severity.MEDIUM, Severity.HIGH
_ATTACKS = {
    "TCP SYN flooding": ("SYNフラッド", H),
    "Fragment storm": ("フラグメント攻撃", H),
    "TCP port scan": ("ポートスキャン", M),
    "UDP port scan": ("ポートスキャン (UDP)", M),
    "Land attack": ("Land攻撃", M),
    "Teardrop": ("Teardrop攻撃", M),
    "UDP bomb": ("UDP bomb攻撃", M),
    **{name: (f"不正なパケット ({name})", M) for name in (
        "Unknown IP protocol", "Short IP header", "Malformed IP packet", "Malformed IP opt",
        "Security IP opt", "Loose routing IP opt", "Record route IP opt", "Stream ID IP opt",
        "Strict routing IP opt", "Timestamp IP opt", "Large fragment offset", "Too many fragment",
        "Same fragment offset", "Invalid fragment", "ICMP source quench", "ICMP timestamp req",
        "ICMP timestamp reply", "ICMP info request", "ICMP info reply", "ICMP mask request",
        "ICMP mask reply", "ICMP too large", "UDP short header", "TCP no bits set",
        "TCP SYN and FIN", "TCP FIN and no ACK", "FTP improper port",
    )},
    **{name: (f"メールサーバーへの攻撃 ({name})", M) for name in (
        "SMTP pipe attack", "SMTP decode alias", "SMTP DEBUG command", "SMTP EXPN command",
        "SMTP VRFY command", "SMTP WIZ command",
    )},
}
_ATTACK = re.compile("|".join(map(re.escape, _ATTACKS)), re.IGNORECASE)
_BY_LOWER = {name.lower(): value for name, value in _ATTACKS.items()}


def parse(line: str, router_name: str) -> Observation | None:
    """攻撃に関係する行なら内容を返す。通常の通信の記録などは None。"""

    def make(kind, severity, ip, port, blocked):
        return Observation(kind, severity, ip, "router", router_name, port, blocked, "syslog")

    try:
        if m := _REJECTED.search(line):
            src, _, _, port = m.groups()
            IPv4Address(src)
            kind = "LAN内からの通信を遮断" if is_internal(src) else "不審な接続"
            return make(kind, Severity.LOW, src, int(port) if port else None, True)

        if (attack := _ATTACK.search(line)) and (pair := _PAIR.search(line)):
            kind, severity = _BY_LOWER[attack[0].lower()]
            src, _, _, port = pair.groups()
            IPv4Address(src)
            return make(kind, severity, src, int(port) if port else None, None)

        if m := _LOGIN.search(line):
            result, protocol, src = m.groups()
            IPv4Address(src)
            if result == "failed":
                return make(f"ルーターへのログイン失敗 ({protocol})", M, src, None, True)
            if not is_internal(src):
                return make(f"外部からルーターにログイン ({protocol})", H, src, None, False)
    except AddressValueError:
        pass
    return None
