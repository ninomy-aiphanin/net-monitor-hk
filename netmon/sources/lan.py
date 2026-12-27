"""LAN内のパケット取得と、内部の不審な動きの検出。

記録するのは接続の開始(TCP SYN)とARPだけで、通信の中身は読まない。
"""

from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable

from ..events import Severity
from ..net import is_internal
from . import Observation

log = logging.getLogger(__name__)
CAPTURE_FILTER = "arp or (tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn)"


class SpreadCounter:
    """一定時間内に、1台が接触した相手の種類を数える。"""

    WINDOW = 10.0
    MAX_SOURCES = 1024

    def __init__(self, threshold: int) -> None:
        self._threshold = threshold
        self._seen: OrderedDict[str, dict] = OrderedDict()

    def add(self, source: str, contact: object, now: float) -> bool:
        contacts = self._seen.setdefault(source, {})
        self._seen.move_to_end(source)
        contacts[contact] = now
        while len(self._seen) > self.MAX_SOURCES:
            self._seen.popitem(last=False)
        if len(contacts) < self._threshold:
            return False
        for key in [k for k, t in contacts.items() if now - t > self.WINDOW]:
            del contacts[key]
        if len(contacts) < self._threshold:
            return False
        contacts.clear()  # 続いている間は、しきい値に達するたびに知らせる
        return True


class LanAnalyzer:
    def __init__(self, emit: Callable[[Observation], None], ignore: set[str]) -> None:
        self._emit = emit
        self._ignore = ignore  # ルーターとリバースProxy。それぞれのログで扱う
        self._connections = SpreadCounter(15)
        self._lookups = SpreadCounter(25)

    def tcp_syn(self, src: str, dst: str, port: int, now: float) -> None:
        if not is_internal(dst) or dst in self._ignore:
            return
        if not is_internal(src):
            self._report("外部からの着信", Severity.LOW, src, dst, port)
        elif src not in self._ignore and self._connections.add(src, (dst, port), now):
            self._report("LAN内スキャン", Severity.MEDIUM, src, dst, port)

    def arp_request(self, src: str, dst: str, now: float) -> None:
        if src != dst and src not in self._ignore and is_internal(src) and self._lookups.add(src, dst, now):
            self._report("LAN内の機器探索", Severity.MEDIUM, src, "LAN全体", None)

    def _report(self, kind, severity, src, dst, port) -> None:
        self._emit(Observation(kind, severity, src, "lan", dst, port, None, "pcap"))


def start_capture(analyzer: LanAnalyzer, interface: str | None,
                  seen: Callable[[str, float], None], failed: Callable[[str, str], None]) -> None:
    """別スレッドで取得を始める。始められない場合は failed を呼び、他の監視は続ける。"""

    def handle(packet) -> None:
        now = time.time()
        seen("lan", now)
        if ARP in packet:
            if packet[ARP].op == 1:
                analyzer.arp_request(packet[ARP].psrc, packet[ARP].pdst, now)
        elif TCP in packet and (IP in packet or IPv6 in packet):
            ip = packet[IP] if IP in packet else packet[IPv6]
            analyzer.tcp_syn(ip.src, ip.dst, packet[TCP].dport, now)

    def run() -> None:
        try:
            sniff(iface=interface or None, filter=CAPTURE_FILTER, prn=handle, store=False)
        except Exception as error:  # Npcap未導入、権限不足、インターフェース名の誤りなど
            log.error("LANのパケット取得を始められません: %s", error)
            failed("lan", str(error))

    try:
        from scapy.all import ARP, IP, TCP, IPv6, sniff
    except ImportError as error:
        log.error("LANのパケット取得には scapy が必要です: %s", error)
        failed("lan", "scapy が入っていません")
        return
    threading.Thread(target=run, name="lan-capture", daemon=True).start()
