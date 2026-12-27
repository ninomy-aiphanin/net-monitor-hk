"""ルーターとnginxから届くsyslog(UDP)の受信。"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable

from . import Observation, nginx, yamaha

log = logging.getLogger(__name__)


class SyslogReceiver(asyncio.DatagramProtocol):
    def __init__(self, routers: dict[str, str], proxies: dict[str, str],
                 emit: Callable[[Observation], None], seen: Callable[[str, float], None]) -> None:
        self._routes = {ip: ("router", name, yamaha.parse) for ip, name in routers.items()}
        self._routes |= {ip: ("proxy", name, nginx.parse) for ip, name in proxies.items()}
        self._emit, self._seen = emit, seen
        self._unknown: set[str] = set()

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        # 設定に書かれた機器以外からのログは、偽の攻撃を表示させられないよう捨てる。
        route = self._routes.get(addr[0])
        if route is None:
            if addr[0] not in self._unknown and len(self._unknown) < 50:
                self._unknown.add(addr[0])
                log.warning("設定にない機器 %s からのログを無視しました", addr[0])
            return
        source, name, parse = route
        self._seen(source, time.time())
        for line in data.decode("utf-8", "replace").splitlines():
            if observation := parse(line, name):
                self._emit(observation)

    def error_received(self, exc: OSError) -> None:
        log.warning("syslogの受信エラー: %s", exc)
