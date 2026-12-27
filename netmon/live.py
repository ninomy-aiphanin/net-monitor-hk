"""実際のログと通信をまとめ、画面へ流すイベントにする。"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import astuple, replace

from .config import Config
from .events import AttackEvent, ThreatMeter
from .geo import GeoLookup
from .sources import Observation
from .sources.lan import LanAnalyzer, start_capture
from .sources.syslog import SyslogReceiver


class LiveFeed:
    simulated = False
    MERGE_SECONDS = 1.0  # 同じ攻撃は、この間隔で1件にまとめる
    MAX_PER_STEP = 3  # 画面があふれないよう、1回(0.1秒)に流す件数の上限
    MAX_PENDING = 100  # 表示を待てる件数。超えた分は危険度の低いものから省く

    def __init__(self, config: Config) -> None:
        self._config = config
        self._geo = GeoLookup(config.geo_folder)
        self._queue: deque[Observation] = deque(maxlen=20000)
        self._pending: dict[tuple, tuple[Observation, int]] = {}
        self._emitted: dict[tuple, float] = {}
        self._omitted = 0
        self._next_id = 1
        self._transport: asyncio.DatagramTransport | None = None
        self.meter = ThreatMeter()
        self.credit = self._geo.credit
        self._status = {"geo": {"name": "位置情報", "ready": self._geo.ready}}
        if config.routers:
            self._status["router"] = {"name": "ルーター", "last": None}
        if config.proxies:
            self._status["proxy"] = {"name": "nginx", "last": None}
        if config.lan_capture:
            self._status["lan"] = {"name": "LAN", "last": None}

    async def start(self) -> None:
        config = self._config
        if config.routers or config.proxies:
            receiver = SyslogReceiver(config.routers, config.proxies, self.observe, self._seen)
            self._transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: receiver, local_addr=(config.syslog_host, config.syslog_port))
        if config.lan_capture:
            analyzer = LanAnalyzer(self.observe, {*config.routers, *config.proxies})
            start_capture(analyzer, config.lan_interface, self._seen, self._failed)

    async def stop(self) -> None:
        if self._transport:
            self._transport.close()

    def observe(self, observation: Observation) -> None:
        """受信側から呼ばれる。別スレッドから呼んでもよい。"""
        self._queue.append(observation)

    def step(self, now: float, dt: float) -> list[AttackEvent]:
        self.meter.advance(dt)
        while self._queue:
            observation = self._queue.popleft()
            # ポートだけが違うものは同じ攻撃とみなし、最後に狙われたポートを残す。
            key = astuple(replace(observation, port=None))
            _, count = self._pending.get(key, (None, 0))
            self._pending[key] = (observation, count + 1)
        self._emitted = {k: t for k, t in self._emitted.items() if now - t < self.MERGE_SECONDS}

        by_severity = sorted(self._pending, key=lambda k: -self._pending[k][0].severity)
        events = []
        for key in [k for k in by_severity if k not in self._emitted][:self.MAX_PER_STEP]:
            self._emitted[key] = now
            events.append(self._make_event(*self._pending.pop(key), now))
        waiting = [k for k in by_severity if k in self._pending]
        for key in waiting[self.MAX_PENDING:]:
            self._omitted += self._pending.pop(key)[1]
        for event in events:
            self.meter.add(event)
        return events

    def state(self, now: float) -> dict:
        return {
            "type": "state", "ts": now,
            "score": self.meter.score, "level": self.meter.level,
            "sources": list(self._status.values()),
            "omitted": self._omitted,
        }

    def _make_event(self, o: Observation, count: int, now: float) -> AttackEvent:
        event = AttackEvent(
            id=self._next_id, ts=now, kind=o.kind, severity=o.severity,
            source=self._geo.lookup(o.src_ip), target=o.target, target_name=o.target_name,
            port=o.port, count=count, blocked=o.blocked, sensor=o.sensor,
        )
        self._next_id += 1
        return event

    def _seen(self, source: str, ts: float) -> None:
        self._status[source]["last"] = ts

    def _failed(self, source: str, reason: str) -> None:
        self._status[source]["error"] = reason
