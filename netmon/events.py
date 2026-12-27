"""画面とデータ源をつなぐ共通のイベント形式。

模擬データも、今後つなぐ実データ(ルーターのsyslog、リバースProxyのログ、
LANのパケット取得)も、この形に揃えて画面へ流す。
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Source:
    ip: str
    internal: bool = False  # LAN内の機器が送信元
    # 以下は、LAN内の機器や位置情報のないIPでは None になる。
    country: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None
    asn: str | None = None
    org: str | None = None


@dataclass(frozen=True)
class AttackEvent:
    id: int
    ts: float
    kind: str
    severity: Severity
    source: Source
    target: str  # "router" | "proxy" | "lan"
    target_name: str
    port: int | None
    count: int  # このイベントにまとめたパケット数またはリクエスト数
    blocked: bool | None  # None は遮断されたかどうか不明
    sensor: str  # "syslog" | "proxy-log" | "pcap"

    def to_message(self) -> dict:
        return {"type": "attack", **asdict(self), "severity": int(self.severity)}


class ThreatMeter:
    """直近の攻撃から脅威度(0-100)を求める。攻撃が止むと自然に下がる。"""

    DECAY_SECONDS = 12.0
    SCALE = 120.0
    WEIGHTS = {
        Severity.LOW: 0.5,
        Severity.MEDIUM: 2.0,
        Severity.HIGH: 6.0,
        Severity.CRITICAL: 14.0,
    }
    THRESHOLDS = (20, 45, 70, 88)  # 平常 / 注意 / 警戒 / 危険 / 緊急 の境目

    def __init__(self) -> None:
        self._raw = 0.0

    def add(self, event: AttackEvent) -> None:
        # 遮断できた攻撃は、半分の重みで数える。
        self._raw += self.WEIGHTS[event.severity] * (0.5 if event.blocked else 1.0)

    def advance(self, seconds: float) -> None:
        self._raw *= math.exp(-seconds / self.DECAY_SECONDS)

    @property
    def score(self) -> int:
        return round(100 * (1 - math.exp(-self._raw / self.SCALE)))

    @property
    def level(self) -> int:
        return 1 + sum(self.score >= t for t in self.THRESHOLDS)
