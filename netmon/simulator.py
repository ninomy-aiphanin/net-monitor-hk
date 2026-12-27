"""模擬攻撃データの生成。

IPアドレスは文書用に予約された範囲(RFC 5737)、AS番号も文書用の範囲
(RFC 5398)だけを使うので、実在の相手を指すことはない。
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from .events import AttackEvent, Severity, Source, ThreatMeter

L, M, H, C = Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL

CITIES = [
    ("アメリカ", "アッシュバーン", 39.0, -77.5),
    ("アメリカ", "ロサンゼルス", 34.1, -118.2),
    ("ブラジル", "サンパウロ", -23.6, -46.6),
    ("アルゼンチン", "ブエノスアイレス", -34.6, -58.4),
    ("イギリス", "ロンドン", 51.5, -0.1),
    ("オランダ", "アムステルダム", 52.4, 4.9),
    ("ドイツ", "フランクフルト", 50.1, 8.7),
    ("ポーランド", "ワルシャワ", 52.2, 21.0),
    ("トルコ", "イスタンブール", 41.0, 29.0),
    ("南アフリカ", "ヨハネスブルグ", -26.2, 28.0),
    ("ナイジェリア", "ラゴス", 6.5, 3.4),
    ("インド", "ムンバイ", 19.1, 72.9),
    ("シンガポール", "シンガポール", 1.35, 103.8),
    ("ベトナム", "ホーチミン", 10.8, 106.7),
    ("インドネシア", "ジャカルタ", -6.2, 106.8),
    ("オーストラリア", "シドニー", -33.9, 151.2),
    ("カナダ", "トロント", 43.7, -79.4),
    ("メキシコ", "メキシコシティ", 19.4, -99.1),
]
PREFIXES = ("192.0.2", "198.51.100", "203.0.113")

ROUTER, PROXY, LAN = "router", "proxy", "lan"
SENSORS = {ROUTER: "syslog", PROXY: "proxy-log", LAN: "pcap"}
LAN_HOSTS = ["nas-01", "pc-07", "camera-03", "printer-02"]


@dataclass(frozen=True)
class Pattern:
    kind: str
    severity: Severity
    target: str
    ports: tuple[int, ...]
    count: tuple[int, int]
    blocked_rate: float | None  # None は検知のみで、遮断の有無は不明
    weight: float
    internal: bool = False  # 送信元がLAN内の機器


@dataclass(frozen=True)
class Scenario:
    rate: float  # 1秒あたりのイベント数
    sources: int  # 主に攻撃してくる送信元の数
    patterns: tuple[Pattern, ...]


NOISE = Pattern("不審な接続", L, ROUTER, (23, 445, 3389, 8080), (1, 4), 0.95, 1)

SCENARIOS: dict[str, Scenario] = {
    "calm": Scenario(1.0, 18, (
        NOISE,
        Pattern("Webクローラー", L, PROXY, (443,), (1, 9), 0.2, 0.4),
    )),
    "scan": Scenario(4.0, 4, (
        NOISE,
        Pattern("ポートスキャン", M, ROUTER, (21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5900), (20, 160), 0.9, 6),
        Pattern("LAN内スキャン", M, LAN, (139, 445, 9100), (10, 60), None, 0.6, internal=True),
    )),
    "web": Scenario(3.0, 5, (
        NOISE,
        Pattern("SQLインジェクション", H, PROXY, (443,), (2, 14), 0.3, 1.6),
        Pattern("ディレクトリ探索", M, PROXY, (80, 443), (15, 90), 0.4, 2),
    )),
    "brute": Scenario(3.6, 3, (
        NOISE,
        Pattern("ログイン総当たり", H, PROXY, (443,), (30, 220), 0.25, 5),
        Pattern("SSH総当たり", H, ROUTER, (22,), (20, 120), 0.8, 1.5),
        Pattern("LAN内の不正ログイン", H, LAN, (22, 445), (5, 30), None, 0.7, internal=True),
    )),
    "ddos": Scenario(9.0, 18, (
        Pattern("DDoS (HTTP)", C, PROXY, (443,), (4000, 26000), 0.35, 6),
        Pattern("DDoS (SYN)", C, ROUTER, (80, 443), (9000, 60000), 0.6, 4),
        Pattern("ポートスキャン", M, ROUTER, (22, 80, 443, 8443), (20, 160), 0.9, 1),
    )),
}

# 自動モードで順に流すシナリオと秒数。静かな状態から徐々に激しくなる。
AUTO_SEQUENCE = (("calm", 14), ("scan", 20), ("web", 20), ("brute", 22), ("ddos", 26))


class Simulator:
    """仮想時間で動くので、実時間の配信にも、録画データの作成にも使える。"""

    simulated = True
    credit = None

    def __init__(self, seed: int | None = None) -> None:
        self._rng = random.Random(seed)
        self._next_id = 1
        self._mode = "auto"
        self._auto_elapsed = 0.0
        self.meter = ThreatMeter()
        self.scenario = ""
        self._enter(AUTO_SEQUENCE[0][0])

    @property
    def mode(self) -> str:
        return self._mode

    def set_mode(self, mode: str) -> None:
        if mode != "auto" and mode not in SCENARIOS:
            raise ValueError(f"未知のシナリオ: {mode}")
        self._mode = mode
        self._auto_elapsed = 0.0
        self._enter(AUTO_SEQUENCE[0][0] if mode == "auto" else mode)

    async def start(self) -> None:
        pass

    async def stop(self) -> None:
        pass

    def step(self, now: float, dt: float) -> list[AttackEvent]:
        """dt 秒だけ進め、その間に起きた攻撃を返す。"""
        if self._mode == "auto":
            self._auto_elapsed = (self._auto_elapsed + dt) % sum(s for _, s in AUTO_SEQUENCE)
            self._enter(self._auto_scenario())
        self.meter.advance(dt)
        expected = SCENARIOS[self.scenario].rate * dt
        n = int(expected) + (self._rng.random() < expected % 1)
        events = [self._make_event(now) for _ in range(n)]
        for event in events:
            self.meter.add(event)
        return events

    def state(self, now: float) -> dict:
        return {
            "type": "state",
            "ts": now,
            "score": self.meter.score,
            "level": self.meter.level,
            "scenario": self.scenario,
            "mode": self._mode,
        }

    def _auto_scenario(self) -> str:
        t = self._auto_elapsed
        for name, seconds in AUTO_SEQUENCE:
            if t < seconds:
                return name
            t -= seconds
        return AUTO_SEQUENCE[-1][0]

    def _enter(self, scenario: str) -> None:
        if scenario == self.scenario:
            return
        self.scenario = scenario
        cities = self._rng.sample(CITIES, SCENARIOS[scenario].sources)
        self._sources = [self._make_source(city) for city in cities]

    def _make_source(self, city: tuple) -> Source:
        country, name, lat, lon = city
        n = self._rng.randrange(64496, 64512)
        return Source(
            ip=f"{self._rng.choice(PREFIXES)}.{self._rng.randrange(1, 255)}",
            country=country, city=name, lat=lat, lon=lon,
            asn=f"AS{n}", org=f"サンプル通信事業者 {n - 64495}",
        )

    def _make_event(self, now: float) -> AttackEvent:
        rng = self._rng
        patterns = SCENARIOS[self.scenario].patterns
        p = rng.choices(patterns, [q.weight for q in patterns])[0]
        host = rng.choice(LAN_HOSTS)
        if p.internal:
            source = Source(ip=f"192.168.100.{rng.randrange(20, 60)}", internal=True)
        elif p is NOISE:
            source = self._make_source(rng.choice(CITIES))
        else:
            source = rng.choice(self._sources)
        event = AttackEvent(
            id=self._next_id, ts=now, kind=p.kind, severity=p.severity, source=source,
            target=p.target,
            target_name={ROUTER: "RTX1220", PROXY: "リバースProxy", LAN: host}[p.target],
            port=rng.choice(p.ports), count=rng.randint(*p.count),
            blocked=None if p.blocked_rate is None else rng.random() < p.blocked_rate, sensor=SENSORS[p.target],
        )
        self._next_id += 1
        return event
