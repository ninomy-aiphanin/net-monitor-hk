"""実際の通信やログを読み取り、Observation に変換する。"""

from __future__ import annotations

from dataclasses import dataclass

from ..events import Severity


@dataclass(frozen=True)
class Observation:
    """1行のログ、または1件の通信から読み取った内容。"""

    kind: str
    severity: Severity
    src_ip: str
    target: str  # "router" | "proxy" | "lan"
    target_name: str
    port: int | None
    blocked: bool | None  # None は遮断されたかどうか不明
    sensor: str
