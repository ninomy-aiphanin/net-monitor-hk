"""送信元IPから、国、都市、所属ネットワークを調べる。

MMDB形式のデータ(DB-IP Lite または MaxMind GeoLite)を使う。
"""

from __future__ import annotations

import gzip
import logging
import shutil
from functools import lru_cache
from pathlib import Path

import maxminddb

from .events import Source
from .net import is_internal

log = logging.getLogger(__name__)

# データの利用条件として、画面に出典を示す必要がある。
_CREDITS = {
    "dbip": {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"},
    "geolite": {"text": "GeoLite Data created by MaxMind", "url": "https://www.maxmind.com"},
}


class GeoLookup:
    def __init__(self, folder: Path | None) -> None:
        self._city = self._asn = None
        self.credit: dict | None = None
        for path in _databases(folder):
            reader = maxminddb.open_database(path)
            kind = reader.metadata().database_type.lower()
            if "city" in kind:
                self._city = reader
            elif "asn" in kind or "isp" in kind:
                self._asn = reader
            else:
                log.warning("使えない種類のデータです: %s (%s)", path.name, kind)
                continue
            self.credit = next((c for key, c in _CREDITS.items() if kind.startswith(key)), self.credit)
        self.lookup = lru_cache(maxsize=4096)(self._lookup)

    @property
    def ready(self) -> bool:
        return self._city is not None

    def _lookup(self, ip: str) -> Source:
        if is_internal(ip):
            return Source(ip=ip, internal=True)
        city = (self._city and self._city.get(ip)) or {}
        network = (self._asn and self._asn.get(ip)) or {}
        country, location = city.get("country", {}), city.get("location", {})
        number = network.get("autonomous_system_number")
        return Source(
            ip=ip,
            country=_name(country),
            city=_name(city.get("city", {})),
            lat=location.get("latitude"), lon=location.get("longitude"),
            asn=f"AS{number}" if number else None,
            org=network.get("autonomous_system_organization"),
        )


def _name(entry: dict) -> str | None:
    names = entry.get("names", {})
    return names.get("ja") or names.get("en")


def _databases(folder: Path | None) -> list[Path]:
    if folder is None or not folder.is_dir():
        return []
    # ダウンロードしたままの .mmdb.gz を置くだけで使えるよう、ここで展開する。
    for packed in folder.glob("*.mmdb.gz"):
        target = packed.with_suffix("")
        if not target.exists() or target.stat().st_mtime < packed.stat().st_mtime:
            partial = target.with_suffix(".part")
            with gzip.open(packed) as src, partial.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            partial.replace(target)
    # 月ごとのファイルが複数あれば、名前が新しいものを最後に読み込んで優先する。
    return sorted(folder.glob("*.mmdb"))
