"""設定ファイル(TOML)の読み込み。"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path

DEFAULT_HOME = {"name": "東京", "lat": 35.68, "lon": 139.77}


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    home: dict = field(default_factory=lambda: dict(DEFAULT_HOME))
    syslog_host: str = "0.0.0.0"
    syslog_port: int = 514
    routers: dict[str, str] = field(default_factory=dict)
    proxies: dict[str, str] = field(default_factory=dict)
    lan_capture: bool = False
    lan_interface: str | None = None
    geo_folder: Path | None = None


def load(path: Path) -> Config:
    try:
        # メモ帳で保存するとBOMが付くことがある。
        data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as error:
        raise ConfigError(f"設定ファイルを開けません: {error}") from error
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise ConfigError(f"設定ファイルの書き方に誤りがあります: {error}") from error
    try:
        home = {**DEFAULT_HOME, **data.get("home", {})}
        syslog, lan, geo = data.get("syslog", {}), data.get("lan", {}), data.get("geo", {})
        config = Config(
            home={"name": str(home["name"]), "lat": float(home["lat"]), "lon": float(home["lon"])},
            syslog_host=str(syslog.get("host", "0.0.0.0")),
            syslog_port=int(syslog.get("port", 514)),
            routers=_devices(syslog.get("routers", {})),
            proxies=_devices(syslog.get("nginx", {})),
            lan_capture=bool(lan.get("capture", False)),
            lan_interface=lan.get("interface") or None,
            geo_folder=path.parent / geo.get("folder", "geo"),
        )
    except (ValueError, TypeError, AttributeError) as error:
        raise ConfigError(f"設定の値に誤りがあります: {error}") from error
    if config.routers.keys() & config.proxies.keys():
        raise ConfigError("同じIPアドレスを routers と nginx の両方には書けません")
    if not (config.routers or config.proxies or config.lan_capture):
        raise ConfigError("監視対象がありません。routers、nginx、lan のいずれかを設定してください")
    return config


def _devices(table: dict) -> dict[str, str]:
    return {str(ip_address(ip)): str(name) for ip, name in table.items()}
