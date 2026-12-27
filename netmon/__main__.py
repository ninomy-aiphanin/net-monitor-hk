from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from aiohttp import web

from .config import DEFAULT_HOME, ConfigError, load
from .live import LiveFeed
from .server import create_app
from .simulator import Simulator


def main() -> None:
    parser = argparse.ArgumentParser(prog="netmon", description="ネットワーク攻撃の可視化ツール")
    parser.add_argument("--config", type=Path, help="設定ファイル。指定すると実際の監視を行い、省略すると模擬データを表示する")
    parser.add_argument("--host", default="127.0.0.1", help="待ち受けアドレス(既定: このPCからのみ)")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--home-name", default=DEFAULT_HOME["name"], help="監視拠点の名前(模擬データ用。実際の監視では設定ファイルに書く)")
    parser.add_argument("--home-lat", type=float, default=DEFAULT_HOME["lat"], help="監視拠点の緯度")
    parser.add_argument("--home-lon", type=float, default=DEFAULT_HOME["lon"], help="監視拠点の経度")
    parser.add_argument("--seed", type=int, help="模擬データの乱数の種(同じ展開を再現したいとき)")
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(message)s")
    if args.config:
        try:
            config = load(args.config)
        except ConfigError as error:
            sys.exit(str(error))
        home, feed = config.home, LiveFeed(config)
    else:
        home = {"name": args.home_name, "lat": args.home_lat, "lon": args.home_lon}
        feed = Simulator(args.seed)
    print(f"ブラウザで http://{args.host}:{args.port}/ を開いてください (終了: Ctrl+C)")
    try:
        web.run_app(create_app(feed, home), host=args.host, port=args.port, print=None)
    except OSError as error:
        sys.exit(f"起動できません。ポートが使用中か、使う権限がない可能性があります: {error}")


if __name__ == "__main__":
    main()
