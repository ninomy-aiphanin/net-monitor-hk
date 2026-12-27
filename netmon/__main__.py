from __future__ import annotations

import argparse

from aiohttp import web

from .server import create_app
from .simulator import Simulator


def main() -> None:
    parser = argparse.ArgumentParser(prog="netmon", description="ネットワーク攻撃の可視化ツール(模擬データ版)")
    parser.add_argument("--host", default="127.0.0.1", help="待ち受けアドレス(既定: このPCからのみ)")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--home-name", default="東京", help="地球儀に表示する監視拠点の名前")
    parser.add_argument("--home-lat", type=float, default=35.68, help="監視拠点の緯度")
    parser.add_argument("--home-lon", type=float, default=139.77, help="監視拠点の経度")
    parser.add_argument("--seed", type=int, help="模擬データの乱数の種(同じ展開を再現したいとき)")
    args = parser.parse_args()

    home = {"name": args.home_name, "lat": args.home_lat, "lon": args.home_lon}
    print(f"ブラウザで http://{args.host}:{args.port}/ を開いてください (終了: Ctrl+C)")
    web.run_app(create_app(Simulator(args.seed), home), host=args.host, port=args.port, print=None)


if __name__ == "__main__":
    main()
