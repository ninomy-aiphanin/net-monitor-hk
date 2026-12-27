# net-monitor-hk

ネットワークへの攻撃を、サイバー調の3D地球儀でリアルタイムに可視化する監視ツールです。攻撃の度合いに応じて、色と演出が激しくなります。

**現在はステップ2(実データの取り込み)です。** 模擬データでの表示と、ルーター、nginx、LAN内の通信の監視ができます。連続した攻撃をまとめて判定する機能とデスクトップ通知は、ステップ3で追加します。

## 模擬データで試す

Python 3.11以降が必要です。

```
python -m venv .venv
.venv/bin/pip install -e .        # Windows: .venv\Scripts\pip install -e .
.venv/bin/python -m netmon        # Windows: .venv\Scripts\python -m netmon
```

ブラウザで http://127.0.0.1:8787/ を開きます。画面に必要なファイルはすべて同梱しているので、インターネット接続は不要です。

監視拠点の位置は変更できます。

```
python -m netmon --home-name 大阪 --home-lat 34.69 --home-lon 135.50
```

## 実際の監視

```
python -m netmon --config netmon.local.toml
```

手順は [docs/setup-windows.md](docs/setup-windows.md) にあります。

| 監視対象 | 受け取り方 | 表示するもの |
|---|---|---|
| ヤマハルーター | syslog | フィルターが破棄した通信、不正アクセス検知、外部からのログイン |
| nginx | syslog(JSON) | SQLインジェクションなどの攻撃、弱点を探すアクセス、エラーになった不審なアクセス |
| LAN内の機器 | パケット取得 | LAN内のスキャンや機器探索、外部からの着信。通信の中身は読みません |

- nginxの「遮断」は、エラー(400番台以上)を返したという意味です。
- 不正アクセス検知の行は、公開資料に全体の形式の説明がないため、実機のログで読み取れるか確認が必要です。
- ルーターのログはIPv4だけに対応しています。

## 画面

- **地球儀**: 攻撃元から監視拠点へ軌跡が飛びます。軌跡は両地点を結ぶ演出上の線で、実際の通信経路ではありません。
- **脅威度**: 直近の攻撃の危険度と件数から0〜100で算出し、平常・注意・警戒・危険・緊急の5段階で表示します。
- **どこが狙われているか**: ルーター、リバースProxy、LAN内の機器ごとに、遮断できなかった件数と全件数を示します。
- **攻撃の一覧**: 選ぶと攻撃元の詳細を表示し、地球儀がその方向を向きます。
- **演出を控えめに**: 揺れ、衝撃波、点滅を止めます。OSで「視差効果を減らす」を設定している場合は最初から有効です。

## 計画

1. 画面の試作(模擬データ)
2. 実データの取り込み(ルーターのsyslog、リバースProxyのログ、LANのパケット取得) ← 現在
3. 検知と通知
4. 防御と仕上げ

## 開発

```
pip install -e ".[dev]"
pytest
python tools/build_preview.py build/preview   # サーバーなしで見られるプレビューを作成
```

データ源は `netmon/events.py` の `AttackEvent` に揃えて画面へ渡します。実際のログの解析は `netmon/sources/`、模擬データの生成は `netmon/simulator.py` が行います。模擬データは、文書用に予約されたIPアドレスとAS番号だけを使います。

このリポジトリは公開されています。実際のIPアドレス、ログ、ルーターの設定はコミットしないでください。

## 同梱している第三者の成果物

- [three.js](https://threejs.org/) (MIT) — `netmon/web/vendor/three/LICENSE`
- [Chakra Petch](https://github.com/m4rc1e/Chakra-Petch) (SIL OFL 1.1) — `netmon/web/vendor/fonts/LICENSE`
- 位置情報(同梱なし): [DB-IP Lite](https://db-ip.com) (CC BY 4.0) または MaxMind GeoLite
- [Scapy](https://scapy.net/) (GPL-2.0、同梱なし。LANの監視を使う場合だけ追加で導入)
- 地図データ: [Natural Earth](https://www.naturalearthdata.com/) (パブリックドメイン)
