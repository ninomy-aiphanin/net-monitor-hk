# net-monitor-hk

ネットワークへの攻撃を、サイバー調の3D地球儀でリアルタイムに可視化する監視ツールです。攻撃の度合いに応じて、色と演出が激しくなります。

**現在はステップ1(画面の試作)です。表示される攻撃はすべて模擬データで、実際の通信はまだ監視していません。**

## 起動

Python 3.10以降が必要です。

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

## 画面

- **地球儀**: 攻撃元から監視拠点へ軌跡が飛びます。軌跡は両地点を結ぶ演出上の線で、実際の通信経路ではありません。
- **脅威度**: 直近の攻撃の危険度と件数から0〜100で算出し、平常・注意・警戒・危険・緊急の5段階で表示します。
- **どこが狙われているか**: ルーター、リバースProxy、LAN内の機器ごとに、遮断できなかった件数と全件数を示します。
- **攻撃の一覧**: 選ぶと攻撃元の詳細を表示し、地球儀がその方向を向きます。
- **演出を控えめに**: 揺れ、衝撃波、点滅を止めます。OSで「視差効果を減らす」を設定している場合は最初から有効です。

## 計画

1. 画面の試作(模擬データ) ← 現在
2. 実データの取り込み(ルーターのsyslog、リバースProxyのログ、LANのパケット取得)
3. 検知と通知
4. 防御と仕上げ

## 開発

```
pip install -e ".[dev]"
pytest
python tools/build_preview.py build/preview   # サーバーなしで見られるプレビューを作成
```

データ源は `netmon/events.py` の `AttackEvent` に揃えて画面へ渡します。模擬データは `netmon/simulator.py` が生成し、文書用に予約されたIPアドレスとAS番号だけを使います。

このリポジトリは公開されています。実際のIPアドレス、ログ、ルーターの設定はコミットしないでください。

## 同梱している第三者の成果物

- [three.js](https://threejs.org/) (MIT) — `netmon/web/vendor/three/LICENSE`
- [Chakra Petch](https://github.com/m4rc1e/Chakra-Petch) (SIL OFL 1.1) — `netmon/web/vendor/fonts/LICENSE`
- 地図データ: [Natural Earth](https://www.naturalearthdata.com/) (パブリックドメイン)
