# 実際の監視を始める手順(Windows 11、RTX1220、nginx)

IPアドレスは例です。自分の環境に読み替えてください。

| 機器 | 例 |
|---|---|
| ルーター(RTX1220) | 192.168.100.1 |
| nginxのサーバー | 192.168.100.10 |
| 監視用PC(Windows 11) | 192.168.100.50 |

監視用PCのIPアドレスは、変わらないように固定しておきます。
ルーターとnginxの設定を変える前に、現在の設定を控えてください。

## 1. 監視用PCの準備

1. [Python](https://www.python.org/downloads/) 3.11以降を入れます。
2. [Npcap](https://npcap.com/) を入れます。LAN内の通信の監視に使います。
3. PowerShellでこのフォルダーを開き、次を実行します。

   ```powershell
   py -m venv .venv
   .venv\Scripts\pip install -e ".[lan]"
   copy netmon.example.toml netmon.local.toml
   mkdir geo
   ```

4. `netmon.local.toml` をメモ帳で開き、機器のIPアドレスを自分の環境に合わせます。
5. [DB-IP Lite](https://db-ip.com/db/lite.php) から **IP to City Lite** と **IP to ASN Lite** のMMDB形式をダウンロードし、`geo` フォルダーに置きます。`.mmdb.gz` のままで使えます。データは毎月更新されます。[MaxMind GeoLite](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)(無料登録が必要)のMMDBも使えます。
6. **管理者として開いたPowerShell**で、ログの受信をルーターとnginxからに限って許可します。

   ```powershell
   New-NetFirewallRule -DisplayName "netmon syslog" -Direction Inbound -Protocol UDP -LocalPort 514 -RemoteAddress 192.168.100.1,192.168.100.10 -Action Allow
   ```

   起動時にWindowsがPythonの通信を許可するか尋ねた場合は、「プライベート ネットワーク」だけを許可してください。「キャンセル」を選ぶと受信を止める規則が作られ、ログが届かなくなることがあります。このツールは、設定ファイルに書いた機器以外からのログを無視します。

## 2. RTX1220の設定

管理者でログインし、ログの送り先を設定します。

```
syslog host 192.168.100.50
syslog notice on
save
```

`syslog notice on` で、フィルターが破棄した通信と不正アクセス検知の記録が出るようになります。すでに `syslog host` を設定している場合は上書きされるので、先に `show config | grep syslog` で確認してください。

不正アクセス検知を使う場合は、インターネット側のインターフェースで有効にします。PPPoEの例です。

```
pp select 1
ip pp intrusion detection in on
save
```

`reject=on` を付けなければ、基本的に検知だけを行います。ただし、危険性の高い攻撃は設定にかかわらず破棄されます([ヤマハの説明](https://www.rtpro.yamaha.co.jp/RT/manual/rt-common/ip/ip_interface_intrusion_detection.html))。

## 3. nginxの設定

`http { }` の中に追加します。既存の `access_log` は消さずに残してください。

```nginx
log_format netmon escape=json
  '{"addr":"$remote_addr","status":"$status","port":"$server_port",'
  '"uri":"$request_uri","ua":"$http_user_agent"}';
```

監視したい `server { }` の中に追加します。

```nginx
access_log syslog:server=192.168.100.50:514,tag=netmon netmon;
```

`server` や `location` に `access_log` を書くと、上の階層の `access_log` は引き継がれません。ファイルへの記録も続ける場合は、同じ場所に元の `access_log` の行も書いてください。

```
sudo nginx -t && sudo systemctl reload nginx
```

URLにはパスワードなどが含まれることがあり、syslogは暗号化されずにLANを流れます。このツールはURLを保存せず、画面にも出しません。

## 4. 起動

```powershell
.venv\Scripts\python -m netmon --config netmon.local.toml
```

http://127.0.0.1:8787/ を開きます。画面の上に、ルーター、nginx、LAN、位置情報の受信状況が出ます。

LANだけ「取得できません」になる場合は、Npcapが入っているか確認し、管理者として開いたPowerShellで起動してみてください。

ログが届くかだけを確かめるには、LANの外(スマートフォンの携帯回線など)から、自分のサイトの存在しないページを開きます。「不審なリクエスト」として表示されれば、nginxからの経路は動いています。

## 5. LAN内の監視範囲

スイッチにつないだPCには、ほかの機器同士の通信は届きません。何もしなくても見えるのは、監視用PC自身の通信と、LAN全体に送られる機器探索(ARP)です。

ほかの機器の通信も見るには、RTX1220のLAN1でポートミラーリングを使います。ポート8に監視用PCをつなぎ、ポート1と2を監視する例です。

```
lan port-mirroring lan1 8 in 1 2 out 1 2
```

**実行時にLAN1が一時的に切断されます。** LAN分割機能とは併用できず、通信量が多いとほかのポートの通信に影響することがあります([ヤマハの説明](https://www.rtpro.yamaha.co.jp/RT/manual/rt-common/setup/lan_port-mirroring.html))。まずはミラーリングなしで始めることをお勧めします。

## 元に戻す

- RTX1220: `no syslog host`、`pp select 1` に続けて `no ip pp intrusion detection in`、`no lan port-mirroring lan1`、`save`
- nginx: 追加した行を消して再読み込み
- Windows: 管理者のPowerShellで `Remove-NetFirewallRule -DisplayName "netmon syslog"`
