import asyncio
import gzip
import json
import socket

import pytest
from aiohttp.test_utils import TestClient, TestServer

from netmon.config import Config, ConfigError, load
from netmon.events import Severity
from netmon.geo import GeoLookup, _databases
from netmon.live import LiveFeed
from netmon.server import create_app
from netmon.sources import Observation
from netmon.sources.lan import LanAnalyzer


def observation(ip="198.51.100.7", port=23, severity=Severity.LOW, kind="不審な接続"):
    return Observation(kind, severity, ip, "router", "R", port, True, "syslog")


def test_repeats_are_merged_with_a_count():
    feed = LiveFeed(Config())
    for port in (22, 23, 80):
        feed.observe(observation(port=port))
    [event] = feed.step(100.0, 0.1)
    assert (event.count, event.port) == (3, 80)
    feed.observe(observation())
    feed.observe(observation())
    assert feed.step(100.5, 0.1) == []
    [event] = feed.step(101.1, 0.1)
    assert event.count == 2


def test_flood_shows_severe_first_and_reports_what_was_left_out():
    feed = LiveFeed(Config())
    for i in range(200):
        feed.observe(observation(ip=f"198.51.100.{i}"))
    feed.observe(observation(ip="203.0.113.1", severity=Severity.HIGH))
    events = feed.step(1.0, 0.1)
    assert events[0].severity == Severity.HIGH
    assert len(events) == feed.MAX_PER_STEP
    assert feed.state(1.0)["omitted"] == 201 - feed.MAX_PER_STEP - feed.MAX_PENDING


def test_unlocated_addresses():
    geo = GeoLookup(None)
    assert not geo.ready
    assert geo.lookup("192.168.1.1").internal
    outside = geo.lookup("198.51.100.7")
    assert not outside.internal and outside.country is None


def test_packed_database_is_unpacked(tmp_path):
    (tmp_path / "x.mmdb.gz").write_bytes(gzip.compress(b"data"))
    [path] = _databases(tmp_path)
    assert path.name == "x.mmdb" and path.read_bytes() == b"data"


def collect(run):
    found = []
    run(LanAnalyzer(found.append, ignore={"192.168.1.1"}))
    return [(o.kind, o.src_ip) for o in found]


def test_lan_scan_is_detected_but_normal_use_is_not():
    def scan(a):
        for port in range(15):
            a.tcp_syn("192.168.1.9", "192.168.1.20", port, 1.0)
    def normal(a):
        for i in range(100):
            a.tcp_syn("192.168.1.9", "192.168.1.20", 445, i)
            a.tcp_syn("192.168.1.9", "198.51.100.7", i, i)
    def slow(a):
        for port in range(40):
            a.tcp_syn("192.168.1.9", "192.168.1.20", port, port * 5.0)
    assert collect(scan) == [("LAN内スキャン", "192.168.1.9")]
    assert collect(normal) == []
    assert collect(slow) == []


def test_arp_sweep_ignores_the_router():
    def sweep(source):
        def run(a):
            for i in range(30):
                a.arp_request(source, f"192.168.1.{i + 100}", 1.0)
        return run
    assert collect(sweep("192.168.1.9")) == [("LAN内の機器探索", "192.168.1.9")]
    assert collect(sweep("192.168.1.1")) == []


def test_outside_connection_reaching_lan():
    assert collect(lambda a: a.tcp_syn("198.51.100.7", "192.168.1.20", 22, 1.0)) == [("外部からの着信", "198.51.100.7")]


def test_logs_travel_from_udp_to_the_page():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = Config(syslog_host="127.0.0.1", syslog_port=port,
                    routers={"127.0.0.1": "RTX1220"}, proxies={"127.0.0.2": "web"})

    def send(source, text):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((source, 0))
            s.sendto(text.encode(), ("127.0.0.1", port))

    async def main():
        async with TestClient(TestServer(create_app(LiveFeed(config), config.home))) as client:
            ws = await client.ws_connect("/ws", headers={"Origin": f"http://{client.host}:{client.port}"})
            assert (await ws.receive_json(timeout=2))["simulated"] is False
            await ws.send_json({"type": "scenario", "name": "ddos"})
            rejected = "<189>PP[01] Rejected at IN(1) filter: TCP 198.51.100.{}:5 > 203.0.113.10:23"
            send("127.0.0.3", rejected.format(99))  # 設定にない機器
            send("127.0.0.1", rejected.format(7))
            send("127.0.0.2", "nginx: " + json.dumps({"addr": "198.51.100.8", "uri": "/.env", "status": 404}))
            attacks, sources = {}, None
            while len(attacks) < 2 or sources is None:
                msg = await ws.receive_json(timeout=3)
                if msg["type"] == "attack":
                    attacks[msg["source"]["ip"]] = msg["target"]
                elif all(s.get("last") for s in msg["sources"] if "last" in s):
                    sources = msg["sources"]
            assert attacks == {"198.51.100.7": "router", "198.51.100.8": "proxy"}
    asyncio.run(main())


def test_example_config_is_valid():
    from pathlib import Path
    config = load(Path(__file__).parent.parent / "netmon.example.toml")
    assert config.routers == {"192.168.100.1": "RTX1220"} and config.lan_capture


@pytest.mark.parametrize("text", ["", "[syslog", '[syslog.routers]\n"x" = "y"', "[home]\nlat = 'a'",
                                  '[syslog.routers]\n"10.0.0.1"="a"\n[syslog.nginx]\n"10.0.0.1"="b"'])
def test_bad_config_gives_a_readable_error(tmp_path, text):
    path = tmp_path / "c.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ConfigError):
        load(path)
