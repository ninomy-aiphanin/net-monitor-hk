import asyncio

from aiohttp import WSServerHandshakeError
from aiohttp.test_utils import TestClient, TestServer

from netmon.server import create_app
from netmon.simulator import Simulator

HOME = {"name": "東京", "lat": 35.68, "lon": 139.77}


def with_client(check):
    async def main():
        async with TestClient(TestServer(create_app(Simulator(1), HOME))) as client:
            await check(client, f"http://{client.host}:{client.port}")
    asyncio.run(main())


def test_page_is_served():
    async def check(client, _):
        for path in ("/", "/app.js", "/data/geo.json", "/vendor/three/three.module.js"):
            assert (await client.get(path)).status == 200, path
    with_client(check)


def test_events_are_streamed_and_scenario_can_be_changed():
    async def check(client, origin):
        ws = await client.ws_connect("/ws", headers={"Origin": origin})
        hello = await ws.receive_json(timeout=2)
        assert hello["home"] == HOME and hello["simulated"]
        await ws.send_str("not json")
        await ws.send_json({"type": "scenario", "name": "nope"})
        await ws.send_json({"type": "scenario", "name": "ddos"})
        seen_attack = seen_state = False
        for _ in range(60):
            msg = await ws.receive_json(timeout=2)
            seen_attack |= msg["type"] == "attack" and msg["severity"] == 4
            seen_state |= msg["type"] == "state" and msg["scenario"] == "ddos"
            if seen_attack and seen_state:
                return
        raise AssertionError("攻撃または状態が届かない")
    with_client(check)


def test_other_origins_are_refused():
    async def check(client, _):
        for headers in ({"Origin": "https://example.com"}, {},
                        {"Origin": "http://evil.example:80", "Host": "evil.example:80"}):
            try:
                await client.ws_connect("/ws", headers=headers)
            except WSServerHandshakeError as error:
                assert error.status == 403
            else:
                raise AssertionError("別オリジンの接続が通った")
    with_client(check)
