"""画面の配信と、WebSocketによるイベントのリアルタイム送信。"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import WSMsgType, web

from .simulator import Simulator

WEB_DIR = Path(__file__).parent / "web"
TICK = 0.1
STATE_EVERY = 5  # 何ティックごとに脅威度を送るか

SIMULATOR = web.AppKey("simulator", Simulator)
CLIENTS = web.AppKey("clients", set)
HOME = web.AppKey("home", dict)
LOOP_TASK = web.AppKey("loop_task", asyncio.Task)


def create_app(simulator: Simulator, home: dict) -> web.Application:
    app = web.Application()
    app[SIMULATOR] = simulator
    app[CLIENTS] = set()
    app[HOME] = home
    app.router.add_get("/", _index)
    app.router.add_get("/ws", _websocket)
    app.router.add_static("/", WEB_DIR)
    app.on_startup.append(_start)
    app.on_cleanup.append(_stop)
    return app


async def _index(_: web.Request) -> web.FileResponse:
    return web.FileResponse(WEB_DIR / "index.html")


async def _websocket(request: web.Request) -> web.WebSocketResponse:
    # 別サイトのページから監視データを読まれないよう、同一オリジンだけを許可する。
    if urlsplit(request.headers.get("Origin", "")).netloc != request.host:
        raise web.HTTPForbidden(text="origin not allowed")
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=4096)
    await ws.prepare(request)
    simulator = request.app[SIMULATOR]
    await ws.send_json({"type": "hello", "home": request.app[HOME], "simulated": True})
    await ws.send_json(simulator.state(time.time()))
    request.app[CLIENTS].add(ws)
    try:
        async for msg in ws:
            if msg.type is WSMsgType.TEXT:
                _handle_command(simulator, msg.data)
    finally:
        request.app[CLIENTS].discard(ws)
    return ws


def _handle_command(simulator: Simulator, data: str) -> None:
    try:
        command = json.loads(data)
        if command["type"] == "scenario":
            simulator.set_mode(command["name"])
    except (ValueError, KeyError, TypeError):
        pass  # 形式の正しくない命令は無視する


async def _broadcast(clients: set, message: dict) -> None:
    text = json.dumps(message, ensure_ascii=False)

    async def send(ws: web.WebSocketResponse) -> None:
        try:
            await asyncio.wait_for(ws.send_str(text), 2)
        except (ConnectionError, asyncio.TimeoutError):
            clients.discard(ws)

    await asyncio.gather(*(send(ws) for ws in tuple(clients)))


async def _run(app: web.Application) -> None:
    simulator, clients = app[SIMULATOR], app[CLIENTS]
    tick, last = 0, time.monotonic()
    while True:
        await asyncio.sleep(TICK)
        current = time.monotonic()
        # PCのスリープ復帰などで間が空いても、攻撃を一度に大量発生させない。
        dt, last = min(current - last, 1.0), current
        for event in simulator.step(time.time(), dt):
            await _broadcast(clients, event.to_message())
        tick += 1
        if tick % STATE_EVERY == 0:
            await _broadcast(clients, simulator.state(time.time()))


async def _start(app: web.Application) -> None:
    app[LOOP_TASK] = asyncio.create_task(_run(app))


async def _stop(app: web.Application) -> None:
    app[LOOP_TASK].cancel()
    await asyncio.gather(app[LOOP_TASK], return_exceptions=True)
    for ws in tuple(app[CLIENTS]):
        await ws.close()
