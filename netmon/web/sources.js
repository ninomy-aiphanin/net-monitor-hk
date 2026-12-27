// イベントの受け取り口。本体はWebSocket、プレビューは録画データを使い、
// どちらも同じ形のメッセージを onMessage に渡す。

export function connectLive({ onMessage, onStatus }) {
  let socket, retry = 1000;
  const open = () => {
    socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
    socket.onopen = () => { retry = 1000; onStatus("on"); };
    socket.onmessage = (e) => onMessage(JSON.parse(e.data));
    socket.onclose = () => {
      onStatus("off");
      setTimeout(open, retry);
      retry = Math.min(retry * 2, 15000);
    };
  };
  open();
  return {
    setScenario(name) {
      if (socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: "scenario", name }));
    },
  };
}

export async function playRecording(url, { onMessage, onStatus }) {
  const frames = await (await fetch(url)).json();
  const states = frames.filter(([, m]) => m.type === "state");
  const span = (name) => {
    if (name === "auto") return [0, frames.at(-1)[0]];
    const own = states.filter(([, m]) => m.scenario === name).map(([t]) => t);
    return [own[0], own.at(-1)];
  };
  let mode = "auto", [from, to] = span(mode), at = from, i = 0, last = performance.now();
  const seek = (t) => { at = t; i = frames.findIndex(([ft]) => ft >= t); };

  onMessage({ type: "hello", home: { name: "東京", lat: 35.68, lon: 139.77 }, simulated: true });
  onStatus("on");
  setInterval(() => {
    const now = performance.now();
    at += Math.min(now - last, 1000) / 1000;
    last = now;
    for (; i < frames.length && frames[i][0] <= at; i++) {
      onMessage({ ...frames[i][1], ts: Date.now() / 1000, mode });
    }
    if (at >= to) seek(from);
  }, 50);
  return { setScenario(name) { mode = name; [from, to] = span(name); seek(from); } };
}
