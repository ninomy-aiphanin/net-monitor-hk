import { connectLive, playRecording } from "./sources.js";
import { Feed, History, LEVELS, Topology, place, showDetail, showSources } from "./hud.js";
import { Sound } from "./sound.js";

const $ = (id) => document.getElementById(id);
const root = document.documentElement;
const cssColor = (name) => getComputedStyle(root).getPropertyValue(name).trim();
const THRESHOLDS = [0, 20, 45, 70, 88, 100];

let globe = null, home = null, level = 1, quiet = false, simulated = false;
let held = null; // 一時停止中に届いたイベント
let latestWorst = null, alertTimer;

const select = (event) => {
  showDetail(event);
  globe?.focus(event?.source);
  if (event) $("detail").scrollIntoView({ block: "nearest" });
};
const topology = new Topology($("topology"), { isQuiet: () => quiet });
const history = new History({ onSelect: select });
const feed = new Feed({ onSelect: select });
const sound = new Sound();

function onAttack(event, animate = true) {
  history.add(event);
  topology.add(event, animate);
  feed.add(event);
  if (!latestWorst || event.severity >= latestWorst.severity || event.ts - latestWorst.ts > 10) latestWorst = event;
  if (animate) { globe?.launch(event); sound.hit(event.severity); }
}

function onState(state) {
  $("score").textContent = state.score;
  $("level").textContent = LEVELS[state.level];
  root.dataset.level = state.level;
  root.style.setProperty("--score", state.score / 100);
  document.querySelectorAll(".gauge i").forEach((segment, i) => {
    const filled = (state.score - THRESHOLDS[i]) / (THRESHOLDS[i + 1] - THRESHOLDS[i]);
    segment.style.setProperty("--f", Math.min(1, Math.max(0, filled)));
  });
  showSources(state);
  globe?.setThreat(state.score, state.level, cssColor("--mood"));
  for (const b of document.querySelectorAll("[data-scenario]")) {
    b.setAttribute("aria-pressed", b.dataset.scenario === state.mode);
    b.classList.toggle("playing", b.dataset.scenario === state.scenario);
  }
  if (state.level > level && state.level >= 4) raiseAlert(state.level);
  if (state.level < 4) $("alert").hidden = true;
  level = state.level;
}

function raiseAlert(newLevel) {
  const box = $("alert"), e = latestWorst;
  if (!e) return;
  box.hidden = true;
  void box.offsetWidth; // 演出を最初から再生し直す
  box.className = newLevel === 5 ? "" : "high";
  box.children[0].textContent = `${LEVELS[newLevel]}  ${e.kind}を検知`;
  box.children[1].textContent = `標的 ${e.target_name}  攻撃元 ${place(e.source)} ほか`;
  box.hidden = false;
  if (newLevel === 5) sound.alarm();
  clearTimeout(alertTimer);
  alertTimer = setTimeout(() => { box.hidden = true; }, 7000);
}

function onMessage(message) {
  if (message.type === "hello") {
    ({ home, simulated } = message);
    document.querySelector(".scenarios").hidden = !simulated;
    if (message.credit) Object.assign($("credit"), { href: message.credit.url, textContent: message.credit.text, hidden: false });
    globe?.setHome(home);
    onStatus("on");
  } else if (held) held.push(message);
  else if (message.type === "attack") onAttack(message);
  else if (message.type === "state") onState(message);
}

function onStatus(status) {
  $("link").className = status;
  $("link-text").textContent = status === "off" ? "切断されました。再接続しています" : simulated ? "模擬データを表示中" : "監視中";
}

function setQuiet(value) {
  quiet = value;
  $("calm-fx").setAttribute("aria-pressed", quiet);
  document.body.classList.toggle("quiet", quiet);
  globe?.setQuiet(quiet);
}

$("pause").onclick = () => {
  const queue = held;
  held = held ? null : [];
  $("pause").setAttribute("aria-pressed", !!held);
  // 止めている間の攻撃も取りこぼさず、件数と一覧に反映する。
  for (const m of queue ?? []) m.type === "attack" ? onAttack(m, false) : onState(m);
};
$("sound").onclick = () => $("sound").setAttribute("aria-pressed", sound.toggle());
$("calm-fx").onclick = () => setQuiet(!quiet);
$("detail-close").onclick = () => select(null);
addEventListener("keydown", (e) => { if (e.key === "Escape") select(null); });

const handlers = { onMessage, onStatus };
const source = root.dataset.recording ? await playRecording(root.dataset.recording, handlers) : connectLive(handlers);
for (const b of document.querySelectorAll("[data-scenario]")) b.onclick = () => source.setScenario(b.dataset.scenario);
setInterval(() => { if (!held) history.draw(); }, 500);
history.draw();

try {
  const [{ Globe }, geo] = await Promise.all([import("./globe.js"), fetch("data/geo.json").then((r) => r.json())]);
  globe = new Globe($("globe"), $("labels"), {
    geo, colors: Object.fromEntries([1, 2, 3, 4].map((s) => [s, cssColor(`--s${s}`)])),
  });
  if (home) globe.setHome(home);
  setQuiet(matchMedia("(prefers-reduced-motion: reduce)").matches);
  globe.start();
  window.netmonGlobe = globe; // 開発者ツールからの確認用
} catch (error) {
  console.error(error);
  $("globe").append(Object.assign(document.createElement("p"), {
    className: "failed", textContent: "このブラウザでは3D表示(WebGL)を使えません。一覧と集計はそのまま利用できます。",
  }));
}
