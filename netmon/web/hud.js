// 地球儀の周りの表示: 構成図、件数の推移、一覧、詳細。
export const SEVERITY = { 1: "低", 2: "中", 3: "高", 4: "重大" };
export const LEVELS = { 1: "平常", 2: "注意", 3: "警戒", 4: "危険", 5: "緊急" };
const SENSOR = { syslog: "ルーターのsyslog", "proxy-log": "Proxyのアクセスログ", pcap: "LANのパケット取得" };
const $ = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("ja-JP");
const WINDOW = 120, BIN = 2;

const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
};
const svg = (tag, attributes, text) => {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attributes)) node.setAttribute(k, v);
  if (text != null) node.textContent = text;
  return node;
};
const country = (s) => (s.internal ? "LAN内" : s.country ?? "場所不明");
const result = (e) => (e.blocked == null ? "検知" : e.blocked ? "遮断" : "通過");
export const place = (s) => (s.internal ? "LAN内の機器" : s.country ? [s.country, s.city].filter(Boolean).join(" ") : "場所不明");

// ---- 構成図: どこが狙われ、どこで止まったか ----
const NODES = {
  net: { x: 44, y: 89, w: 84, label: "外部" },
  router: { x: 140, y: 89, w: 78, label: "ルーター" },
  proxy: { x: 262, y: 38, w: 108, label: "リバースProxy" },
  lan: { x: 262, y: 140, w: 108, label: "LAN内の機器" },
};
export class Topology {
  constructor(root, { isQuiet }) {
    this.root = root;
    this.isQuiet = isQuiet;
    this.counts = { router: [0, 0], proxy: [0, 0], lan: [0, 0] };
    for (const [a, b] of [["net", "router"], ["router", "proxy"], ["router", "lan"]]) {
      root.append(svg("path", { class: "wire", d: `M${NODES[a].x} ${NODES[a].y}L${NODES[b].x} ${NODES[b].y}` }));
    }
    this.pulses = svg("g", {});
    root.append(this.pulses);
    this.groups = {};
    for (const [key, n] of Object.entries(NODES)) {
      const g = svg("g", {});
      g.append(svg("rect", { x: n.x - n.w / 2, y: n.y - 24, width: n.w, height: 48 }));
      if (key === "net") g.append(svg("text", { x: n.x, y: n.y + 5 }, n.label));
      else {
        n.sub = svg("text", { x: n.x, y: n.y + 15, class: "sub" }, "0 / 0");
        g.append(svg("text", { x: n.x, y: n.y - 4 }, n.label), n.sub);
      }
      root.append(g);
      this.groups[key] = g;
    }
    root.append(svg("text", { x: 92, y: 172, class: "sub" }, "突破・検知 / 全件"));
  }
  add(event, animate) {
    const count = this.counts[event.target];
    if (!event.blocked) count[0]++;
    count[1]++;
    NODES[event.target].sub.textContent = count.map((n) => number.format(n)).join(" / ");
    if (animate) this.#pulse(event);
  }
  #pulse({ source, target, severity, blocked }) {
    const route = !source.internal && target !== "lan" ? ["net", "router", "proxy"].slice(0, target === "router" ? 2 : 3) : ["lan"];
    if (!this.isQuiet() && route.length > 1 && this.pulses.childElementCount < 24) {
      const dot = svg("circle", { r: 2 + severity, fill: `var(--s${severity})` });
      this.pulses.append(dot);
      const animation = dot.animate(route.map((k) => ({ transform: `translate(${NODES[k].x}px,${NODES[k].y}px)` })),
        { duration: 320 * (route.length - 1), easing: "linear" });
      animation.onfinish = () => dot.remove();
    }
    if (blocked) return;
    // 遮断できなかった攻撃だけ、狙われた機器を光らせる。
    const g = this.groups[target];
    g.style.setProperty("--c", `var(--s${severity})`);
    g.classList.add("hit");
    clearTimeout(g.timer);
    g.timer = setTimeout(() => g.classList.remove("hit"), 700);
  }
}

// ---- 直近2分の集計: 推移グラフと攻撃元の上位 ----
export class History {
  constructor({ onSelect }) {
    this.events = [];
    this.onSelect = onSelect;
    $("legend").replaceChildren(...Object.entries(SEVERITY).map(([k, name]) => {
      const item = el("span", "", name);
      item.style.setProperty("--c", `var(--s${k})`);
      return item;
    }));
    const bars = $("bars");
    bars.addEventListener("pointermove", (e) => {
      const box = bars.getBoundingClientRect();
      this.hover = Math.min(WINDOW / BIN - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * (WINDOW / BIN))));
      this.#tip();
    });
    bars.addEventListener("pointerleave", () => { this.hover = null; $("tip").hidden = true; });
  }
  add(event) { this.events.push(event); }
  draw(now = Date.now() / 1000) {
    const end = (Math.floor(now / BIN) + 1) * BIN, start = end - WINDOW;
    const first = this.events.findIndex((e) => e.ts >= start);
    this.events = first < 0 ? [] : this.events.slice(first);
    this.bins = Array.from({ length: WINDOW / BIN }, () => [0, 0, 0, 0]);
    for (const e of this.events) {
      const bin = this.bins[Math.min(WINDOW / BIN - 1, Math.floor((e.ts - start) / BIN))];
      bin[e.severity - 1]++;
    }
    this.#drawBars();
    this.#drawTop();
    if (this.hover != null) this.#tip();
  }
  #drawBars() {
    const root = $("bars"), w = root.clientWidth, h = root.clientHeight;
    if (!w) return;
    const peak = Math.max(8, ...this.bins.map((b) => b.reduce((a, n) => a + n, 0)));
    const base = h - 18, step = w / this.bins.length, nodes = [];
    nodes.push(svg("line", { x1: 0, x2: w, y1: base + 0.5, y2: base + 0.5, stroke: "var(--line)" }));
    this.bins.forEach((bin, i) => {
      let y = base;
      bin.forEach((n, s) => {
        if (!n) return;
        const height = (n / peak) * (base - 16);
        y -= height;
        nodes.push(svg("rect", { x: i * step + 1, y, width: Math.max(1, step - 2), height: Math.max(1, height - 1), fill: `var(--s${s + 1})` }));
      });
    });
    nodes.push(svg("text", { x: 0, y: h - 2 }, "2分前"), svg("text", { x: w / 2, y: h - 2, "text-anchor": "middle" }, "1分前"),
      svg("text", { x: w, y: h - 2, "text-anchor": "end" }, "現在"), svg("text", { x: 0, y: 11 }, `最大 ${peak}件`));
    root.replaceChildren(...nodes);
  }
  #drawTop() {
    const bySource = new Map();
    for (const e of this.events) {
      const entry = bySource.get(e.source.ip) ?? { n: 0, worst: e };
      entry.n++;
      if (e.severity >= entry.worst.severity) entry.worst = e;
      bySource.set(e.source.ip, entry);
    }
    const rows = [...bySource.values()].sort((a, b) => b.n - a.n).slice(0, 5);
    // 件数の更新で並び替わっても押せるよう、行の要素は使い回す。
    const list = $("top");
    while (list.children.length < rows.length) {
      const li = el("li"), button = el("button");
      button.append(el("span"), el("b"), el("i"));
      button.onclick = () => this.onSelect(li.event);
      li.append(button);
      list.append(li);
    }
    while (list.children.length > rows.length) list.lastChild.remove();
    rows.forEach(({ n, worst }, i) => {
      const li = list.children[i], [name, count, bar] = li.firstChild.children;
      li.event = worst;
      name.textContent = `${worst.source.ip}  ${country(worst.source)}`;
      count.textContent = number.format(n);
      bar.style.cssText = `width:${(n / rows[0].n) * 100}%;--c:var(--s${worst.severity})`;
    });
  }
  #tip() {
    const bin = this.bins?.[this.hover], tip = $("tip");
    if (!bin) return;
    const ago = WINDOW - (this.hover + 1) * BIN;
    tip.textContent = `${ago ? `${ago}秒前` : "現在"}  ` + bin.map((n, i) => `${SEVERITY[i + 1]} ${n}`).join("  ");
    tip.style.left = `${Math.min(85, Math.max(15, ((this.hover + 0.5) / this.bins.length) * 100))}%`;
    tip.hidden = false;
  }
}

// ---- 攻撃の一覧と詳細 ----
export class Feed {
  constructor({ onSelect }) { this.onSelect = onSelect; }
  add(event) {
    const { severity, kind, source, target_name } = event;
    const li = el("li"), button = el("button", "new");
    button.style.setProperty("--c", `var(--s${severity})`);
    button.append(
      el("span", "sev", SEVERITY[severity]), el("span", "what", kind),
      el("span", `how${event.blocked ? "" : " open"}`, result(event)),
      el("span", "from", `${source.ip}  ${country(source)}`), el("span", "to", target_name),
    );
    button.onclick = () => this.onSelect(event);
    li.append(button);
    $("feed").prepend(li);
    while ($("feed").children.length > 14) $("feed").lastChild.remove();
  }
}

export function showDetail(event) {
  $("detail").hidden = !event;
  if (!event) return;
  const { source: s } = event;
  $("detail-ip").textContent = s.ip;
  const rows = [
    ["場所", place(s) + (s.country ? "(推定)" : "")],
    ...(s.asn ? [["所属ネットワーク", `${s.org ?? "名称不明"} (${s.asn})`]] : []),
    ["攻撃の種類", event.kind],
    ["危険度", SEVERITY[event.severity]],
    ["標的", event.target_name + (event.port ? ` ポート${event.port}` : "")],
    ["回数", `${number.format(event.count)}回`],
    ["結果", event.blocked == null ? "検知(遮断の有無は不明)" : result(event)],
    ["検知元", SENSOR[event.sensor]],
    ["時刻", new Date(event.ts * 1000).toLocaleTimeString("ja-JP")],
  ];
  $("detail-list").replaceChildren(...rows.flatMap(([k, v]) => [el("dt", "", k), el("dd", "", v)]));
}

// ---- 実際の監視での受信状況 ----
const ago = (seconds) => (seconds < 60 ? `${Math.max(0, Math.round(seconds))}秒前` : seconds < 3600 ? `${Math.floor(seconds / 60)}分前` : `${Math.floor(seconds / 3600)}時間前`);
export function showSources({ sources, omitted, ts }) {
  $("sources").hidden = !sources;
  if (!sources) return;
  $("sources").replaceChildren(...sources.map((s) => {
    const ok = s.ready ?? (s.last != null && !s.error);
    const text = s.error ? "取得できません" : s.ready != null ? (s.ready ? "使用中" : "データなし") : s.last == null ? "未受信" : `受信 ${ago(ts - s.last)}`;
    const item = el("li", ok ? "ok" : "", `${s.name}  ${text}`);
    if (s.error) item.title = s.error;
    return item;
  }));
  $("omitted").hidden = !omitted;
  $("omitted").textContent = `攻撃が多いため、危険度の低い${number.format(omitted)}件の表示を省きました`;
}
