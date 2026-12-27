// 3D地球儀と攻撃の軌跡。
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { EffectComposer } from "three/addons/postprocessing/EffectComposer.js";
import { RenderPass } from "three/addons/postprocessing/RenderPass.js";
import { UnrealBloomPass } from "three/addons/postprocessing/UnrealBloomPass.js";
import { OutputPass } from "three/addons/postprocessing/OutputPass.js";

const MAX_ARCS = 140, SHOCKS = 4, RAD = Math.PI / 180;
const ARC = { // 危険度ごとの軌跡: 太さ、飛ぶ秒数、尾の長さ、明るさ
  1: { radius: 0.0016, travel: 1.9, tail: 0.3, gain: 0.7 },
  2: { radius: 0.0030, travel: 1.7, tail: 0.45, gain: 1.1 },
  3: { radius: 0.0048, travel: 1.5, tail: 0.6, gain: 1.4 },
  4: { radius: 0.0068, travel: 1.2, tail: 0.85, gain: 1.8 },
};

const toVector = (lat, lon, r = 1) => new THREE.Vector3(
  Math.cos(lat * RAD) * Math.sin(lon * RAD), Math.sin(lat * RAD), Math.cos(lat * RAD) * Math.cos(lon * RAD),
).multiplyScalar(r);

class ArcCurve extends THREE.Curve {
  constructor(a, b) {
    super();
    this.a = a; this.b = b;
    this.angle = Math.max(a.angleTo(b), 0.001);
    this.height = 0.05 + 0.4 * (this.angle / Math.PI);
  }
  getPoint(t, out = new THREE.Vector3()) { // 大圏コースに沿って、中ほどを高く持ち上げる
    const s = Math.sin(this.angle);
    return out.copy(this.a).multiplyScalar(Math.sin((1 - t) * this.angle) / s)
      .addScaledVector(this.b, Math.sin(t * this.angle) / s)
      .multiplyScalar(1.002 + this.height * Math.sin(Math.PI * t));
  }
}

const SHOCK_GLSL = `
  uniform float uShock[${SHOCKS}]; uniform vec3 uHome;
  float shock(vec3 n){
    float a = acos(clamp(dot(n, uHome), -1., 1.)), w = 0.;
    for(int i=0;i<${SHOCKS};i++){ float s = uShock[i];
      if(s >= 0.) w += exp(-pow((a - s*1.5)*9., 2.)) * max(0., 1. - s/2.); }
    return min(w, 1.5);
  }`;

export class Globe {
  constructor(container, labelLayer, { geo, colors }) {
    this.container = container;
    this.labelLayer = labelLayer;
    this.colors = Object.fromEntries(Object.entries(colors).map(([k, c]) => [k, new THREE.Color(c)]));
    this.arcs = [];
    this.rings = [];
    this.labels = [];
    this.quiet = false;
    this.focusLon = null;
    this.shake = 0;
    this.time = 0;
    this.threat = 0;
    this.mood = new THREE.Color(colors[1]);
    this.moodGoal = this.mood.clone();
    this.uniforms = {
      uMood: { value: this.mood },
      uShock: { value: new Array(SHOCKS).fill(-1) },
      uHome: { value: new THREE.Vector3(0, 0, 1) },
      uTime: { value: 0 },
      uDotSize: { value: 1 },
    };

    this.renderer = new THREE.WebGLRenderer({ antialias: false, powerPreference: "high-performance" });
    this.renderer.setClearColor(0x000000);
    this.ratio = Math.min(devicePixelRatio, 2);
    container.append(this.renderer.domElement);
    this.scene = new THREE.Scene();
    this.camera = new THREE.PerspectiveCamera(38, 1, 0.1, 60);
    this.camera.position.set(0, 0, 4);
    this.tilt = new THREE.Group();
    this.earth = new THREE.Group();
    this.tilt.add(this.earth);
    this.scene.add(this.tilt);

    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    Object.assign(this.controls, { enableDamping: true, enablePan: false, rotateSpeed: 0.5 });

    this.#buildEarth(geo);
    this.#buildStars();
    const target = new THREE.WebGLRenderTarget(1, 1, { type: THREE.HalfFloatType, samples: 4 });
    this.composer = new EffectComposer(this.renderer, target);
    this.composer.addPass(new RenderPass(this.scene, this.camera));
    this.bloom = new UnrealBloomPass(new THREE.Vector2(1, 1), 0.6, 0.55, 0.22);
    this.composer.addPass(this.bloom);
    this.composer.addPass(new OutputPass());

    this.ringGeometry = new THREE.RingGeometry(0.86, 1, 64);
    this.beamGeometry = new THREE.CylinderGeometry(0.004, 0.004, 1, 6, 1, true).translate(0, 0.5, 0);
    this.resizer = new ResizeObserver(() => this.#resize());
    this.resizer.observe(container);
    this.#resize();
  }

  start() {
    let last = performance.now(), slow = 0;
    const loop = (now) => {
      const gap = (now - last) / 1000;
      last = now;
      this.update(Math.min(gap, 0.1));
      this.render();
      // 描画が重いPCでは、解像度と発光処理を自動で落とす。
      slow = gap > 0.045 && gap < 1 ? slow + gap : Math.max(0, slow - gap);
      if (slow > 3 && !this.light) { this.light = true; this.ratio = 1; this.#resize(); }
      requestAnimationFrame(loop);
    };
    requestAnimationFrame(loop);
  }

  setHome({ name, lat, lon }) {
    this.home = toVector(lat, lon);
    this.homeLon = lon;
    this.uniforms.uHome.value.copy(this.home);
    this.tilt.rotation.x = lat * RAD * 0.55;
    this.homeMark?.removeFromParent();
    this.homeMark = this.#flat(this.ringGeometry, new THREE.Color("#e3f2f4"), this.home, 1.004);
    this.homeMark.scale.setScalar(0.022);
    this.homeLabel?.element.remove();
    this.homeLabel = this.#label([`監視拠点 ${name}`], this.home, "home");
  }

  setThreat(score, level, color) {
    this.threat = score / 100;
    this.level = level;
    this.moodGoal.set(color);
  }

  setQuiet(quiet) { this.quiet = quiet; }

  focus(source) { this.focusLon = source?.lon ?? null; }

  launch(event) {
    const { source, severity } = event;
    if (!this.home || source.lat == null || document.hidden) return;
    if (this.quiet && severity < 3 && this.arcs.length > 20) return;
    if (this.arcs.length >= MAX_ARCS) this.#removeArc(0);
    const spec = ARC[severity], color = this.colors[severity];
    const from = toVector(source.lat, source.lon);
    const geometry = new THREE.TubeGeometry(new ArcCurve(from, this.home), 56, spec.radius, 5);
    const material = new THREE.ShaderMaterial({
      // 同じ経路に攻撃が重なっても白飛びしないよう、加算せず明るい方を残す。
      transparent: true, depthWrite: false, blending: THREE.CustomBlending,
      blendEquation: THREE.MaxEquation, blendSrc: THREE.OneFactor, blendDst: THREE.OneFactor,
      uniforms: { uHead: { value: 0 }, uTail: { value: spec.tail }, uGain: { value: spec.gain }, uFade: { value: 1 }, uColor: { value: color } },
      vertexShader: "varying float vT; void main(){ vT=uv.x; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); }",
      fragmentShader: `varying float vT; uniform float uHead,uTail,uGain,uFade; uniform vec3 uColor;
        void main(){ float d=uHead-vT; if(d<0.) discard;
          float trail=pow(max(0.,1.-d/uTail),1.6), head=exp(-d*70.);
          vec3 c=uColor*(trail*uGain+.22)+vec3(1.)*head*uGain;
          gl_FragColor=vec4(c*uFade,1.); }`,
    });
    const mesh = new THREE.Mesh(geometry, material);
    this.earth.add(mesh);
    this.arcs.push({ mesh, age: 0, spec, event, from, landed: false });
    this.#ring(from, color, 0.018 + severity * 0.008, 0.9);
    if (severity >= 3) {
      this.#beam(from, color, severity);
      this.#sourceLabel(event, from);
    }
  }

  update(dt) {
    this.time += dt;
    this.uniforms.uTime.value = this.time;
    this.mood.lerp(this.moodGoal, 1 - Math.exp(-dt * 2));

    for (let i = this.arcs.length - 1; i >= 0; i--) {
      const arc = this.arcs[i];
      arc.age += dt;
      const p = arc.age / arc.spec.travel, u = arc.mesh.material.uniforms;
      u.uHead.value = p;
      if (p >= 1 && !arc.landed) { arc.landed = true; this.#impact(arc.event); }
      if (p > 1) u.uFade.value = Math.max(0, 1 - (p - 1) / 1.2);
      if (p >= 2.2) this.#removeArc(i);
    }
    for (let i = this.rings.length - 1; i >= 0; i--) {
      const r = this.rings[i];
      r.age += dt;
      const p = r.age / r.life;
      if (p >= 1) { r.mesh.removeFromParent(); r.mesh.material.dispose(); this.rings.splice(i, 1); continue; }
      if (!r.beam) r.mesh.scale.setScalar(r.size * (0.15 + 0.85 * Math.sqrt(p)));
      r.mesh.material.opacity = (1 - p) * r.alpha;
    }
    const shocks = this.uniforms.uShock.value;
    for (let i = 0; i < SHOCKS; i++) if (shocks[i] >= 0) shocks[i] = shocks[i] > 2 ? -1 : shocks[i] + dt;

    // 拠点を中心にゆっくり往復し、選んだ攻撃元があればそちらを向く。
    if (this.homeLon != null) {
      let goal = this.homeLon + 36 * Math.sin(this.time * 0.09);
      if (this.focusLon != null) {
        const diff = ((this.focusLon - this.homeLon + 540) % 360) - 180;
        goal = this.homeLon + diff * 0.62;
      }
      const target = -goal * RAD;
      this.spin = this.spin == null ? target : this.spin + (target - this.spin) * (1 - Math.exp(-dt * 1.6));
      this.earth.rotation.y = this.spin;
    }
    this.shake = this.quiet ? 0 : this.shake * Math.exp(-dt * 5);
    this.tilt.position.set(Math.sin(this.time * 61) * this.shake, Math.cos(this.time * 47) * this.shake, 0);
    this.bloom.strength = this.quiet ? 0.35 : 0.4 + this.threat * 0.12;
    this.controls.update();
  }

  render() {
    if (this.light) this.renderer.render(this.scene, this.camera);
    else this.composer.render();
    this.#placeLabels();
  }

  #impact({ severity }) {
    const color = this.colors[severity];
    this.#ring(this.home, color, 0.04 + severity * 0.035, 0.7 + severity * 0.15);
    if (severity < 4 || this.quiet) return;
    this.shake = Math.min(this.shake + 0.006, 0.016);
    // 衝撃波は間隔を空けて出し、画面が点滅し続けないようにする。
    if (this.time - (this.lastShock ?? -9) > 0.7) {
      const shocks = this.uniforms.uShock.value, free = shocks.findIndex((s) => s < 0);
      if (free >= 0) { shocks[free] = 0; this.lastShock = this.time; }
    }
  }

  #flat(geometry, color, normal, r) {
    const mesh = new THREE.Mesh(geometry, new THREE.MeshBasicMaterial({
      color, transparent: true, side: THREE.DoubleSide, depthWrite: false, blending: THREE.AdditiveBlending,
    }));
    mesh.position.copy(normal).multiplyScalar(r);
    mesh.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), normal);
    this.earth.add(mesh);
    return mesh;
  }

  #ring(normal, color, size, life) {
    if (this.rings.length > 160) return;
    const mesh = this.#flat(this.ringGeometry, color, normal, 1.005);
    mesh.scale.setScalar(size * 0.15);
    this.rings.push({ mesh, size, life, alpha: 1, age: 0 });
  }

  #beam(normal, color, severity) {
    const mesh = this.#flat(this.beamGeometry, color, normal, 1);
    mesh.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), normal);
    mesh.scale.set(1, severity === 4 ? 0.26 : 0.13, 1);
    this.rings.push({ mesh, beam: true, life: 1.8, alpha: 0.8, age: 0 });
  }

  #removeArc(i) {
    const [{ mesh }] = this.arcs.splice(i, 1);
    mesh.removeFromParent();
    mesh.geometry.dispose();
    mesh.material.dispose();
  }

  #label(lines, normal, className, color) {
    const element = document.createElement("div");
    element.className = className;
    element.style.opacity = 0; // 位置が決まるまで隠す
    if (color) element.style.setProperty("--c", color);
    for (const line of lines) element.append(Object.assign(document.createElement("span"), { textContent: line, style: "display:block" }));
    this.labelLayer.append(element);
    return { element, normal };
  }

  #sourceLabel({ source, severity, kind }, normal) {
    const known = this.labels.find((l) => l.ip === source.ip);
    if (known) { known.until = this.time + 5; return; }
    if (this.labels.length >= 4) return;
    const label = this.#label([[source.country, source.city].filter(Boolean).join(" ") || "場所不明", source.ip], normal, "", `var(--s${severity})`);
    this.labels.push({ ...label, ip: source.ip, until: this.time + 5 });
  }

  #placeLabels() {
    this.labels = this.labels.filter((l) => l.until > this.time || void l.element.remove());
    const w = this.container.clientWidth, h = this.container.clientHeight, placed = [];
    const world = new THREE.Vector3(), normal = new THREE.Vector3(), view = new THREE.Vector3();
    for (const label of [this.homeLabel, ...this.labels]) {
      if (!label) continue;
      world.copy(label.normal).applyMatrix4(this.earth.matrixWorld);
      normal.copy(world).normalize();
      view.copy(this.camera.position).sub(world).normalize();
      const facing = normal.dot(view) > 0.12;
      world.project(this.camera);
      label.w ??= label.element.offsetWidth;
      label.h ??= label.element.offsetHeight;
      const x = (world.x * 0.5 + 0.5) * w, y = (0.5 - world.y * 0.5) * h;
      const left = x > w / 2 || label === this.homeLabel ? x + 14 : x - label.w - 14, top = y - label.h / 2;
      const box = [left, top, left + label.w, top + label.h];
      const clash = placed.some((b) => box[0] < b[2] && box[2] > b[0] && box[1] < b[3] && box[3] > b[1]);
      const inside = left > this.inset.left && box[2] < w - this.inset.right && top > 0 && box[3] < h - this.inset.bottom;
      const show = facing && inside && !clash;
      label.element.style.opacity = show ? 1 : 0;
      label.element.style.transform = `translate(${left.toFixed(1)}px,${top.toFixed(1)}px)`;
      if (show) placed.push(box);
    }
  }

  #buildEarth(geo) {
    const { uMood, uShock, uHome, uDotSize } = this.uniforms;
    this.earth.add(new THREE.Mesh(new THREE.SphereGeometry(0.997, 96, 64), new THREE.ShaderMaterial({
      uniforms: { uMood, uShock, uHome },
      vertexShader: `varying vec3 vN,vV,vP; void main(){ vP=normalize(position); vN=normalize(normalMatrix*normal);
        vec4 p=modelViewMatrix*vec4(position,1.); vV=normalize(-p.xyz); gl_Position=projectionMatrix*p; }`,
      fragmentShader: `varying vec3 vN,vV,vP; uniform vec3 uMood; ${SHOCK_GLSL}
        void main(){ float rim=pow(1.-max(dot(vN,vV),0.),3.2);
          gl_FragColor=vec4(vec3(.004,.014,.019)+uMood*(rim*.45+shock(vP)*.1),1.); }`,
    })));

    const n = geo.dots.length / 2, dots = new Float32Array(n * 3);
    for (let i = 0; i < n; i++) toVector(geo.dots[i * 2 + 1], geo.dots[i * 2]).toArray(dots, i * 3);
    const dotGeometry = new THREE.BufferGeometry().setAttribute("position", new THREE.BufferAttribute(dots, 3));
    this.earth.add(new THREE.Points(dotGeometry, new THREE.ShaderMaterial({
      transparent: true, depthWrite: false, uniforms: { uMood, uShock, uHome, uDotSize },
      vertexShader: `uniform float uDotSize; varying float vS,vF; ${SHOCK_GLSL}
        void main(){ vS=shock(position); vec4 p=modelViewMatrix*vec4(position*(1.+vS*.035),1.);
          vF=max(dot(normalize(normalMatrix*position),normalize(-p.xyz)),0.);
          gl_Position=projectionMatrix*p; gl_PointSize=uDotSize*(1.+vS*1.2)/-p.z; }`,
      fragmentShader: `uniform vec3 uMood; varying float vS,vF;
        void main(){ vec2 q=gl_PointCoord-.5; if(dot(q,q)>.25) discard;
          gl_FragColor=vec4(uMood*(.42+vS*1.8)+vec3(vS*.4),.25+.75*vF); }`,
    })));

    const lines = (groups, opacity) => {
      const points = [];
      for (const g of groups) for (let i = 1; i < g.length; i++) {
        points.push(toVector(g[i - 1][1], g[i - 1][0], 1.001), toVector(g[i][1], g[i][0], 1.001));
      }
      const material = new THREE.ShaderMaterial({
        transparent: true, depthWrite: false, blending: THREE.AdditiveBlending,
        uniforms: { uMood, uOpacity: { value: opacity } },
        vertexShader: "void main(){ gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); }",
        fragmentShader: "uniform vec3 uMood; uniform float uOpacity; void main(){ gl_FragColor=vec4(uMood*uOpacity,1.); }",
      });
      this.earth.add(new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(points), material));
    };
    lines(geo.coast, 0.95);
    lines(geo.borders, 0.2);
    const grid = [];
    for (let lon = -180; lon < 180; lon += 30) grid.push(Array.from({ length: 41 }, (_, i) => [lon, -80 + i * 4]));
    for (let lat = -60; lat <= 60; lat += 30) grid.push(Array.from({ length: 91 }, (_, i) => [-180 + i * 4, lat]));
    lines(grid, 0.09);

    this.tilt.add(new THREE.Mesh(new THREE.SphereGeometry(1.22, 64, 48), new THREE.ShaderMaterial({
      side: THREE.BackSide, transparent: true, depthWrite: false, blending: THREE.AdditiveBlending, uniforms: { uMood },
      vertexShader: "varying vec3 vN,vV; void main(){ vN=normalize(normalMatrix*normal); vec4 p=modelViewMatrix*vec4(position,1.); vV=normalize(-p.xyz); gl_Position=projectionMatrix*p; }",
      fragmentShader: "varying vec3 vN,vV; uniform vec3 uMood; void main(){ float g=pow(max(dot(-vN,vV),0.),4.5); gl_FragColor=vec4(uMood*g*1.1,1.); }",
    })));
  }

  #buildStars() {
    const points = Array.from({ length: 900 }, () => new THREE.Vector3().randomDirection().multiplyScalar(18 + Math.random() * 12));
    this.scene.add(new THREE.Points(new THREE.BufferGeometry().setFromPoints(points),
      new THREE.PointsMaterial({ color: "#5f8490", size: 1.4, sizeAttenuation: false, transparent: true, opacity: 0.7 })));
  }

  #resize() {
    const w = this.container.clientWidth, h = this.container.clientHeight;
    if (!w || !h) return;
    // 広い画面では左右と下にパネルが重なるので、空いた領域の中央に地球を置く。
    const wide = matchMedia("(min-width:1100px)").matches;
    this.inset = wide ? { left: 330, right: 330, bottom: 160 } : { left: 0, right: 0, bottom: 0 };
    const freeW = w - this.inset.left - this.inset.right, freeH = h - this.inset.bottom;
    const fit = Math.min(freeW / (wide ? 2.25 : 2.5), freeH / 2.45); // 地球の半径をこのピクセル数に収める
    const distance = h / 2 / Math.tan((this.camera.fov / 2) * RAD) / fit;
    this.camera.position.setLength(distance);
    Object.assign(this.controls, { minDistance: distance * 0.55, maxDistance: distance * 1.5, enabled: wide });
    this.renderer.domElement.style.touchAction = wide ? "none" : "auto";
    this.camera.aspect = w / h;
    this.camera.setViewOffset(w, h, 0, this.inset.bottom / 2, w, h);
    this.uniforms.uDotSize.value = fit * 0.0115 * this.ratio * distance;
    for (const target of [this.renderer, this.composer]) { target.setPixelRatio(this.ratio); target.setSize(w, h); }
  }
}
