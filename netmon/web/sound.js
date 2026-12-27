// 警告音。ブラウザの制約により、利用者がボタンを押すまで鳴らせない。
export class Sound {
  constructor() { this.enabled = false; this.last = 0; }
  toggle() {
    this.enabled = !this.enabled;
    if (this.enabled) { this.context ??= new AudioContext(); this.context.resume(); this.#tone(660, 0.12, 0.05); }
    return this.enabled;
  }
  hit(severity) {
    if (!this.enabled || severity < 3 || performance.now() - this.last < 220) return;
    this.last = performance.now();
    this.#tone(severity === 4 ? 150 : 420, 0.14, 0.05, 60);
  }
  alarm() {
    if (this.enabled) [0, 0.28, 0.56].forEach((t) => this.#tone(880, 0.2, 0.09, 520, t));
  }
  #tone(from, seconds, volume, to = from, delay = 0) {
    const { context: c } = this, at = c.currentTime + delay, o = c.createOscillator(), g = c.createGain();
    o.type = "triangle";
    o.frequency.setValueAtTime(from, at);
    o.frequency.exponentialRampToValueAtTime(to, at + seconds);
    g.gain.setValueAtTime(volume, at);
    g.gain.exponentialRampToValueAtTime(0.0001, at + seconds);
    o.connect(g).connect(c.destination);
    o.start(at);
    o.stop(at + seconds);
  }
}
