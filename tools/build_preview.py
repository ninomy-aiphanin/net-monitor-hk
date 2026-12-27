"""サーバーなしで見られるプレビュー一式を作る。

    python tools/build_preview.py build/preview

模擬データを一周分録画して同梱する。画面のコードは本体と同じものを使う。
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from netmon.server import STATE_EVERY, TICK, WEB_DIR  # noqa: E402
from netmon.simulator import AUTO_SEQUENCE, Simulator  # noqa: E402


def record(seed: int = 7) -> list[list]:
    simulator, frames = Simulator(seed), []
    for i in range(round(sum(s for _, s in AUTO_SEQUENCE) / TICK) - 1):
        t = round(i * TICK, 1)
        frames += [[t, e.to_message()] for e in simulator.step(t, TICK)]
        if i % STATE_EVERY == 0:
            frames.append([t, simulator.state(t)])
    return frames


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "build/preview")
    shutil.copytree(WEB_DIR, out, dirs_exist_ok=True)
    lines = ",\n".join(json.dumps(f, ensure_ascii=False, separators=(",", ":")) for f in record())
    (out / "data/recording.json").write_text(f"[{lines}]", encoding="utf-8")
    index = out / "index.html"
    html = index.read_text(encoding="utf-8")
    index.write_text(html.replace("<html ", '<html data-recording="data/recording.json" ', 1), encoding="utf-8")
    print(out)


if __name__ == "__main__":
    main()
