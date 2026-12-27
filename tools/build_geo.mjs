// 地球儀用の海岸線・国境・陸地ドットを Natural Earth (パブリックドメイン) から生成する。
//   npm install --no-save world-atlas@2 topojson-client@3
//   node tools/build_geo.mjs node_modules > netmon/web/data/geo.json
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { createRequire } from "node:module";

const root = resolve(process.argv[2] ?? "node_modules");
const require = createRequire(pathToFileURL(root + "/x.js"));
const topojson = require(root + "/topojson-client/dist/topojson-client.js");
const topo = JSON.parse(readFileSync(root + "/world-atlas/countries-110m.json", "utf8"));
const countries = topo.objects.countries;
const round = (line) => line.map(([lon, lat]) => [+lon.toFixed(1), +lat.toFixed(1)]);

const coast = topojson.mesh(topo, countries, (a, b) => a === b).coordinates.map(round);
const borders = topojson.mesh(topo, countries, (a, b) => a !== b).coordinates.map(round);
const span = (ring, axis) => Math.max(...ring.map((p) => p[axis])) - Math.min(...ring.map((p) => p[axis]));
// 日付変更線をまたぐ小さな島は、世界を一周する帯と誤判定されるので除く。
const polygons = topojson.merge(topo, countries.geometries).coordinates
  .filter(([outer]) => span(outer, 0) < 180 || span(outer, 1) > 20);

const inRing = (x, y, ring) => {
  let hit = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i], [xj, yj] = ring[j];
    if (yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) hit = !hit;
  }
  return hit;
};
const onLand = (x, y) => polygons.some((p) => inRing(x, y, p[0]) && !p.slice(1).some((h) => inRing(x, y, h)));

// フィボナッチ球で均等に点を置き、陸地に乗る点だけを残す。
const TOTAL = 26000, dots = [];
for (let i = 0; i < TOTAL; i++) {
  const lat = (Math.asin(1 - (2 * (i + 0.5)) / TOTAL) * 180) / Math.PI;
  const lon = ((i * 137.50776405) % 360) - 180;
  if (onLand(lon, lat)) dots.push(+lon.toFixed(1), +lat.toFixed(1));
}
process.stdout.write(JSON.stringify({ coast, borders, dots }));
