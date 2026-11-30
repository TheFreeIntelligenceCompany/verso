// The Free Intelligence Company — procedural drawing helpers. See SPEC.md.
// Everything is drawn from a rule and a seed, so every graphic can be reproduced.

const SQRT2 = Math.SQRT2;
const C = { paper: '#F5F2EB', ink: '#141414', graphite: '#6E6A63', rule: '#D8D2C4', proof: '#E2401C' };

// mulberry32: small seeded PRNG, so the same seed always draws the same picture.
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const NS = 'http://www.w3.org/2000/svg';
function el(tag, attrs = {}, parent) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}

// Fork a √2 leaf: halving it across its long side gives two leaves of the same shape.
function forkLeaf(c) {
  if (c.h >= c.w) {
    const h = c.h / 2;
    return [{ x: c.x, y: c.y, w: c.w, h, d: c.d + 1 }, { x: c.x, y: c.y + h, w: c.w, h, d: c.d + 1 }];
  }
  const w = c.w / 2;
  return [{ x: c.x, y: c.y, w, h: c.h, d: c.d + 1 }, { x: c.x + w, y: c.y, w, h: c.h, d: c.d + 1 }];
}

// Start from one leaf and fork until there are exactly n leaves (n − 1 forks).
// Larger leaves are more likely to fork; `bias` > 1 makes sizes more even.
function forkTree(root, n, seed, bias = 1.6, minSide = 6) {
  const rand = rng(seed);
  let cells = [{ ...root, d: 0 }];
  while (cells.length < n) {
    const weights = cells.map(c => (Math.min(c.w, c.h) / 2 < minSide ? 0 : Math.pow(c.w * c.h, bias)));
    const total = weights.reduce((a, b) => a + b, 0);
    let r = rand() * total, i = 0;
    while (r > weights[i]) { r -= weights[i]; i++; }
    const [a, b] = forkLeaf(cells[i]);
    cells.splice(i, 1, a, b);
  }
  return cells;
}

// Draw a leaf with its top-right corner folded at 45°. Fold depth f = s / (2√2), s = shorter side.
function drawLeaf(svg, c, opt = {}) {
  const { stroke = C.ink, sw = 1, fill = 'none', fold = true, foldFill = C.proof, inset = 0 } = opt;
  const x = c.x + inset, y = c.y + inset, w = c.w - 2 * inset, h = c.h - 2 * inset;
  const f = Math.min(w, h) / (2 * SQRT2);
  const g = el('g', {}, svg);
  if (fold) {
    el('polygon', { points: `${x},${y} ${x + w - f},${y} ${x + w},${y + f} ${x + w},${y + h} ${x},${y + h}`, fill, stroke, 'stroke-width': sw, 'stroke-linejoin': 'miter' }, g);
    el('polygon', { points: `${x + w - f},${y} ${x + w},${y + f} ${x + w - f},${y + f}`, fill: foldFill }, g);
  } else {
    el('rect', { x, y, width: w, height: h, fill, stroke, 'stroke-width': sw }, g);
  }
  return g;
}

function text(svg, x, y, str, opt = {}) {
  const { size = 12, family = 'mono', fill = C.graphite, anchor = 'start', weight = 400, ls = 0 } = opt;
  const t = el('text', {
    x, y, fill, 'font-size': size, 'text-anchor': anchor, 'font-weight': weight, 'letter-spacing': ls,
    'font-family': family === 'mono' ? '"SF Mono","JetBrains Mono",Menlo,monospace' : '"Iowan Old Style",Charter,Georgia,serif',
  }, svg);
  t.textContent = str;
  return t;
}

const hex = n => '0x' + (n >>> 0).toString(16).toUpperCase().padStart(4, '0');

// ---- Text-aware fork tree -------------------------------------------------
// Rasterise `word` into a mask the size of the root leaf, then fork every leaf that
// touches a letter until it is small; leaves that end up inside a letter are dropped,
// so the word appears as blank paper carved out of the fork tree.
function textMask(root, word, font, fitFrac = 0.86) {
  const W = Math.ceil(root.w), H = Math.ceil(root.h);
  const cv = document.createElement('canvas'); cv.width = W; cv.height = H;
  const g = cv.getContext('2d');
  g.fillStyle = '#000'; g.textAlign = 'center'; g.textBaseline = 'alphabetic';
  g.font = font;
  let m = g.measureText(word);
  const fit = (fitFrac * W) / m.width; // scale the font so the word spans fitFrac of the page width
  g.font = font.replace(/([\d.]+)px/, (_, n) => `${parseFloat(n) * Math.min(fit, 2)}px`);
  m = g.measureText(word);
  const asc = m.actualBoundingBoxAscent, desc = m.actualBoundingBoxDescent;
  g.fillText(word, W / 2, H / 2 + (asc - desc) / 2);
  const px = g.getImageData(0, 0, W, H).data;
  // summed-area table of "ink" pixels
  const S = new Float64Array((W + 1) * (H + 1));
  for (let y = 0; y < H; y++) {
    let row = 0;
    for (let x = 0; x < W; x++) {
      row += px[(y * W + x) * 4 + 3] > 127 ? 1 : 0;
      S[(y + 1) * (W + 1) + x + 1] = S[y * (W + 1) + x + 1] + row;
    }
  }
  return (c) => { // fraction of cell covered by letters
    const x0 = Math.max(0, Math.round(c.x - root.x)), y0 = Math.max(0, Math.round(c.y - root.y));
    const x1 = Math.min(W, Math.round(c.x + c.w - root.x)), y1 = Math.min(H, Math.round(c.y + c.h - root.y));
    const a = (x1 - x0) * (y1 - y0);
    if (a <= 0) return 0;
    const s = S[y1 * (W + 1) + x1] - S[y0 * (W + 1) + x1] - S[y1 * (W + 1) + x0] + S[y0 * (W + 1) + x0];
    return s / a;
  };
}

function forkAroundText(root, cover, { minSide = 4, extra = 400, seed = 1, bias = 0.4, keepBelow = 0.3 } = {}) {
  const keep = [], stats = { forks: 0, dropped: 0 };
  const refine = (c) => {
    const k = cover(c);
    if (k >= 0.97) { stats.dropped++; return; }
    if (k <= 0) { keep.push(c); return; }
    if (Math.min(c.w, c.h) / 2 >= minSide) { stats.forks++; forkLeaf(c).forEach(refine); return; }
    if (k < keepBelow) keep.push(c); else stats.dropped++;
  };
  refine({ ...root, d: 0 });
  // extra seeded forks in the open paper, for texture
  const rand = rng(seed);
  for (let n = 0; n < extra; n++) {
    const w = keep.map(c => (Math.min(c.w, c.h) / 2 < minSide * 3 ? 0 : Math.pow(c.w * c.h, bias)));
    const t = w.reduce((a, b) => a + b, 0);
    if (!t) break;
    let r = rand() * t, i = 0;
    while (r > w[i]) { r -= w[i]; i++; }
    keep.splice(i, 1, ...forkLeaf(keep[i]));
    stats.forks++;
  }
  return { cells: keep, stats };
}
