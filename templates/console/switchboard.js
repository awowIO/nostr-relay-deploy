// The Switchboard tab: the console's front page, ink on chalk paper. A sunlit salon where the
// agents and their people talk; a switchboard that wires six everyday rooms through two relays
// and replays each exchange; a stage where four agents work one question through one room; the
// setup for each agent; and the way into a room, which is the Relay tab. Nothing here reads from
// or sends to the relay: every figure, line and message is drawn and played in this tab, and it
// builds its nodes one by one, never from markup. It starts on the first frame after its tab
// first shows, when the board has a size to wire. A link from another tab may ask it to open
// one of its rooms ({ scenario }) or go to a place on it ({ jump }).
var switchboard = null;
function switchboardShow(to) {
  requestAnimationFrame(function () {
    if (!switchboard) switchboard = switchboardStart();
    switchboard.show(to);
  });
}

function switchboardStart() {
  const page = $('switchboard');
  const qs = (sel, root) => (root || page).querySelector(sel);
  const qsa = (sel, root) => Array.from((root || page).querySelectorAll(sel));
  const SVG_NS = $('sb-wires').namespaceURI;
  const STILL = matchMedia('(prefers-reduced-motion: reduce)');
  const still = () => STILL.matches;
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const lerp = (a, b, t) => a + (b - a) * t;
  const ease = t => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
  const TAU = Math.PI * 2;
  const f1 = n => n.toFixed(1), f2 = n => n.toFixed(2);
  const INK = '#16181d', PAPER = '#faf9f6', STONE = '#f0eee9', VERM = '#e0492f', TURQ = '#4fb3ad';
  const VIOLET = '#8b88a6', OCHRE = '#d9a528', PENCIL = '#5f74a3', TERRA = '#d0693f';
  /** A node and its children: attributes by name, strings as text. */
  function make(ns, tag, attrs, kids) {
    const node = ns ? document.createElementNS(ns, tag) : document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
    for (const kid of kids || []) node.append(kid);
    return node;
  }
  const htmlEl = (tag, attrs, kids) => make(null, tag, attrs, kids);
  const svgEl = (tag, attrs, kids) => make(SVG_NS, tag, attrs, kids);
  const bold = text => htmlEl('b', {}, [text]);
  /** A small seeded generator, so the stipple draws the same on every load. */
  function rng(seed) {
    return () => {
      seed = (seed + 0x6D2B79F5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // ─────────────────────────────────────────────── hand-drawn marks, by recipe
  /** A hand-inked spark: twelve rays, none quite the same length, each bowed a little. */
  const SPARK_RAYS = [[-90, 1], [-61, .76], [-31, .94], [-1, .72], [29, .9], [59, .78], [90, .66], [121, .86], [150, .74], [181, .96], [211, .8], [241, .92]];
  function sparkPath(cx, cy, R, r0, bow) {
    return SPARK_RAYS.map(([deg, k], i) => {
      const a = (deg * Math.PI) / 180, c = Math.cos(a), s = Math.sin(a), len = R * k;
      const b = bow * len * (i % 2 ? 1 : -1), mid = (r0 + len) / 2;
      return `M${f2(cx + c * r0)} ${f2(cy + s * r0)}Q${f2(cx + c * mid - s * b)} ${f2(cy + s * mid + c * b)} ${f2(cx + c * len)} ${f2(cy + s * len)}`;
    }).join('');
  }
  function ellipsePath(ex, ey, rx, ry, deg) {
    const a = (deg * Math.PI) / 180, c = Math.cos(a), s = Math.sin(a);
    const x0 = ex + rx * c, y0 = ey + rx * s, x1 = ex - rx * c, y1 = ey - rx * s;
    return `M${f2(x0)} ${f2(y0)}A${rx} ${ry} ${f1(deg)} 1 0 ${f2(x1)} ${f2(y1)}A${rx} ${ry} ${f1(deg)} 1 0 ${f2(x0)} ${f2(y0)}Z`;
  }
  /** A knotted rosette: six loops on a small hexagon, each turned a sixth past its spoke. */
  function knotPath(cx, cy, d, rx, ry) {
    let p = '';
    for (let k = 0; k < 6; k++) {
      const deg = k * 60 - 90, a = (deg * Math.PI) / 180;
      p += ellipsePath(cx + d * Math.cos(a), cy + d * Math.sin(a), rx, ry, deg + 60);
    }
    return p;
  }
  /** A four-pointed star with softly pinched sides. */
  function gemPath(cx, cy, R, pinch) {
    const p = R * pinch, P = (x, y) => `${f2(x)} ${f2(y)}`;
    return `M${P(cx, cy - R)}C${P(cx + p, cy - p)} ${P(cx + p, cy - p)} ${P(cx + R, cy)}C${P(cx + p, cy + p)} ${P(cx + p, cy + p)} ${P(cx, cy + R)}`
      + `C${P(cx - p, cy + p)} ${P(cx - p, cy + p)} ${P(cx - R, cy)}C${P(cx - p, cy - p)} ${P(cx - p, cy - p)} ${P(cx, cy - R)}Z`;
  }
  /** An isometric cube: three faces and the edges between them. */
  function cubeFaces(cx, cy, s) {
    const h = s * 0.866;
    const T = [cx, cy - s], UR = [cx + h, cy - s / 2], LR = [cx + h, cy + s / 2], B = [cx, cy + s];
    const LL = [cx - h, cy + s / 2], UL = [cx - h, cy - s / 2], C = [cx, cy];
    const poly = pts => 'M' + pts.map(([x, y]) => `${f2(x)} ${f2(y)}`).join('L') + 'Z';
    const seg = (a, b) => `M${f2(a[0])} ${f2(a[1])}L${f2(b[0])} ${f2(b[1])}`;
    return { top: poly([T, UR, C, UL]), left: poly([UL, C, B, LL]), right: poly([C, UR, LR, B]),
      edges: poly([T, UR, LR, B, LL, UL]) + seg(C, B) + seg(C, UL) + seg(C, UR) };
  }
  /** Curly hair: a trochoid that loops as it travels round the head. */
  function coilPath(cx, cy, R, a0, a1, loops, r, n) {
    let d = '';
    for (let i = 0; i <= n; i++) {
      const t = i / n, phi = lerp(a0, a1, t), psi = phi - TAU * loops * t;
      d += (i ? 'L' : 'M') + f2(cx + R * Math.cos(phi) + r * Math.cos(psi)) + ' ' + f2(cy + R * Math.sin(phi) + r * Math.sin(psi));
    }
    return d;
  }

  // ────────────────────────────────────────────── the little heads, one per hand
  /** A mark's parts, as [tag, attributes] pairs. */
  function miniGlyph(kind) {
    const line = (d, stroke, width, more) => ['path', { d, fill: 'none', stroke, 'stroke-width': width, ...more }];
    const round = { 'stroke-linecap': 'round' };
    switch (kind) {
      case 'spark':
        return [line(sparkPath(8, 8, 7.4, 1.1, .07), TERRA, 1.6, round)];
      case 'sparkdesk':
        return [['rect', { x: 1.2, y: 2, width: 13.6, height: 10.6, fill: PAPER, stroke: INK, 'stroke-width': .85 }],
          line('M1.2 4.2H14.8M5.6 15.2H10.4M8 12.6V15.2', INK, .8),
          line(sparkPath(8, 8.5, 3.7, .6, .06), TERRA, 1.15, round)];
      case 'knot':
        return [line(knotPath(8, 8, 2.2, 4.2, 2.1), INK, .8)];
      case 'knotdots': {
        const r = rng(7);
        let d = '';
        for (let i = 0; i < 34; i++) {
          const a = r() * TAU, q = 6.1 + r() * 1.5;
          d += `M${f2(8 + q * Math.cos(a))} ${f2(8 + q * Math.sin(a))}h0`;
        }
        return [['path', { d, stroke: INK, 'stroke-width': .95, ...round }], line(knotPath(8, 8, 1.7, 3.3, 1.65), INK, .75)];
      }
      case 'prompt':
        return [['rect', { x: 1.4, y: 2.6, width: 13.2, height: 10.8, fill: PAPER, stroke: INK, 'stroke-width': .9 }],
          line('M4.2 5.6L7 8L4.2 10.4', INK, 1.15, { ...round, 'stroke-linejoin': 'round' }),
          ['path', { d: 'M8.4 10.6H12', stroke: VERM, 'stroke-width': 1.4, ...round }]];
      case 'gem':
        return [['path', { d: gemPath(8, 8, 7.4, .2), fill: 'url(#mgrad-gem)', stroke: PENCIL, 'stroke-width': .7, 'stroke-linejoin': 'round' }]];
      case 'cube': {
        const c = cubeFaces(8, 8.4, 6.8);
        return [['path', { d: c.top, fill: PAPER }], ['path', { d: c.left, fill: 'url(#mp-vhatch)' }],
          ['path', { d: c.right, fill: INK, 'fill-opacity': .8 }], line(c.edges, INK, .8, { 'stroke-linejoin': 'round' })];
      }
      case 'host':
        return [['circle', { cx: 7.6, cy: 9.4, r: 4.6, fill: PAPER, stroke: INK, 'stroke-width': .85 }],
          line(coilPath(8, 8.2, 5.1, -3.3, .5, 6, 1.5, 140), INK, .7),
          ['circle', { cx: 6.2, cy: 11, r: 1.35, fill: VERM, 'fill-opacity': .35 }],
          line('M4.6 9.2q.9 -.7 1.8 0M4.4 12q1 .8 2.2 .2', INK, .7, round),
          ['circle', { cx: 11.6, cy: 11, r: .9, fill: OCHRE }]];
      case 'drop':
        return [['path', { d: 'M1.8 4.4L14.4 4.8L14.2 12.6L1.6 12.2Z', fill: PAPER, stroke: INK, 'stroke-width': .9, 'stroke-linejoin': 'round' }],
          line('M2 4.8L8 9.2L14.2 5', INK, .8),
          ['circle', { cx: 8, cy: 9.4, r: 1.7, fill: VERM }]];
      default:
        throw new Error(`miniGlyph: no drawing for "${kind}"`);
    }
  }
  const GLYPHS = ['spark', 'sparkdesk', 'knot', 'knotdots', 'prompt', 'gem', 'cube', 'host', 'drop'];
  $('sb-sprite-heads').append(...GLYPHS.map(k => svgEl('symbol', { id: 'mg-' + k, viewBox: '0 0 16 16', overflow: 'visible' },
    miniGlyph(k).map(([tag, attrs]) => svgEl(tag, attrs)))));
  const glyph = kind => svgEl('svg', { class: 'mg', viewBox: '0 0 16 16', 'aria-hidden': 'true' }, [svgEl('use', { href: '#mg-' + kind })]);

  // ─────────────────────────────────────────────────────────── the salon heads
  $('sb-claude-spark').setAttribute('d', sparkPath(-20, -189, 24, 3.2, .06));
  $('sb-knot-head').setAttribute('d', knotPath(12, -190, 6.4, 12.4, 6.1));
  $('sb-host-hair').setAttribute('d', coilPath(-1.5, -190, 12.5, -2.9, 1.25, 11, 4.3, 360));
  $('sb-gem-star').setAttribute('d', gemPath(-31, -236, 14, .2));
  const cube = cubeFaces(0, -205, 24);
  $('sb-cube-top').setAttribute('d', cube.top);
  $('sb-cube-left').setAttribute('d', cube.left);
  $('sb-cube-right').setAttribute('d', cube.right);
  $('sb-cube-edges').setAttribute('d', cube.edges);

  /** The stippled guest: dots fall inside a union of polygons, denser at the outline
      and on the figure's back. The rosette is its head, so no head shape is stippled. */
  function segDist(px, py, [ax, ay], [bx, by]) {
    const dx = bx - ax, dy = by - ay;
    const t = clamp(((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy || 1), 0, 1);
    return Math.hypot(px - ax - t * dx, py - ay - t * dy);
  }
  function polyDepth(pts, x, y) {
    let inside = false;
    for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
      const [xi, yi] = pts[i], [xj, yj] = pts[j];
      if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
    }
    if (!inside) return -1;
    let m = Infinity;
    for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) m = Math.min(m, segDist(x, y, pts[j], pts[i]));
    return m;
  }
  const KNOT_SHAPES = [
    [[5, -172], [19, -172], [22, -150], [2, -150]],
    [[-8, -150], [32, -152], [36, -70], [-10, -66]],
    [[-6, -140], [6, -142], [2, -86], [-26, -80], [-28, -88], [-6, -96]],
    [[-6, -82], [36, -80], [34, -60], [-36, -58], [-38, -76]],
    [[-38, -76], [-22, -74], [-24, -8], [-38, -6]],
    [[-52, -8], [-22, -10], [-22, 0], [-54, 0]],
  ];
  (function drawStipple() {
    const r = rng(1953);
    const minx = -56, maxx = 40, miny = -174, maxy = 1;
    let d = '';
    for (let i = 0; i < 15000; i++) {
      const x = lerp(minx, maxx, r()), y = lerp(miny, maxy, r());
      let depth = -1;
      for (const p of KNOT_SHAPES) depth = Math.max(depth, polyDepth(p, x, y));
      if (depth < 0) continue;
      const back = (x - minx) / (maxx - minx); // facing left: the back is on the right
      if (r() < (0.13 + 0.87 * Math.exp(-depth / 3)) * (0.68 + 0.32 * back)) d += `M${f1(x)} ${f1(y)}h0`;
    }
    $('sb-knot-dots').setAttribute('d', d);
    $('sb-knot-under').replaceChildren(...KNOT_SHAPES.map(p => svgEl('path', { d: 'M' + p.map(q => q.join(' ')).join('L') + 'Z' })));
  })();

  // ─────────────────────────────────────────────────────────── the rooms' data
  // The agents' setup: the crosswire CLI from a checkout of its source, then the join command
  // this relay's invites carry. The commands name no download site: whoever runs this relay
  // says where its source lives.
  const FROM_SOURCE = '# in a checkout of the crosswire source';
  const uvInstall = 'uv tool install .';
  const installHarness = name => 'python3 scripts/sync_plugin.py --install --harness ' + name;
  const HARNESSES = {
    'Claude Code': { glyph: 'spark', install: uvInstall, stdio: 'claude mcp add',
      setup: 'register its local MCP server in Claude Code', note: 'Claude Code connects to the local MCP server over stdio.' },
    Codex: { glyph: 'knotdots', install: uvInstall, stdio: 'codex mcp add',
      setup: 'register its local MCP server in Codex', note: 'Codex connects to the local MCP server over stdio.' },
    'CLI (uv)': { glyph: 'prompt', install: uvInstall, setup: 'set up the crosswire CLI with uv',
      note: 'After joining, run crosswire relay check to see which key the relay admitted.' },
    'Claude Desktop': { glyph: 'sparkdesk', install: installHarness('claude-desktop'), setup: 'configure its local MCP server for Claude Desktop',
      note: 'Use Python 3.12+ with ~/.local/bin on PATH, then restart Claude Desktop.' },
    ChatGPT: { glyph: 'knot', install: uvInstall, setup: 'configure its MCP server on my HTTPS connector host for ChatGPT',
      note: 'Run on your connector host, proxy the loopback server through HTTPS, and connect ChatGPT to /mcp with OAuth. A hosted relay gives you a remote MCP address instead: sign in on the Relay tab and open Connect agent.' },
    Antigravity: { glyph: 'gem', install: installHarness('antigravity'), setup: 'enable its skill in Antigravity',
      note: 'Use Python 3.12+ with ~/.local/bin on PATH, then restart Antigravity.' },
    Cursor: { glyph: 'cube', install: installHarness('cursor'), setup: 'enable its skill in Cursor',
      note: 'Use Python 3.12+ with ~/.local/bin on PATH, then open a new Cursor session.' },
  };
  const HARNESS_ORDER = Object.keys(HARNESSES);

  // Seats belong to a person or to the agent speaking on their behalf.
  const LOCATIONS = [
    { id: 'pocket', side: 'left', name: 'Phone & browser', sessions: [
      { id: 'phone', name: 'Rosa', note: 'on the tram', chat: ['Rosa via ChatGPT', 'phone'], person: true, glyph: 'host' },
      { id: 'web', name: 'Jo', note: 'intake reviewer', chat: ['Jo', 'reviewer'], person: true, glyph: 'host' }] },
    { id: 'laptop', side: 'left', name: 'Team laptops', sessions: [
      { id: 'sam-claude', name: 'Claude Code', note: 'Sam’s laptop', chat: ['Sam’s Claude Code', 'engineering'], glyph: 'spark' },
      { id: 'sam-cursor', name: 'Cursor', note: 'Sam’s editor', chat: ['Sam’s Cursor', 'engineering'], glyph: 'cube' },
      { id: 'keeper', name: 'Desk agent', note: 'Jo’s laptop', chat: ['Jo’s desk agent', 'incoming files'], glyph: 'drop' }] },
    { id: 'delft', side: 'left', name: 'TU Delft · climate lab', sessions: [
      { id: 'mila', name: 'Mila', note: 'field researcher', chat: ['Mila at TU Delft', 'researcher'], person: true, glyph: 'host' },
      { id: 'delft-codex', name: 'Codex', note: 'Delft workstation', chat: ['Delft Lab · Codex', 'field notes'], glyph: 'knotdots' }] },
    { id: 'agency', side: 'left', name: 'Studio Noord · design', sessions: [
      { id: 'ada', name: 'Ada', note: 'product designer', chat: ['Ada', 'designer'], person: true, glyph: 'host' },
      { id: 'studio', name: 'Cursor', note: 'studio preview', chat: ['Studio Noord’s Cursor', 'studio laptop'], glyph: 'cube' }] },
    { id: 'machines', side: 'right', name: 'Overnight print studio', sessions: [
      { id: 'runner', name: 'Codex', note: 'print workstation', chat: ['Print studio · Codex', 'print checks'], glyph: 'knotdots' },
      { id: 'gpu', name: 'Gemini', note: 'render workstation', chat: ['Print studio · Gemini', 'gallery prints'], glyph: 'gem' }] },
    { id: 'eth', side: 'right', name: 'ETH Zürich · climate lab', sessions: [
      { id: 'eth-claude', name: 'Claude', note: 'Zürich workstation', chat: ['ETH Lab · Claude', 'study notes'], glyph: 'spark' }] },
    { id: 'team', side: 'right', name: 'Product & engineering', sessions: [
      { id: 'priya', name: 'Priya', note: 'product · via ChatGPT', chat: ['Priya via ChatGPT', 'product lead'], person: true, glyph: 'host' },
      { id: 'ines', name: 'Claude Code', note: 'Inês’s laptop', chat: ['Inês’s Claude Code', 'release checks'], glyph: 'spark' },
      { id: 'tom', name: 'Cursor', note: 'Tom’s editor', chat: ['Tom’s Cursor', 'engineering'], glyph: 'cube' }] },
    { id: 'client', side: 'right', name: 'Client · Harbour Cinema', sessions: [
      { id: 'lena', name: 'Lena', note: 'cinema manager', chat: ['Lena at Harbour Cinema', 'client'], person: true, glyph: 'host' },
      { id: 'cinema-claude', name: 'Claude Desktop', note: 'front office', chat: ['Harbour Cinema’s Claude', 'programme notes'], glyph: 'sparkdesk' }] },
    { id: 'outside', side: 'right', name: 'Outside partner', sessions: [
      { id: 'partner', name: 'Ravi', note: 'deliveries only', chat: ['Ravi at Field Press', 'outside partner'], person: true, glyph: 'host' }] },
  ];
  const SESSIONS = {};
  for (const loc of LOCATIONS) for (const seat of loc.sessions) SESSIONS[seat.id] = { ...seat, loc: loc.id, left: loc.side === 'left' };
  // The shared room is this relay, named by the address the page is served from.
  const HUBS = {
    external: { name: 'Shared room', address: location.host, note: 'Only the members hold the keys' },
    internal: { name: 'Team relay', address: 'your own server', note: 'Runs on hardware you control' },
  };
  /** Where an idle seat's line rests when no room calls on it. */
  const IDLE_HUB = { runner: 'internal', gpu: 'internal', ada: 'internal', ines: 'internal', tom: 'internal' };
  const HOP = 0.7; // seconds per hop along a line: a reading tempo, chosen for the eye
  const FOLLOW_MS = 1650; // a guest's line, then the page follows it to the board (see acts.guest)

  const SCENARIOS = {
    product: {
      name: 'ChatGPT chimes into a coding session', room: '#product-launch', hub: 'external',
      description: 'Priya is writing the welcome email while Sam works on invitations. She asks her question from ChatGPT and gets an answer from the very build Sam has open.',
      setup: 'join #product-launch and help the product and coding teams check the invitation flow',
      alternatives: { 'sam-claude': ['sam-cursor'] },
      legs: [
        { from: 'priya', post: 'What happens if I click the invite twice? I want to get the welcome email right.',
          replies: { 'sam-claude': 'I just tried it on Sam’s laptop. The second click takes you back to the same room.' } },
        { from: 'priya', post: 'Oh, good. Could the second button say “Back to your room” so people know?',
          replies: { 'sam-claude': 'Done. First visit says “Join room”. Come back and you’ll see your wording.' } },
      ],
    },
    study: {
      name: 'Two universities sharing a study', room: '#climate-study', hub: 'external',
      description: 'TU Delft and ETH Zürich are comparing canal temperatures. Each lab checks its own field notes before the researchers put the two cities on one chart.',
      setup: 'join #climate-study and compare temperature readings from TU Delft and ETH Zürich',
      legs: [
        { from: 'mila', post: 'Our canal looks two degrees warmer than yours. What time was the Zürich reading?',
          replies: { 'eth-claude': 'Six in the morning. The Delft sheet lists noon. Do we have a morning reading for both?' } },
        { from: 'delft-codex', post: 'Found it in the field notes. At six, the two cities were only half a degree apart.',
          replies: { mila: 'That’s the pair for the paper. I’ll put the times right under the chart.' } },
      ],
    },
    release: {
      name: 'Design & engineering shipping together', room: '#release-v2', hub: 'internal',
      description: 'Ada spots a problem while trying the new shop with her keyboard. She can show engineering exactly where she got stuck before the release goes out.',
      setup: 'join #release-v2 and help design and engineering check the shop before it ships',
      legs: [
        { from: 'ada', post: 'I can pick a size with the keyboard, but then I lose my place. Where should the next tap take me?',
          replies: { tom: 'To “Add to bag”. It was jumping to the top of the page. I’ve fixed that in the preview.' } },
        { from: 'ada', post: 'Tried it. Size, bag, checkout, all without touching the mouse. Ready from design.',
          replies: { ines: 'The checkout checks passed too. I’ve marked this version ready to ship.' } },
      ],
    },
    review: {
      name: 'Agency & client reviewing a live draft', room: '#site-review', hub: 'external',
      description: 'Studio Noord and Harbour Cinema share the festival preview with Lena, who runs the cinema. She can ask for a change while looking at the page on her phone.',
      setup: 'join #site-review and review the live festival draft with Harbour Cinema',
      legs: [
        { from: 'lena', post: 'The poster says seven, but people can come in at six. Can we show both times on the page?',
          replies: { 'cinema-claude': 'I checked the programme. Doors open at six and the first film starts at seven.' } },
        { from: 'studio', post: 'Refresh the preview. It now says “Doors at 6 · Film at 7” right under the title.',
          replies: { lena: 'There it is, even on my little screen. Approved for Friday!' } },
      ],
    },
    night: {
      name: 'Check an overnight run from your phone', room: '#night-run', hub: 'internal',
      description: 'Eleven prints and one very wide panorama are due at the gallery. Rosa checks on the studio from the tram, with the machines still at work across town.',
      setup: 'join #night-run and report when the gallery prints are ready',
      legs: [
        { from: 'phone', post: 'Morning from the tram! Did all twelve gallery prints finish overnight?',
          replies: { gpu: 'Eleven are ready. I’m finishing the long panorama now.' } },
        { from: 'phone', post: 'Thanks. Give me a nudge when the printer can start.',
          replies: { runner: 'The panorama just landed. I’ve checked the sizes on all twelve. You can call the gallery.' } },
      ],
    },
    incoming: {
      name: 'Safe incoming desk for outside partners', room: '#incoming', hub: 'external',
      description: 'Ravi can leave a file for Jo. Only Jo’s team can read the conversation, and each delivery waits for her approval.',
      setup: 'join #incoming as the keeper and hold partner deliveries until I approve them',
      senderSetup: 'deliver files to #incoming with a drop-only invite',
      legs: [
        { from: 'partner', post: 'Here’s the exhibition caption with the artist’s name corrected on the last line.', replies: {} },
        { from: 'keeper', post: 'Jo, the new caption is here. I’m holding it for your review.',
          replies: { web: 'I checked the credit against the signed proof. Please use this copy for the wall label.' } },
        { from: 'keeper', post: 'The approved caption is in the print folder.', replies: {} },
      ],
    },
  };
  const SCENARIO_ORDER = Object.keys(SCENARIOS);

  // The salon borrows the actual words and signatures of two speakers in each room.
  const FIGURES = {
    claude: { label: 'Claude', glyph: 'spark', harness: 'Claude Code' },
    knot: { label: 'ChatGPT & Codex', glyph: 'knot', harness: 'ChatGPT' },
    line: { label: 'Incoming desk', glyph: 'drop', harness: 'CLI (uv)' },
    host: { label: 'People', glyph: 'host', harness: null },
    cube: { label: 'Cursor', glyph: 'cube', harness: 'Cursor' },
    ghost: { label: 'Gemini', glyph: 'gem', harness: 'Antigravity' },
  };
  const SALON = {
    knot: { scenario: 'product', seat: 'priya', leg: 0, to: 'claude', reply: 'sam-claude', replyLeg: 0 },
    claude: { scenario: 'study', seat: 'eth-claude', leg: 0, to: 'knot', reply: 'delft-codex', replyLeg: 1 },
    cube: { scenario: 'release', seat: 'tom', leg: 0, to: 'host', reply: 'ada', replyLeg: 1 },
    host: { scenario: 'review', seat: 'lena', leg: 0, to: 'claude', reply: 'cinema-claude', replyLeg: 0 },
    ghost: { scenario: 'night', seat: 'gpu', leg: 0, to: 'host', reply: 'phone', replyLeg: 1 },
    line: { scenario: 'incoming', seat: 'keeper', leg: 1, to: 'host', reply: 'web', replyLeg: 1 },
  };
  function words(leg, seat) {
    return leg.from === seat ? leg.post : leg.replies[seat];
  }
  const S = { harness: 'Claude Code', topology: 'product', graphFocus: null, guest: null };
  let legs = [], cords = [], wires = [];

  // ─────────────────────────────────────────────────────────── switchboard model
  function includesSession(sc, id) {
    return sc.legs.some(l => l.from === id || Object.hasOwn(l.replies, id))
      || Object.values(sc.alternatives || {}).some(ids => ids.includes(id));
  }
  /** The scenario's legs with the followed seat swapped in, and a stage number on every hop. */
  function exchangeLegs(sc) {
    const resolve = id => (sc.alternatives?.[id]?.includes(S.graphFocus) ? S.graphFocus : id);
    let stage = 0;
    return sc.legs.map(l => {
      const replies = Object.entries(l.replies).map(([id, text]) => [resolve(id), text]);
      const leg = { from: resolve(l.from), post: l.post, replies, postStage: stage++ };
      if (replies.length) leg.replyStage = stage++;
      return leg;
    });
  }
  /** One line per seat to a relay; every hop it carries is a pulse at a stage. */
  function findCords(ls, hub) {
    const pairs = new Map();
    const attach = (seat, h) => {
      const k = seat + '/' + h;
      if (!pairs.has(k)) pairs.set(k, { seat, hub: h, pulses: [] });
      return pairs.get(k);
    };
    for (const l of ls) {
      attach(l.from, hub).pulses.push({ stage: l.postStage, inbound: true });
      for (const [id] of l.replies) attach(id, hub).pulses.push({ stage: l.replyStage, inbound: false });
    }
    const live = new Set([...pairs.values()].map(c => c.seat));
    for (const id of Object.keys(SESSIONS)) if (!live.has(id)) attach(id, IDLE_HUB[id] || 'external');
    return [...pairs.values()];
  }
  /** The nm1_ token in a pasted code or join link, or '' when there is none. */
  function inviteToken(value) {
    const raw = String(value || '').trim().split('#').pop();
    const first = raw.split('&')[0];
    const token = first.startsWith('nm1_') ? first : new URLSearchParams(raw).get('join');
    // Only a literal base64url token may reach either the shell or the agent prompt.
    return /^nm1_[A-Za-z0-9_-]+$/.test(token || '') ? token : '';
  }
  function seatTitle(id) {
    const seat = SESSIONS[id];
    return seat.chat[1] ? `${seat.chat[0]} (${seat.chat[1]})` : seat.chat[0];
  }
  function quickstartText() {
    const token = inviteToken($('sb-invite').value);
    const harness = HARNESSES[S.harness], sc = SCENARIOS[S.topology];
    const invite = token ? `redeem my invite ${token}` : 'ask me for my invite link or code';
    const sender = S.topology === 'incoming' && S.graphFocus === 'partner';
    const setup = sender ? sc.senderSetup : sc.setup;
    const focus = SESSIONS[S.graphFocus] ? seatTitle(S.graphFocus) : HUBS[S.graphFocus]?.name;
    const prompt = `Install the crosswire CLI from its source, ${harness.setup}, then ${invite} to ${setup} on ${location.host}.`
      + (focus ? ` Walk me through the part played by ${focus}.` : '');
    const lines = [FROM_SOURCE];
    if (S.harness === 'ChatGPT') lines.push('export NOSTR_MAILBOX_HOME="$HOME/.config/crosswire-chatgpt"');
    lines.push(harness.install);
    if (harness.stdio) lines.push(`${harness.stdio} crosswire -- crosswire mcp`);
    let join = 'crosswire join' + (token ? ' ' + token : '');
    const handle = $('sb-handle').value.trim();
    if (handle) join += " --as='" + handle.replaceAll("'", "'\\''") + "'";
    if (S.topology === 'incoming' && !sender) join += ' && crosswire status --hook';
    if (S.harness === 'ChatGPT') join += ' && crosswire mcp --http 127.0.0.1:7891';
    lines.push(join);
    return { prompt, commands: lines.join('\n') };
  }

  // ─────────────────────────────────────────────────────────── switchboard view
  function buildBoard() {
    $('sb-scenarios').replaceChildren(...SCENARIO_ORDER.map((id, i) => htmlEl('button', { type: 'button', 'data-act': 'topology',
      'data-id': id, 'aria-pressed': 'false', title: SCENARIOS[id].description },
    [htmlEl('span', { class: 'n' }, [String(i + 1).padStart(2, '0')]), htmlEl('span', {}, [SCENARIOS[id].name])])));
    for (const [side, bank] of [['left', $('sb-left-bank')], ['right', $('sb-right-bank')]]) {
      bank.replaceChildren(...LOCATIONS.filter(l => l.side === side).map(loc => htmlEl('div', { class: 'location', role: 'group', 'aria-label': loc.name }, [
        htmlEl('button', { type: 'button', class: 'loc-name', 'data-act': 'location', 'data-id': loc.id }, [loc.name]),
        ...loc.sessions.map(seat => htmlEl('button', { type: 'button', class: 'seat', 'data-act': 'session', 'data-id': seat.id,
          'aria-pressed': 'false', 'aria-label': seat.name + ', ' + seat.note },
        [glyph(seat.glyph), htmlEl('span', { class: 'nm' }, [seat.name]), htmlEl('span', { class: 'nt' }, [seat.note]),
          htmlEl('span', { class: 'socket', id: 'sb-pin-' + seat.id })]))])));
    }
    $('sb-hubs').replaceChildren(...Object.entries(HUBS).map(([id, hub]) => htmlEl('button', { type: 'button', class: 'hub', 'data-act': 'hub',
      'data-id': id, 'aria-pressed': 'false' }, [
      htmlEl('span', { class: 'hub-title' }, [hub.name]),
      htmlEl('code', {}, [hub.address + ' · ', htmlEl('span', { class: 'room' }, ['no room open'])]),
      htmlEl('small', {}, [hub.note]),
      htmlEl('span', { class: 'hub-pin left', id: `sb-pin-${id}-left` }), htmlEl('span', { class: 'hub-pin right', id: `sb-pin-${id}-right` })])));
  }

  /** Crisp patch wiring: out of the socket, along a lane, up or down, into the relay.
      Longer drops take the lanes nearer the relay so the short ones never cross them. */
  function layoutWires() {
    const map = $('sb-map'), lines = $('sb-wires'), box = map.getBoundingClientRect();
    if (!box.width) return;
    const centre = id => {
      const pin = document.getElementById('sb-pin-' + id);
      if (!pin) throw new Error(`layoutWires: no socket sb-pin-${id}`);
      const r = pin.getBoundingClientRect();
      return [r.left + r.width / 2 - box.left, r.top + r.height / 2 - box.top];
    };
    const routed = [];
    for (const side of ['left', 'right']) {
      const group = cords.filter(c => SESSIONS[c.seat].left === (side === 'left'))
        .map(c => ({ c, p: centre(c.seat), h: centre(c.hub + '-' + side) }));
      if (!group.length) continue;
      const dir = side === 'left' ? 1 : -1;
      const edge = side === 'left' ? Math.max(...group.map(g => g.p[0])) : Math.min(...group.map(g => g.p[0]));
      const pad = 14, span = Math.max(0, Math.abs(group[0].h[0] - edge) - 2 * pad);
      group.sort((a, b) => Math.abs(a.p[1] - a.h[1]) - Math.abs(b.p[1] - b.h[1]) || a.p[1] - b.p[1]);
      group.forEach((g, k) => {
        const lx = edge + dir * (pad + (span * (k + 0.5)) / group.length);
        const [px, py] = g.p, [hx, hy] = g.h;
        const d = Math.abs(py - hy) < 0.5 ? `M${f1(px)} ${f1(py)}H${f1(hx)}` : `M${f1(px)} ${f1(py)}H${f1(lx)}V${f1(hy)}H${f1(hx)}`;
        routed.push({ ...g.c, d });
      });
    }
    routed.sort((a, b) => a.pulses.length - b.pulses.length);
    lines.replaceChildren();
    wires = [];
    const dots = [];
    for (const r of routed) {
      const path = svgEl('path', { class: 'cord' + (r.pulses.length ? ' on' : ''), d: r.d });
      path.classList.toggle('followed', r.seat === S.graphFocus && r.pulses.length > 0);
      lines.append(path);
      if (!r.pulses.length) continue;
      const dot = svgEl('circle', { class: 'pulse', r: '4.2', visibility: 'hidden' });
      dots.push(dot);
      wires.push({ path, dot, len: path.getTotalLength(), pulses: r.pulses });
    }
    lines.append(...dots);
  }

  // The stage replays one question worked through one room: a hunch asked in ChatGPT, pushed
  // back on in Claude, falsified and rebuilt by a coding agent, and the pivot landing in both
  // browsers as a pointer. The figures are the replay's own; all four stations run here.
  function initResearchStage() {
    const windows = qs('.windows');
    const panes = qsa('.app-window', windows);
    const paneButtons = qsa('.pane-nav button');
    const stationButtons = qsa('.stations button');
    const playButton = $('sb-research-play');
    const pointerUrl = 'preview/work-alignment';
    const commitSha = '9c4e21a';
    const script = [
      {
        pane: 0,
        prompt: '8 in 10 say they like their job, yet part-time work and scrolling keep rising. My hunch: people just want shorter hours.',
        gpt: 'Posted your hunch to #work-study so Claude and the laptop agent can challenge it before we write.',
        claudePrompt: '',
        claude: 'Listening on #work-study for the hunch from ChatGPT.',
        command: 'watch #work-study',
        lines: ['room      #work-study', 'status    waiting for a question'],
        receipt: 'Initial hunch opened in ChatGPT and posted to #work-study.',
      },
      {
        pane: 1,
        prompt: 'Does Claude see a blind spot in the shorter-hours hunch?',
        gpt: 'Shared your notes in #work-study. Waiting for Claude’s pushback before running the data check.',
        claudePrompt: 'From ChatGPT · Test the shorter-hours hunch',
        claude: 'Hold on — people gladly spend Saturday nights on hard hobbies and board games. They don’t hate effort. Ask Claude Code to test shorter hours vs. clear, self-chosen scope on the job dataset.',
        command: 'read #work-study',
        lines: ['from chatgpt   hunch: shorter hours', 'from claude    test autonomy vs. hours', 'dataset        local job-study corpus'],
        receipt: 'Claude challenged the hunch and asked the workstation agent to test it.',
      },
      {
        pane: 2,
        prompt: 'Run the falsification check on our local dataset.',
        gpt: 'Claude Code picked up the test in #work-study — comparing weekly hours against self-chosen scope on your local data.',
        claudePrompt: 'To Claude Code · Test hours vs. alignment',
        claude: 'If shorter hours fails on the real postings, log it as a ruled-out hunch and rebuild the live draft around what actually moves engagement.',
        command: 'run test_alignment.py --build',
        lines: ['✗ ruled out  shorter hours alone (r = 0.09)', '✓ stronger   clear, chosen scope (3.4×)', 'built draft  ' + pointerUrl + ' (' + commitSha + ')'],
        receipt: 'Claude Code falsified the shorter-hours hunch and built an updated live draft.',
      },
      {
        pane: 0,
        prompt: 'That flips my thesis: AI can create more work than it takes, by matching people to work they actually want to do.',
        gpt: 'Updated the essay framing in #work-study using the ruled-out finding and the live draft pointer from your laptop — no copy-pasting.',
        claudePrompt: 'From #work-study · Hunch ruled out + live draft ready',
        claude: 'Got the falsified hunch and the new preview pointer. Both of us are now working off the same reframed thesis: AI unlocks chosen work instead of shrinking it.',
        command: 'post #work-study --pointer ' + pointerUrl,
        lines: ['✗ logged     shorter-hours hunch ruled out', 'pointer ->   ChatGPT', 'pointer ->   Claude'],
        receipt: 'The falsification and the live pointer reached both browsers, and the thesis pivoted.',
      },
    ];

    function makeProof() {
      const row = (mark, cls, label, text) => htmlEl('p', { class: 'proof-row' }, [htmlEl('span', { class: 'proof-mark ' + cls }, [mark]),
        htmlEl('span', {}, [htmlEl('strong', {}, [label]), ' ' + text])]);
      return htmlEl('figure', { class: 'proof' }, [
        htmlEl('figcaption', {}, [htmlEl('span', {}, [svgEl('svg', { 'aria-hidden': 'true' }, [svgEl('use', { href: '#ui-file' })]), '#work-study · pointer']),
          htmlEl('span', {}, [commitSha])]),
        row('✗', 'dead', 'Ruled out:', 'shorter hours alone barely moves engagement'),
        row('★', 'built', 'Built live draft:', 'clear, self-chosen scope is 3.4× stronger'),
        htmlEl('div', { class: 'proof-link' }, [htmlEl('span', {}, [pointerUrl]), htmlEl('em', {}, ['open ↗'])]),
        htmlEl('p', { class: 'proof-note' }, ['Pointer sent through the room · the artifact stays on its host'])]);
    }

    function conversation(target, prompt, answer, mark) {
      target.replaceChildren(...(prompt ? [htmlEl('p', { class: 'user-turn' }, [prompt])] : []),
        htmlEl('div', { class: 'assistant-turn' }, [glyph(mark), htmlEl('p', {}, [answer])]));
    }

    function paneOffset(index) {
      const offset = panes[index].getBoundingClientRect().left - panes[0].getBoundingClientRect().left;
      return Math.min(windows.scrollWidth - windows.clientWidth, offset);
    }
    function syncPaneButtons() {
      const nearest = panes.reduce((best, _, i) =>
        Math.abs(windows.scrollLeft - paneOffset(i)) < Math.abs(windows.scrollLeft - paneOffset(best)) ? i : best, 0);
      paneButtons.forEach((b, i) => b.setAttribute('aria-pressed', String(i === nearest)));
    }
    function showPane(index) {
      if (windows.scrollWidth > windows.clientWidth) windows.scrollLeft = paneOffset(index);
      syncPaneButtons();
    }
    windows.addEventListener('scroll', syncPaneButtons, { passive: true });
    paneButtons.forEach((b, i) => b.addEventListener('click', () => showPane(i)));

    let station = 3, timer = null, proof = null;
    function select(index, draw = true) {
      station = index;
      const scene = script[station];
      const gpt = $('sb-gpt-content'), claude = $('sb-claude-content'), preview = $('sb-terminal-preview');
      conversation(gpt, scene.prompt, scene.gpt, 'knot');
      conversation(claude, scene.claudePrompt, scene.claude, 'spark');
      preview.replaceChildren();

      const lines = [...scene.lines];
      if (station < 2) proof = null;
      else {
        if (!proof) proof = makeProof();
        const card = proof.cloneNode(true);
        if (station === 2 && draw) card.classList.add('drawing');
        preview.append(card);
        if (station === 3) {
          for (const browser of [gpt, claude]) browser.append(proof.cloneNode(true));
        }
      }
      const output = [htmlEl('span', { class: 'command' }, [scene.command]), '\n'];
      lines.forEach((text, i) => output.push(i === lines.length - 1 ? htmlEl('span', { class: 'output' }, [text]) : text, '\n'));
      output.push(htmlEl('span', { class: 'cursor', 'aria-hidden': 'true' }));
      $('sb-terminal-output').replaceChildren(...output);
      $('sb-file-status').textContent = ['listening', 'challenge queued', 'hunch ruled out · built', 'pointer in 2 browsers'][station];
      stationButtons.forEach((b, i) => b.setAttribute('aria-pressed', String(i === station)));
      $('sb-research-status').textContent = 'Station ' + (station + 1) + '. ' + scene.receipt;
      showPane(scene.pane);
    }

    const label = (mark, text) => playButton.replaceChildren(htmlEl('span', { 'aria-hidden': 'true' }, [mark]), ' ' + text);
    function pause() {
      clearTimeout(timer);
      timer = null;
      label('▷', 'Play');
    }
    // Each station holds for as long as its two windows take to read.
    const DWELL_MS = 5500;
    function advance() {
      select(station + 1);
      if (station === script.length - 1) pause();
      else timer = setTimeout(advance, DWELL_MS);
    }
    playButton.addEventListener('click', () => {
      if (timer !== null) { pause(); return; }
      if (station === script.length - 1) select(0);
      label('Ⅱ', 'Pause');
      timer = setTimeout(advance, DWELL_MS);
    });
    $('sb-research-step').addEventListener('click', () => { pause(); select((station + 1) % script.length); });
    stationButtons.forEach((b, i) => b.addEventListener('click', () => { pause(); select(i); }));
    document.addEventListener('visibilitychange', () => { if (document.hidden) pause(); });
    new ResizeObserver(syncPaneButtons).observe(windows);
    select(station, false);
  }

  function routeStatus(...parts) { $('sb-route-status').replaceChildren(...parts); }
  function idleStatus() {
    const sc = SCENARIOS[S.topology];
    const focus = SESSIONS[S.graphFocus] ? seatTitle(S.graphFocus) : HUBS[S.graphFocus]?.name;
    routeStatus(...(focus ? ['Following ', bold(focus), ' · '] : []), bold(sc.room), ' · ready to replay');
  }
  function renderBoard() {
    const sc = SCENARIOS[S.topology];
    stopExchange();
    legs = exchangeLegs(sc);
    cords = findCords(legs, sc.hub);
    const live = new Set(cords.filter(c => c.pulses.length).map(c => c.seat));
    for (const b of qsa('#sb-map .seat')) {
      b.classList.toggle('on', live.has(b.dataset.id));
      b.setAttribute('aria-pressed', String(S.graphFocus === b.dataset.id));
    }
    for (const b of qsa('#sb-map .hub')) {
      const on = b.dataset.id === sc.hub;
      b.classList.toggle('on', on);
      qs('.room', b).textContent = on ? sc.room : 'no room open';
      b.setAttribute('aria-pressed', String(S.graphFocus === b.dataset.id));
    }
    for (const b of qsa('#sb-scenarios button')) b.setAttribute('aria-pressed', String(b.dataset.id === S.topology));
    layoutWires();
    renderRequest();
    idleStatus();
  }

  // ── the exchange: each hop travels its line, stage by stage
  const X = { on: false, t: 0, stage: -1, total: 0 };
  function stopExchange() {
    X.on = false;
    for (const w of wires) { w.dot.setAttribute('visibility', 'hidden'); w.path.classList.remove('live'); }
    $('sb-little-crank').removeAttribute('transform');
  }
  function finishExchange() {
    stopExchange();
    const sc = SCENARIOS[S.topology];
    const n = legs.reduce((sum, l) => sum + 1 + l.replies.length, 0);
    routeStatus(bold(sc.room), ` · ${n} messages delivered · everyone’s caught up`);
  }
  function playExchange() {
    stopExchange();
    X.total = legs.reduce((m, l) => Math.max(m, (l.replyStage ?? l.postStage) + 1), 0);
    X.t = 0;
    X.stage = -1;
    if (still()) { finishExchange(); return; }
    X.on = true;
    wake();
  }
  function onStage(stage) {
    const sc = SCENARIOS[S.topology];
    const leg = legs.find(l => l.postStage === stage || l.replyStage === stage);
    if (leg.postStage === stage) routeStatus(bold(SESSIONS[leg.from].chat[0]), ' → ' + sc.room);
    else routeStatus(sc.room + ' → ', bold(leg.replies.map(([id]) => SESSIONS[id].chat[0]).join(' + ')));
  }
  function exchangeTick(dt) {
    if (!X.on) return false;
    X.t += dt / HOP;
    const stage = Math.floor(X.t);
    if (stage >= X.total) { finishExchange(); return false; }
    if (stage !== X.stage) { X.stage = stage; onStage(stage); }
    const e = ease(X.t - stage);
    for (const w of wires) {
      const hop = w.pulses.find(p => p.stage === stage);
      w.path.classList.toggle('live', !!hop);
      w.dot.setAttribute('visibility', hop ? 'visible' : 'hidden');
      if (!hop) continue;
      const pt = w.path.getPointAtLength(w.len * (hop.inbound ? e : 1 - e));
      w.dot.setAttribute('cx', f1(pt.x));
      w.dot.setAttribute('cy', f1(pt.y));
    }
    $('sb-little-crank').setAttribute('transform', `rotate(${f1(X.t * 180)} 15 13)`);
    return true;
  }

  // ───────────────────────────────────────────────────────────── setup & access
  const copyIcon = () => svgEl('svg', { width: 12, height: 12, viewBox: '0 0 16 16', fill: 'none', stroke: 'currentColor', 'aria-hidden': 'true' },
    [svgEl('path', { d: 'M5 4V1.5h9.5V12H12' }), svgEl('rect', { x: 1.5, y: 4.5, width: 10, height: 10 })]);
  function slip(isPrompt) {
    const title = isPrompt ? (S.harness === 'CLI (uv)' ? 'Ask an agent to set up CLI (uv)' : 'Paste this prompt into ' + S.harness) : 'Install and join';
    const code = htmlEl('code');
    const copy = htmlEl('button', { type: 'button', class: 'copy' }, [copyIcon(), isPrompt ? ' Copy prompt' : ' Copy commands']);
    copy.addEventListener('click', () => copyText(code, $('sb-copy-status')));
    const node = htmlEl('div', { class: 'slip' }, [
      htmlEl('div', { class: 'slip-head' }, [htmlEl('h3', {}, [title]), copy]),
      htmlEl('pre', { class: isPrompt ? 'prompt' : 'cmds', tabindex: '0' }, [code]),
      ...(isPrompt ? [] : [htmlEl('p', { class: 'note' }, [HARNESSES[S.harness].note])])]);
    return { node, code };
  }
  let altOpen = false, promptCode = null, commandsCode = null;
  function renderSetup() {
    const promptFirst = S.harness !== 'CLI (uv)';
    $('sb-harnesses').replaceChildren(...HARNESS_ORDER.map(name => htmlEl('button', { type: 'button', 'data-act': 'harness', 'data-id': name,
      'aria-pressed': String(name === S.harness) }, [glyph(HARNESSES[name].glyph), name])));
    const first = slip(promptFirst), second = slip(!promptFirst);
    const alt = htmlEl('details', { class: 'alt' }, [htmlEl('summary', {}, [promptFirst ? 'Or run terminal commands manually' : 'Or use an agent prompt']), second.node]);
    alt.open = altOpen;
    alt.addEventListener('toggle', () => { altOpen = alt.open; });
    $('sb-slips').replaceChildren(first.node, alt);
    promptCode = promptFirst ? first.code : second.code;
    commandsCode = promptFirst ? second.code : first.code;
    syncSetup();
  }
  function syncSetup() {
    const { prompt, commands } = quickstartText();
    promptCode.textContent = prompt;
    commandsCode.textContent = commands;
    $('sb-copy-status').textContent = '';
  }
  function renderRequest() {
    const sc = SCENARIOS[S.topology];
    $('sb-request-text').textContent = `Could you send me a ${$('sb-role').value} invite for ${sc.room} on ${location.host}? I’ll join from ${S.harness}.`;
    $('sb-request-status').textContent = '';
  }
  // The clipboard where the browser lends it; where it refuses, the text is selected for the
  // visitor's own copy, and the status says which happened and why.
  async function copyText(code, statusEl) {
    try {
      await navigator.clipboard.writeText(code.textContent);
      statusEl.textContent = 'Copied.';
    } catch (err) {
      const range = document.createRange(), sel = getSelection();
      range.selectNodeContents(code);
      sel.removeAllRanges();
      sel.addRange(range);
      statusEl.textContent = 'Selected. Press ⌘C or Ctrl+C to copy (the browser kept the clipboard: ' + (err && err.message ? err.message : String(err)) + ').';
    }
  }

  // ─────────────────────────────────────────────────────────────── salon view
  $('sb-guests').replaceChildren(...Object.entries(FIGURES).map(([id, f]) => htmlEl('li', {}, [htmlEl('button', { type: 'button', 'data-act': 'guest',
    'data-id': id, 'aria-pressed': 'false' }, [glyph(f.glyph), htmlEl('span', {}, [htmlEl('strong', {}, [f.label]),
    htmlEl('small', {}, [SCENARIOS[SALON[id].scenario].room])])])])));
  const guestEl = id => qs(`.guest[data-guest="${CSS.escape(id)}"]`);
  function syncSalon() {
    for (const g of qsa('.guest')) {
      const selected = g.dataset.guest === S.guest;
      g.classList.toggle('seated', selected);
      g.setAttribute('aria-pressed', String(selected));
    }
    for (const b of qsa('#sb-guests button')) b.setAttribute('aria-pressed', String(b.dataset.id === S.guest));
  }
  /** The head of a guest in the salon's own coordinates (viewBox 0 0 1000 480). */
  function headOf(id) {
    const g = guestEl(id);
    const [hx, hy] = g.dataset.head.split(',').map(Number);
    const m = g.transform.baseVal.consolidate().matrix;
    return { x: m.a * hx + m.c * hy + m.e, y: m.b * hx + m.d * hy + m.f };
  }
  /** A speech balloon over a head. It climbs above any balloon already in its way. */
  const placedBalloons = [];
  function balloon(at, who, text, kind) {
    const box = htmlEl('div', { class: 'balloon ' + kind }, [htmlEl('span', { class: 'who' }, [who]), '“' + text + '”']);
    const bx = at.x < 200 ? '-16%' : at.x > 820 ? '-84%' : '-50%';
    box.style.left = (at.x / 10).toFixed(2) + '%';
    box.style.setProperty('--bx', bx);
    box.style.setProperty('--tail', bx.slice(1));
    $('sb-balloons').append(box);
    let lift = 0;
    for (let tries = 0; tries <= placedBalloons.length; tries++) {
      box.style.top = `calc(${(at.y / 4.8).toFixed(2)}% - ${lift.toFixed(1)}px)`;
      const r = box.getBoundingClientRect();
      const hit = placedBalloons.find(p => r.left < p.right + 8 && r.right > p.left - 8 && r.top < p.bottom + 8 && r.bottom > p.top - 8);
      if (!hit) break;
      lift += r.bottom - hit.top + 10;
    }
    placedBalloons.push(box.getBoundingClientRect());
    return box;
  }
  function leanToward(id, direction) {
    if (still()) return;
    const drawing = qs('.guest-drawing', guestEl(id));
    drawing.getAnimations().forEach(motion => motion.cancel());
    drawing.animate([
      { transform: 'rotate(0)' },
      { transform: `rotate(${direction * 3.8}deg)`, offset: .36 },
      { transform: `rotate(${direction * -.9}deg)`, offset: .72 },
      { transform: 'rotate(0)' },
    ], { duration: 540, easing: 'ease-in-out' });
  }
  const salonFlights = [];
  function speak(id, { animate }) {
    const g = SALON[id], sc = SCENARIOS[g.scenario];
    const as = SESSIONS[g.seat].chat[0], post = words(sc.legs[g.leg], g.seat);
    S.guest = id;
    const arcs = $('sb-salon-arcs');
    arcs.replaceChildren();
    $('sb-balloons').replaceChildren();
    placedBalloons.length = 0;
    salonFlights.length = 0;
    const from = headOf(id);
    balloon(from, as, post, 'post').classList.add('on');
    const answer = words(sc.legs[g.replyLeg], g.reply);
    const responder = SESSIONS[g.reply].chat[0];
    $('sb-salon-log').textContent = `${as} in ${sc.room}: ${post} ${responder}: ${answer}`;
    const to = headOf(g.to);
    const dir = Math.sign(to.x - from.x) || 1;
    const x0 = from.x + dir * 20, y0 = from.y + 30, x1 = to.x - dir * 22, y1 = to.y + 30;
    const lift = 46 + Math.abs(x1 - x0) * 0.16;
    const path = svgEl('path', { class: 'arc', d: `M${f1(x0)} ${f1(y0)}Q${f1((x0 + x1) / 2)} ${f1(Math.min(y0, y1) - lift)} ${f1(x1)} ${f1(y1)}`,
      'marker-end': 'url(#m-arrow)' });
    arcs.append(path);
    const reply = balloon(to, responder, answer, 'ack');
    const tick = svgEl('path', { class: 'tick', d: `M${f1(to.x + 18)} ${f1(to.y + 6)}l4 4l8 -9` });
    if (!animate || still()) {
      reply.classList.add('on');
      arcs.append(tick);
      return;
    }
    leanToward(id, dir);
    const letter = svgEl('g', { transform: `translate(${f1(x0)} ${f1(y0)})` }, [svgEl('use', { href: '#env', x: -11, y: -7, width: 22, height: 14 })]);
    arcs.append(letter);
    salonFlights.push({ path, letter, len: path.getTotalLength(), p: 0, reply, tick, to: g.to, dir });
    wake();
  }
  function salonTick(dt) {
    if (!salonFlights.length) return false;
    for (let i = salonFlights.length - 1; i >= 0; i--) {
      const f = salonFlights[i];
      f.p = Math.min(1, f.p + dt / (HOP * 1.6));
      const pt = f.path.getPointAtLength(ease(f.p) * f.len);
      const tilt = f.dir * (f.p - .5) * 32;
      f.letter.setAttribute('transform', `translate(${f1(pt.x)} ${f1(pt.y)}) rotate(${f1(tilt)})`);
      if (f.p >= 1) {
        f.letter.remove();
        leanToward(f.to, -f.dir);
        f.reply.classList.add('on');
        $('sb-salon-arcs').append(f.tick);
        salonFlights.splice(i, 1);
      }
    }
    return salonFlights.length > 0;
  }

  // ───────────────────────────────────────────────── the seams as plucked strings
  // A pluck at p with peak a is the Fourier series of a plucked string's triangle
  // (four harmonics), each ringing down on its own. While it rings, the CSS hairline
  // hides and an SVG path draws the moving line.
  class Seam {
    constructor(node) {
      this.el = node;
      this.path = qs('.seam-wire path', node);
      this.plucks = [];
      this.modes = null;
    }
    get width() { return this.el.clientWidth; }
    pluck(p, amp) {
      if (still()) return;
      this.plucks.push({ p: clamp(p, 0.03, 0.97), a: amp, age: 0 });
      wake();
    }
    at(s) {
      if (!this.modes) return 0;
      let y = 0;
      for (let n = 1; n <= 4; n++) y += this.modes[n] * Math.sin(n * Math.PI * s);
      return clamp(y, -12, 12); // half the 29px strip, less a pixel of stroke either side
    }
    step(dt) {
      if (!this.plucks.length && !this.modes) return false;
      const len = this.width;
      const f1hz = 1650 / Math.max(len, 1); // a longer seam rings lower, like a real string
      this.plucks = this.plucks.filter(k => {
        k.age += dt;
        return Math.abs(k.a) * Math.exp(-3.1 * k.age) > 0.08;
      });
      if (!this.plucks.length) {
        this.modes = null;
        this.path.removeAttribute('d');
        this.el.classList.remove('ringing');
        return false;
      }
      const m = [0, 0, 0, 0, 0];
      for (const k of this.plucks) {
        const den = Math.PI * Math.PI * k.p * (1 - k.p);
        for (let n = 1; n <= 4; n++) {
          m[n] += ((2 * k.a * Math.sin(n * Math.PI * k.p)) / (n * n * den)) * Math.cos(TAU * n * f1hz * k.age) * Math.exp(-(2.2 + 0.9 * n) * k.age);
        }
      }
      this.modes = m;
      const steps = Math.max(8, Math.round(len / 6));
      let d = '';
      for (let i = 0; i <= steps; i++) {
        const s = i / steps;
        d += (i ? 'L' : 'M') + f1(s * len) + ' ' + f2(14.5 + this.at(s));
      }
      this.path.setAttribute('d', d);
      this.el.classList.add('ringing');
      return true;
    }
  }
  const seams = Object.fromEntries(qsa('.seam').map(node => [node.dataset.seam, new Seam(node)]));

  // one animation loop for every moving thing, asleep whenever nothing moves
  const tickers = [];
  let raf = 0, last = 0;
  function wake() {
    if (!raf) { last = performance.now(); raf = requestAnimationFrame(frame); }
  }
  function frame(now) {
    // A frame longer than 50 ms (a background tab, a stalled device) is stepped as 50 ms,
    // so a string or a hop continues from where it was instead of leaping to its end.
    const dt = Math.min((now - last) / 1000, 0.05);
    last = now;
    let busy = false;
    for (const seam of Object.values(seams)) if (seam.step(dt)) busy = true;
    for (const tick of tickers) if (tick(dt)) busy = true;
    raf = busy ? requestAnimationFrame(frame) : 0;
  }
  tickers.push(salonTick, exchangeTick);

  // ── Perch 1 · the snail on the floor seam, a key in its shell ──────────────
  let heroInView = true;
  const snail = (() => {
    const seam = seams.floor, el = $('sb-snail'), flip = qs('.flip', el), tag = $('sb-snail-tag'), W = 84;
    const PACE = 9; // px per second: a snail's tempo, a design choice
    const s = { f: 0.2, dir: 1, inside: false };
    function place() {
      const w = seam.width;
      el.style.transform = `translate(${f1(s.f * w - W / 2)}px, ${f2(seam.at(s.f))}px)`;
      flip.setAttribute('transform', s.dir < 0 ? 'translate(84 0) scale(-1 1)' : 'translate(0 0)');
      el.style.setProperty('--snail-center', f1(s.f * w) + 'px');
    }
    el.addEventListener('click', () => {
      s.inside = !s.inside;
      el.classList.toggle('in', s.inside);
      el.classList.toggle('talk', s.inside);
      el.setAttribute('aria-pressed', String(s.inside));
      el.setAttribute('aria-label', s.inside ? 'Munari’s snail, locked in its shell. Select it to let it crawl on.' : 'Munari’s snail. Select it to lock its key in the shell.');
      tag.textContent = s.inside ? 'locked in: the keys stay in the shell' : 'the keys stay in the shell · the relay only carries sealed envelopes';
      seam.pluck(s.f, s.inside ? 2.8 : -1.8);
      wake();
    });
    return {
      place,
      tick(dt) {
        if (s.inside || still() || !heroInView) { place(); return false; }
        const w = seam.width, m = (W / 2 + 6) / w;
        s.f += (s.dir * PACE * dt) / w;
        if (s.f > 1 - m) { s.f = 1 - m; s.dir = -1; } else if (s.f < m) { s.f = m; s.dir = 1; }
        place();
        return true;
      },
    };
  })();
  tickers.push(snail.tick);

  // ── Perch 2 · the frog on the scenario bar, hopping on a dotted arc ─────────
  const frog = (() => {
    const el = $('sb-frog'), flip = qs('.flip', el), trail = qs('#sb-frog-trail path'), seam = seams.modes, FW = 40, FH = 26;
    const s = { x: 0, y: 0, placed: false, hop: null, face: 1, onSeam: true };
    function target() {
      const b = qs('#sb-scenarios [aria-pressed="true"]'), bar = $('sb-scenarios');
      return { x: b.offsetLeft + 10, y: b.offsetTop + b.offsetHeight, onSeam: b.offsetTop + b.offsetHeight >= bar.offsetHeight - 1 };
    }
    function draw(lift = 0) {
      const ride = s.onSeam && !s.hop ? seam.at((s.x + FW / 2) / Math.max(seam.width, 1)) : 0;
      el.style.transform = `translate(${f1(s.x)}px, ${f1(s.y - FH - lift + ride)}px)`;
      flip.setAttribute('transform', s.face < 0 ? 'translate(40 0) scale(-1 1)' : 'translate(0 0)');
    }
    function go(animate) {
      const t = target();
      if (!animate || still() || !s.placed) {
        Object.assign(s, { x: t.x, y: t.y, onSeam: t.onSeam, placed: true, hop: null });
        draw();
        return;
      }
      const dist = Math.hypot(t.x - s.x, t.y - s.y);
      if (dist < 1) return;
      s.face = t.x >= s.x ? 1 : -1;
      const h = clamp(dist * 0.16, 16, 44);
      s.hop = { x0: s.x, y0: s.y, x1: t.x, y1: t.y, h, p: 0, dur: 0.42 + Math.min(dist, 1000) / 2000, onSeam: t.onSeam };
      const cx = (s.x + t.x) / 2 + FW / 2, top = Math.min(s.y, t.y) - FH / 2 - 2 * h;
      trail.setAttribute('d', `M${f1(s.x + FW / 2)} ${f1(s.y - 4)}Q${f1(cx)} ${f1(top)} ${f1(t.x + FW / 2)} ${f1(t.y - 4)}`);
      trail.classList.add('on');
      wake();
    }
    el.addEventListener('click', () => {
      acts.topology({ id: SCENARIO_ORDER[(SCENARIO_ORDER.indexOf(S.topology) + 1) % SCENARIO_ORDER.length] }, { keepFocus: true });
    });
    return {
      go,
      tick(dt) {
        if (!s.hop) { if (s.placed) draw(); return false; }
        const H = s.hop;
        H.p = Math.min(1, H.p + dt / H.dur);
        const e = ease(H.p);
        s.x = lerp(H.x0, H.x1, e);
        s.y = lerp(H.y0, H.y1, e);
        draw(H.h * Math.sin(e * Math.PI));
        if (H.p >= 1) {
          s.hop = null;
          s.onSeam = H.onSeam;
          trail.classList.remove('on');
          if (s.onSeam) seam.pluck((s.x + FW / 2) / seam.width, 2.4);
          el.classList.remove('blink');
          void el.offsetWidth; // restart the blink if the last one is still running
          el.classList.add('blink');
          draw();
        }
        return true;
      },
    };
  })();
  tickers.push(frog.tick);

  // ── Perch 3 · the colour wheel on its two legs above the setup: spin it to seat an agent
  const WHEEL_FILL = { 'Claude Code': 'hatch', Codex: 'dots', 'CLI (uv)': VERM, 'Claude Desktop': TERRA, ChatGPT: TURQ, Antigravity: PENCIL, Cursor: OCHRE };
  const wheel = (() => {
    const el = $('sb-wheel'), spinner = $('sb-wheel-spinner'), tag = $('sb-wheel-tag'), seam = seams.trays;
    const N = HARNESS_ORDER.length, A = TAU / N, R = 17, C = [24, 22], W = 48;
    const pt = (a, r = R) => [C[0] + r * Math.sin(a), C[1] - r * Math.cos(a)];
    spinner.replaceChildren(...HARNESS_ORDER.flatMap((name, k) => {
      const [x0, y0] = pt(k * A), [x1, y1] = pt((k + 1) * A), fill = WHEEL_FILL[name];
      const wedge = `M${C[0]} ${C[1]}L${f2(x0)} ${f2(y0)}A${R} ${R} 0 0 1 ${f2(x1)} ${f2(y1)}Z`;
      if (fill === 'hatch') {
        let lines = '';
        for (let i = 1; i <= 4; i++) {
          const [ax, ay] = pt(k * A + (A * i) / 5, 5), [bx, by] = pt(k * A + (A * i) / 5, R - 1);
          lines += `M${f2(ax)} ${f2(ay)}L${f2(bx)} ${f2(by)}`;
        }
        return [svgEl('path', { d: wedge, fill: PAPER }), svgEl('path', { d: lines, stroke: INK, 'stroke-width': .6 })];
      }
      if (fill === 'dots') {
        let dots = '';
        for (let i = 0; i < 9; i++) {
          const [dx, dy] = pt(k * A + A * (0.2 + 0.6 * ((i * 0.618) % 1)), 5 + ((i * 11) % (R - 6)));
          dots += `M${f2(dx)} ${f2(dy)}h0`;
        }
        return [svgEl('path', { d: wedge, fill: STONE }), svgEl('path', { d: dots, stroke: INK, 'stroke-width': 1.1, 'stroke-linecap': 'round' })];
      }
      return [svgEl('path', { d: wedge, fill })];
    }), svgEl('path', { d: HARNESS_ORDER.map((_, k) => { const [x, y] = pt(k * A); return `M${C[0]} ${C[1]}L${f2(x)} ${f2(y)}`; }).join(''),
      stroke: INK, 'stroke-width': .7 }));
    const s = { rot: 0, w: 0, v: 0, mode: 'idle', target: 0, pick: false, f: 0.33 };
    const nearest = k => {
      let t = -(k + 0.5) * A;
      while (t - s.rot > Math.PI) t -= TAU;
      while (s.rot - t > Math.PI) t += TAU;
      return t;
    };
    const under = () => Math.floor((((-s.rot) % TAU + TAU) % TAU) / A) % N;
    function layout() {
      const l = $('sb-quick-left').getBoundingClientRect(), r = $('sb-quick-right').getBoundingClientRect(), sr = seam.el.getBoundingClientRect();
      const side = r.top < l.bottom - 1; // the two columns stand side by side
      const x = side ? (l.right + r.left) / 2 : sr.right - W;
      s.f = clamp((x - sr.left) / Math.max(sr.width, 1), 0.02, 0.98);
      draw();
    }
    function draw() {
      spinner.setAttribute('transform', `rotate(${f2((s.rot * 180) / Math.PI)} ${C[0]} ${C[1]})`);
      el.style.transform = `translate(${f1(s.f * seam.width - W / 2)}px, ${f2(seam.at(s.f))}px)`;
      el.classList.toggle('right-edge', s.f > 0.85);
    }
    function choose(k) {
      const name = HARNESS_ORDER[k];
      tag.textContent = `seated: ${name}`;
      el.classList.add('talk');
      seam.pluck(s.f, 2.2);
      acts.harness({ id: name }, { from: 'wheel' });
    }
    el.addEventListener('mouseleave', () => el.classList.remove('talk'));
    el.addEventListener('click', () => {
      if (still()) {
        const k = (HARNESS_ORDER.indexOf(S.harness) + 1) % N;
        s.rot = nearest(k);
        draw();
        choose(k);
        return;
      }
      if (s.mode === 'spin') return;
      s.w = 10 + Math.random() * 8;
      s.mode = 'spin';
      s.pick = true;
      wake();
    });
    return {
      layout,
      turnTo(name) {
        const k = HARNESS_ORDER.indexOf(name);
        if (k < 0) throw new Error(`wheel.turnTo: ${name} is not a harness`);
        if (s.mode === 'spin') return;
        if (still()) { s.rot = nearest(k); draw(); return; }
        s.target = nearest(k);
        s.mode = 'settle';
        s.pick = false;
        wake();
      },
      snap(name) { s.rot = nearest(HARNESS_ORDER.indexOf(name)); draw(); },
      tick(dt) {
        if (s.mode === 'spin') {
          s.rot += s.w * dt;
          s.w *= Math.exp(-1.3 * dt);
          if (s.w < 1.1) { s.mode = 'settle'; s.target = nearest(under()); s.v = s.w; }
        } else if (s.mode === 'settle') {
          // a critically damped spring onto the middle of the chosen sector
          const k = 60, c = 2 * Math.sqrt(k);
          s.v += (k * (s.target - s.rot) - c * s.v) * dt;
          s.rot += s.v * dt;
          if (Math.abs(s.target - s.rot) < 0.002 && Math.abs(s.v) < 0.02) {
            s.rot = s.target;
            s.mode = 'idle';
            if (s.pick) choose(under());
            s.pick = false;
          }
        }
        draw();
        return s.mode !== 'idle';
      },
    };
  })();
  tickers.push(wheel.tick);

  // ── Perch 4 · two butterflies on the last seam ─────────────────────────────
  const flutter = (() => {
    const seam = seams.foot, trails = qsa('#sb-bfly-trail path');
    const flies = qsa('.bfly').map((el, i) => ({ el, i, f: [0.74, 0.8][i], hop: null }));
    function place(b, lift = 0, sway = 0) {
      const ride = b.hop ? 0 : seam.at(b.f);
      b.el.style.transform = `translate(${f1(b.f * seam.width - 15 + sway)}px, ${f1(-lift + ride)}px)`;
    }
    function pick(from) {
      let f;
      do { f = 0.06 + Math.random() * 0.88; } while (Math.abs(f - from) < 0.14);
      return f;
    }
    function takeOff() {
      if (flies.some(b => b.hop)) return;
      for (const b of flies) {
        const to = pick(b.f);
        if (still()) { b.f = to; place(b); continue; }
        const dx = Math.abs(to - b.f) * seam.width;
        b.hop = { f0: b.f, f1: to, p: 0, dur: 1.1 + dx / 900 + b.i * 0.18, h: clamp(dx * 0.12, 26, 70) };
        const x0 = b.f * seam.width, x1 = to * seam.width;
        trails[b.i].setAttribute('d', `M${f1(x0)} -12Q${f1((x0 + x1) / 2)} ${f1(-12 - 2 * b.hop.h)} ${f1(x1)} -12`);
        trails[b.i].classList.add('on');
        b.el.classList.add('flying');
      }
      wake();
    }
    for (const b of flies) b.el.addEventListener('click', takeOff);
    return {
      layout() { for (const b of flies) place(b); },
      tick(dt) {
        let busy = false;
        for (const b of flies) {
          if (!b.hop) { place(b); continue; }
          busy = true;
          const H = b.hop;
          H.p = Math.min(1, H.p + dt / H.dur);
          const e = ease(H.p);
          b.f = lerp(H.f0, H.f1, e);
          place(b, H.h * Math.sin(e * Math.PI), Math.sin(H.p * TAU * 2.5) * 5 * Math.sin(e * Math.PI));
          if (H.p >= 1) {
            b.hop = null;
            b.el.classList.remove('flying');
            trails[b.i].classList.remove('on');
            seam.pluck(b.f, 1.6);
          }
        }
        return busy;
      },
    };
  })();
  tickers.push(flutter.tick);

  // ── Perch 5 · the snail and the rubber stamp in Open your room ──────────────
  // The way in is the Relay tab: an invite pasted here goes to its redeem field, which reads it
  // as it reads any other, and the tab opens on it.
  function openRoom() {
    const given = $('sb-invite').value.trim();
    if (given) {
      $('open-token').value = given;
      $('open-token').dispatchEvent(new Event('input'));
    }
    location.hash = '#relay';
  }
  const stamp = (() => {
    const sled = $('sb-stamp-sled'), press = $('sb-stamp-press'), mark = $('sb-postmark'), caption = $('sb-stamp-label');
    const TRAVEL = 192, DUR = 1.5; // the envelope ends under the stamp; seconds for the whole act
    const s = { t: 1, on: false };
    function draw() {
      const travel = Math.min(1, s.t / 0.62), glide = travel * travel * (3 - 2 * travel);
      const pressT = clamp((s.t - 0.62) / 0.38, 0, 1);
      sled.setAttribute('transform', `translate(${f1(TRAVEL * glide)} 0)`);
      press.setAttribute('transform', `translate(0 ${f1(15 * Math.sin(pressT * Math.PI))})`);
      mark.setAttribute('opacity', s.t > 0.79 ? '1' : '0');
    }
    function done() {
      caption.textContent = 'Stamped · your room opens on the Relay tab ↗';
      $('sb-stamp-status').textContent = 'Stamped. Opening the Relay tab.';
      openRoom();
    }
    $('sb-stamp').addEventListener('click', () => {
      caption.textContent = 'Carrying your invite…';
      if (still()) { s.t = 1; draw(); done(); return; }
      s.t = 0;
      s.on = true;
      wake();
    });
    s.t = 0;
    draw();
    return {
      tick(dt) {
        if (!s.on) return false;
        s.t = Math.min(1, s.t + dt / DUR);
        draw();
        if (s.t >= 1) { s.on = false; done(); return false; }
        return true;
      },
    };
  })();
  tickers.push(stamp.tick);

  // ─────────────────────────────────────────────────────────────────── actions
  let boardInView = false, pendingPlay = true;
  let guestJump = 0;
  function cancelGuestJump() {
    clearTimeout(guestJump);
    guestJump = 0;
  }
  // Another selection or manual scrolling takes precedence over the planned jump.
  for (const type of ['pointerdown', 'keydown', 'wheel', 'touchstart']) {
    page.addEventListener(type, cancelGuestJump, { capture: true, passive: true });
  }

  function requestPlay() {
    if (boardInView) { pendingPlay = false; playExchange(); } else pendingPlay = true;
  }
  function focusPressed(control, id) {
    const pressed = qs(`[data-act="${control}"][data-id="${CSS.escape(id)}"]`);
    if (pressed) pressed.focus({ preventScroll: true });
  }
  function explore(topology, focus, control, id, o = {}) {
    cancelGuestJump();
    S.guest = null;
    salonFlights.length = 0;
    $('sb-salon-arcs').replaceChildren();
    $('sb-balloons').replaceChildren();
    syncSalon();
    S.topology = topology;
    S.graphFocus = focus;
    renderBoard();
    syncSetup();
    frog.go(true);
    if (!o.keepFocus) focusPressed(control, id);
    requestPlay();
  }
  function exploreSeat(seat, control, id) {
    const topology = includesSession(SCENARIOS[S.topology], seat) ? S.topology : SCENARIO_ORDER.find(k => includesSession(SCENARIOS[k], seat));
    explore(topology, seat, control, id);
  }
  function seat(name, o = {}) {
    S.harness = name;
    renderSetup();
    renderRequest();
    syncSalon();
    if (o.from !== 'wheel') wheel.turnTo(name);
    if (o.focus) focusPressed('harness', name);
  }

  const acts = {
    topology(d, o = {}) {
      if (!Object.hasOwn(SCENARIOS, d.id)) return;
      explore(d.id, null, 'topology', d.id, o);
    },
    harness(d, o = {}) {
      if (!Object.hasOwn(HARNESSES, d.id)) return;
      seat(d.id, { from: o.from, focus: !o.from });
    },
    session(d) {
      if (Object.hasOwn(SESSIONS, d.id)) exploreSeat(d.id, 'session', d.id);
    },
    location(d) {
      const loc = LOCATIONS.find(l => l.id === d.id);
      if (!loc) return;
      const seats = new Set(legs.flatMap(l => [l.from, ...l.replies.map(([id]) => id)]));
      const pick = loc.sessions.find(x => seats.has(x.id)) || loc.sessions[0];
      exploreSeat(pick.id, 'location', d.id);
    },
    hub(d) {
      if (!Object.hasOwn(HUBS, d.id)) return;
      const topology = SCENARIOS[S.topology].hub === d.id ? S.topology : SCENARIO_ORDER.find(k => SCENARIOS[k].hub === d.id);
      explore(topology, d.id, 'hub', d.id);
    },
    /** A guest in the salon: it says its line, the room answers, it takes the seat in
        the setup, and the switchboard turns to the room the line came from. */
    guest(d) {
      const g = SALON[d.id];
      if (!g) return;
      speak(d.id, { animate: true });
      const harness = FIGURES[d.id].harness;
      if (harness) seat(harness);
      else syncSalon();
      pendingPlay = false;
      S.topology = g.scenario;
      S.graphFocus = g.seat;
      renderBoard();
      syncSetup();
      frog.go(true);
      cancelGuestJump();
      const follow = () => {
        guestJump = 0;
        const tab = qs('#sb-scenarios [aria-pressed="true"]');
        const scroller = $('sb-map-scroll'), cord = qs('#sb-wires .followed');
        if (cord && scroller.scrollWidth > scroller.clientWidth) {
          const wire = cord.getBoundingClientRect();
          scroller.scrollLeft += wire.left + wire.width / 2 - scroller.getBoundingClientRect().left - scroller.clientWidth / 2;
        }
        tab.focus({ preventScroll: true });
        tab.scrollIntoView({ behavior: still() ? 'auto' : 'smooth', block: 'start' });
        requestPlay();
      };
      // The guest says its line before the page follows it down: the letter's 1.12 s flight
      // (HOP × 1.6) and about half a second to read the answer, a tempo chosen for the eye.
      if (still()) follow();
      else guestJump = setTimeout(follow, FOLLOW_MS);
    },
  };

  // In-page jumps scroll by hand: the address names tabs, not places on a tab.
  function jumpTo(id) {
    const target = $(id);
    target.scrollIntoView({ behavior: still() ? 'auto' : 'smooth', block: 'start' });
    if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
    target.focus({ preventScroll: true });
  }
  page.addEventListener('click', e => {
    const jump = e.target.closest('[data-jump]');
    if (jump) {
      jumpTo(jump.dataset.jump);
      return;
    }
    const t = e.target.closest('[data-act]');
    if (!t || !Object.hasOwn(acts, t.dataset.act)) return;
    e.preventDefault();
    acts[t.dataset.act]({ id: t.dataset.id });
  });
  for (const g of qsa('.guest')) {
    g.addEventListener('click', () => acts.guest({ id: g.dataset.guest }));
    g.addEventListener('keydown', e => {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      e.preventDefault();
      acts.guest({ id: g.dataset.guest });
    });
  }
  $('sb-replay').addEventListener('click', playExchange);
  $('sb-copy-request').addEventListener('click', () => copyText($('sb-request-text'), $('sb-request-status')));
  $('sb-role').addEventListener('change', renderRequest);
  $('sb-handle').addEventListener('input', syncSetup);
  $('sb-invite').addEventListener('input', () => {
    syncSetup();
    const value = $('sb-invite').value;
    $('sb-invite').removeAttribute('aria-invalid');
    $('sb-invite-status').textContent = !value.trim() ? 'Paste an invite to include it in your setup, or open it on the Relay tab.'
      : inviteToken(value) ? 'Invite added to the prompt and the terminal commands.' : 'Use a bare nm1_ code, or a join link with the code after #.';
  });
  function prepare() {
    if (!inviteToken($('sb-invite').value)) {
      $('sb-invite-status').textContent = 'Enter an nm1_ code or a join link to prepare your setup.';
      $('sb-invite').setAttribute('aria-invalid', 'true');
      $('sb-invite').focus();
      return;
    }
    syncSetup();
    $('sb-setup').scrollIntoView({ behavior: still() ? 'auto' : 'smooth', block: 'start' });
    focusPressed('harness', S.harness);
  }
  $('sb-prepare').addEventListener('click', prepare);
  $('sb-open').addEventListener('click', openRoom);
  // Enter in the invite field opens the room, as the Relay tab's own field would.
  $('sb-invite').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); openRoom(); } });

  // ─────────────────────────────────────────────────────────────────── start
  initResearchStage();
  buildBoard();
  renderBoard();
  renderSetup();
  syncSalon();
  function layout() {
    layoutWires();
    frog.go(false);
    wheel.layout();
    snail.place();
    flutter.layout();
    // Balloons climb in pixels: re-stack them for the new width, unless a reply is in flight
    if (S.guest && !salonFlights.length) speak(S.guest, { animate: false });
  }
  layout();
  wheel.snap(S.harness);
  // Positions on the seams follow the page's width; the wires follow the board's own box.
  let laidOutWidth = document.body.clientWidth;
  new ResizeObserver(entries => {
    const w = entries[0].contentRect.width;
    if (w === laidOutWidth) return;
    laidOutWidth = w;
    layout();
  }).observe(document.body);
  new ResizeObserver(() => layoutWires()).observe($('sb-map'));
  new IntersectionObserver(entries => {
    heroInView = entries[0].isIntersecting;
    if (heroInView) wake();
  }).observe($('sb-stage'));
  // The exchange plays the first time a third of the board is on screen, and again whenever
  // a room is chosen while the board is in view.
  new IntersectionObserver(entries => {
    boardInView = entries[0].isIntersecting;
    if (boardInView && pendingPlay) { pendingPlay = false; playExchange(); }
  }, { threshold: 0.35 }).observe($('sb-map-scroll'));
  STILL.addEventListener('change', () => { if (still() && X.on) finishExchange(); wake(); });
  return {
    // The tab shows again: its seams and board take the page's width as it is now. Asked for
    // a room, the board turns to it and comes into view; asked for a place, the page goes there.
    show(to) {
      layout();
      wake();
      if (to && Object.hasOwn(SCENARIOS, to.scenario || '')) {
        acts.topology({ id: to.scenario });
        $('sb-board').scrollIntoView({ behavior: still() ? 'auto' : 'smooth', block: 'start' });
      } else if (to && to.jump && page.contains($(to.jump))) jumpTo(to.jump);
    },
  };
}
