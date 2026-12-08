
/* ============================================================
   SHARED SHELL + ART
   ============================================================ */

const FAVICON =
  '<link rel="icon" href="data:image/svg+xml,' +
  '%3Csvg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 32 32%27%3E' +
  '%3Crect width=%2732%27 height=%2732%27 rx=%277%27 fill=%27%232f7bf2%27/%3E' +
  '%3Cg fill=%27%23ffffff%27%3E%3Crect x=%2711%27 y=%275%27 width=%2710%27 height=%273%27/%3E' +
  '%3Crect x=%278%27 y=%278%27 width=%2716%27 height=%2716%27 rx=%272%27/%3E%3C/g%3E' +
  '%3Cg fill=%27%232f7bf2%27%3E%3Crect x=%2712%27 y=%2713%27 width=%273%27 height=%275%27/%3E' +
  '%3Crect x=%2718%27 y=%2713%27 width=%273%27 height=%275%27/%3E%3C/g%3E%3C/svg%3E">';

const FONTS =
  '<link rel="preconnect" href="https://api.fontshare.com">' +
  '<link rel="preconnect" href="https://cdn.fontshare.com" crossorigin>' +
  '<link rel="preconnect" href="https://fonts.googleapis.com">' +
  '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>' +
  '<link href="https://api.fontshare.com/v2/css?f%5B%5D=general-sans@400,500,600,700&display=swap" rel="stylesheet">' +
  '<link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@400;500&family=Pixelify+Sans:wght@400;500&display=swap" rel="stylesheet">';

const JK_STYLE = "__CSS__";

/* Flags motion before first paint so entrance states never flash. */
const MOTION_FLAG =
  "<script>(function(){var d=document.documentElement;" +
  "try{var t=localStorage.getItem('cd.theme');if(t==='dark'||t==='light')d.setAttribute('data-theme',t)}catch(e){}" +
  "try{if(matchMedia('(prefers-reduced-motion: no-preference)').matches)d.classList.add('motion')}catch(e){}})()</script>";

/* Light/dark switch. Both glyphs ship; CSS shows the one for the theme you would switch to. */
const THEME_TOGGLE =
  '<button class="theme-t" type="button" data-theme-toggle aria-label="Switch colour theme">' +
  '<svg class="i-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"/></svg>' +
  '<svg class="i-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/></svg>' +
  "</button>";

const HEAD = FONTS + FAVICON + MOTION_FLAG + "<style>" + JK_STYLE + "</style>";

/* ---------- brand mark ---------- */
const BRAND_MARK =
  '<span class="mk" aria-hidden="true">' +
  '<svg viewBox="0 0 32 32" width="28" height="28">' +
  '<rect width="32" height="32" rx="7" fill="#2f7bf2"/>' +
  '<rect x="11" y="5" width="10" height="3" fill="#fff" opacity=".5"/>' +
  '<rect x="8" y="8" width="16" height="16" rx="2" fill="#fff"/>' +
  '<rect x="12" y="13" width="3" height="5" fill="#2f7bf2"/>' +
  '<rect x="18" y="13" width="3" height="5" fill="#2f7bf2"/>' +
  "</svg></span>";

/* ---------- pixel characters ---------- */
/* Each species is a 20 × 20 grid: one flat fill, square steps, two tall eyes. */
const SPECIES = {
  can: {
    ink: "#2f7bf2",
    body: [
      [7, 2, 6, 1],
      [6, 3, 8, 1],
      [5, 4, 10, 2],
      [4, 6, 12, 9],
      [5, 15, 10, 2],
      [7, 17, 6, 1],
    ],
    eyes: [[7, 8], [11, 8]],
  },
  folder: {
    ink: "#894ef0",
    body: [
      [4, 3, 5, 1],
      [4, 4, 5, 1],
      [3, 5, 14, 2],
      [3, 7, 14, 9],
      [4, 16, 12, 1],
    ],
    eyes: [[7, 9], [11, 9]],
  },
  stack: {
    ink: "#fb7c01",
    body: [
      [4, 4, 12, 3],
      [3, 7, 14, 4],
      [5, 11, 10, 4],
      [6, 15, 3, 1],
      [11, 15, 3, 1],
    ],
    eyes: [[7, 8], [11, 8]],
  },
  dome: {
    ink: "#10a760",
    body: [
      [9, 1, 2, 2],
      [6, 3, 8, 2],
      [3, 5, 14, 3],
      [2, 8, 16, 5],
      [3, 13, 14, 2],
      [5, 15, 10, 1],
    ],
    eyes: [[7, 8], [11, 8]],
  },
};

function spriteRects(cells, y, h) {
  let out = "";
  for (const cell of cells) {
    out +=
      '<rect x="' + cell[0] + '" y="' + (y || cell[1]) + '" width="' +
      cell[2] + '" height="' + (h || cell[3]) + '"/>';
  }
  return out;
}

function sprite(species, label, size, extra) {
  const def = SPECIES[species] || SPECIES.can;
  let body = "";
  for (const cell of def.body) {
    body +=
      '<rect x="' + cell[0] + '" y="' + cell[1] + '" width="' + cell[2] +
      '" height="' + cell[3] + '"/>';
  }
  let eyes = "";
  for (const eye of def.eyes) {
    eyes += '<rect x="' + eye[0] + '" y="' + eye[1] + '" width="2" height="3" fill="#fff"/>';
  }
  return (
    '<shell-sprite species="' + species + '" label="' + label + '"' +
    (size ? ' style="--sprite-size:' + size + ";--sprite-ink:" + def.ink + '"' : ' style="--sprite-ink:' + def.ink + '"') +
    (extra || "") + ">" +
    '<svg viewBox="0 0 20 20" shape-rendering="crispEdges" aria-hidden="true">' +
    '<g data-body fill="currentColor">' + body +
    '<g data-gaze><g data-eyes>' + eyes + "</g></g>" +
    "</g></svg></shell-sprite>"
  );
}

/* ---------- pixel scenery ---------- */
/* Coarse stepped landscapes drawn as rects so they stay sharp at any width. */
function sceneSky() {
  // Every fill carries a class so the night palette can recolour it in CSS.
  return (
    '<svg class="sky" viewBox="0 0 1200 700" preserveAspectRatio="xMidYMax slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect class="k-s0" width="1200" height="700" fill="#29a9f2"/>' +
    '<rect class="k-s1" y="0" width="1200" height="300" fill="#5ec2f7"/>' +
    '<rect class="k-s2" y="0" width="1200" height="170" fill="#79d0f9"/>' +
    '<rect class="k-g0" x="0" y="586" width="1200" height="114" fill="#8ed24a"/>' +
    '<rect class="k-g1" x="0" y="586" width="1200" height="12" fill="#a9de6d"/>' +
    '<rect class="k-g2" x="0" y="636" width="1200" height="64" fill="#5aa32c"/>' +
    '<rect class="k-g3" x="150" y="614" width="320" height="22" fill="#68b42f"/>' +
    '<rect class="k-g3" x="700" y="622" width="380" height="18" fill="#68b42f"/>' +
    '<rect class="k-g4" x="40" y="660" width="140" height="14" fill="#4a8f22"/>' +
    '<rect class="k-g4" x="900" y="664" width="200" height="12" fill="#4a8f22"/>' +
    '<rect class="k-s3" y="696" width="1200" height="4" fill="#1f93d8"/>' +
    "</svg>" +
    '<svg class="cloud-layer" data-loop viewBox="0 0 1200 120" preserveAspectRatio="xMidYMin slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<g class="stars">' + pixelStars(1200, 110, 26, 7) + "</g>" +
    '<g class="clouds far k-cf" fill="#a8e0fc">' + skyClouds(-300, 0.6, 4) + skyClouds(-1500, 0.6, 4) + "</g>" +
    '<g class="clouds k-cn" fill="#ffffff">' + skyClouds(0) + skyClouds(-1200) + "</g>" +
    "</svg>"
  );
}

/* Deterministic star field: small squares that only show in the night palette. */
function pixelStars(w, h, count, seed) {
  let x = seed * 9301 + 49297;
  const rand = () => {
    x = (x * 9301 + 49297) % 233280;
    return x / 233280;
  };
  let out = "";
  for (let i = 0; i < count; i++) {
    const size = rand() > 0.8 ? 4 : 2;
    out +=
      '<rect x="' + Math.round(rand() * (w - 4)) + '" y="' + Math.round(rand() * (h - 4)) +
      '" width="' + size + '" height="' + size + '" style="--d:' + (rand() * 4).toFixed(2) + 's"/>';
  }
  return out;
}

/* Blocky clouds for the sky scene; drawn on whole units so they stay crisp. */
function skyClouds(dx, scale, dy) {
  const k = scale || 1;
  const oy = dy || 0;
  const shapes = [
    [90, 18, [[16, 0, 40, 10], [6, 10, 64, 12], [0, 22, 84, 12]]],
    [520, 8, [[10, 0, 30, 8], [0, 8, 56, 10]]],
    [700, 22, [[20, 0, 44, 12], [8, 12, 76, 12], [0, 24, 100, 12]]],
  ];
  let out = "";
  for (const [x, y, rects] of shapes) {
    for (const r of rects) {
      out +=
        '<rect x="' + Math.round(x * k + dx + r[0] * k) + '" y="' + Math.round(y * k + oy + r[1] * k) +
        '" width="' + Math.round(r[2] * k) + '" height="' + Math.round(r[3] * k) + '"/>';
    }
  }
  return out;
}

/* Closing scene: a pixel harbour. Crest rows move at different speeds for depth,
   glints blink on the water, two boats ride the swell, and birds cross the sky.
   Each loop row is drawn twice, 1200 units apart, so a 1200-unit drift is seamless. */
function crestRow(y, h, len, gap, seed, cls) {
  let x = seed * 7919;
  const rand = () => {
    x = (x * 9301 + 49297) % 233280;
    return x / 233280;
  };
  let cells = "";
  let cursor = Math.round(rand() * gap);
  while (cursor < 1200) {
    const l = Math.round(len * (0.6 + rand() * 0.8));
    const w = Math.min(l, 1200 - cursor);
    cells += '<rect x="' + cursor + '" y="' + y + '" width="' + w + '" height="' + h + '"/>';
    cells += '<rect x="' + (cursor - 1200) + '" y="' + y + '" width="' + w + '" height="' + h + '"/>';
    cursor += l + Math.round(gap * (0.6 + rand() * 0.9));
  }
  return '<g class="crest ' + cls + '">' + cells + "</g>";
}

function pixelDisc(cx, cy, r, cell) {
  let out = "";
  for (let y = -r; y < r; y += cell) {
    const mid = y + cell / 2;
    const half = Math.floor(Math.sqrt(r * r - mid * mid) / cell) * cell;
    if (half > 0) out += '<rect x="' + (cx - half) + '" y="' + (cy + y) + '" width="' + half * 2 + '" height="' + cell + '"/>';
  }
  return out;
}

function boat(x, y, k, cls) {
  const r = (dx, dy, w, h, c) =>
    '<rect class="' + c + '" x="' + (x + dx * k) + '" y="' + (y + dy * k) + '" width="' + w * k + '" height="' + h * k + '"/>';
  return (
    '<g class="boat ' + cls + '">' +
    r(10, 0, 3, 40, "k-mast") +
    r(13, 4, 4, 30, "k-sail") + r(17, 10, 6, 24, "k-sail") + r(23, 18, 6, 16, "k-sail") +
    r(4, 6, 6, 28, "k-sail2") + r(0, 18, 4, 16, "k-sail2") +
    r(-4, 40, 40, 6, "k-hull") + r(0, 46, 32, 5, "k-hull2") +
    r(-6, 52, 44, 3, "k-wake") +
    "</g>"
  );
}

function bird(x, y) {
  return (
    '<g transform="translate(' + x + " " + y + ')"><g class="bird">' +
    '<rect x="0" y="4" width="4" height="4"/><rect x="4" y="0" width="4" height="4"/>' +
    '<rect x="8" y="4" width="4" height="4"/><rect x="12" y="0" width="4" height="4"/>' +
    '<rect x="16" y="4" width="4" height="4"/></g></g>'
  );
}

function sceneCoast() {
  let glints = "";
  const spots = [[140, 330], [330, 410], [520, 300], [610, 470], [760, 350], [880, 440], [1010, 310], [1100, 500], [240, 520], [690, 540]];
  spots.forEach(([gx, gy], i) => {
    glints += '<rect x="' + gx + '" y="' + gy + '" width="6" height="4" style="--d:' + (i * 0.47).toFixed(2) + 's"/>';
  });
  return (
    '<svg class="coast" data-loop viewBox="0 0 1200 560" preserveAspectRatio="xMidYMid slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect class="k-c0" width="1200" height="560" fill="#5ec2f7"/>' +
    '<rect class="k-c1" width="1200" height="200" fill="#7fd0f9"/>' +
    '<rect class="k-c2" width="1200" height="110" fill="#9ddcfb"/>' +
    '<g class="stars">' + pixelStars(1200, 220, 46, 3) + "</g>" +
    '<g class="k-halo" fill="#fff6cf">' + pixelDisc(930, 128, 64, 8) + "</g>" +
    '<g class="k-sun" fill="#fff1a8">' + pixelDisc(930, 128, 40, 8) + "</g>" +
    '<g class="k-moon-cut" fill="#16294a">' + pixelDisc(948, 116, 32, 8) + "</g>" +
    '<g class="clouds k-cn" fill="#ffffff" opacity=".9">' + skyClouds(0, 1, 40) + skyClouds(-1200, 1, 40) + "</g>" +
    '<g class="birds k-bird" fill="#2a6d9c">' + bird(0, 70) + bird(46, 92) + bird(-38, 104) + "</g>" +
    '<rect class="k-w0" y="250" width="1200" height="130" fill="#2ea0e2"/>' +
    '<rect class="k-hz" y="250" width="1200" height="4" fill="#8fd6f8"/>' +
    '<rect class="k-w1" y="380" width="1200" height="120" fill="#1a8fd1"/>' +
    '<rect class="k-w2" y="500" width="1200" height="60" fill="#1279b4"/>' +
    crestRow(276, 3, 26, 70, 1, "r1") +
    crestRow(318, 4, 44, 90, 2, "r2") +
    boat(984, 300, 1.1, "far") +
    crestRow(364, 5, 70, 120, 3, "r3") +
    crestRow(412, 6, 110, 150, 4, "r4") +
    boat(150, 300, 1.7, "near") +
    crestRow(458, 8, 160, 190, 5, "r5") +
    crestRow(520, 8, 220, 220, 6, "r6") +
    '<g class="glints">' + glints + "</g>" +
    "</svg>"
  );
}

/* Masked "7d" filled with a meadow. Glyphs are drawn as pixel cells rather than
   text so they cannot be mis-shaped by font loading, and the fill stays a single
   strong blue so no stroke disappears against the white page. */
const TERM_GLYPHS = {
  "7": [
    "11111111",
    "11111111",
    "00000011",
    "00000110",
    "00001100",
    "00001100",
    "00011000",
    "00011000",
    "00011000",
  ],
  d: [
    "0000011",
    "0000011",
    "0000011",
    "0111111",
    "1100011",
    "1100011",
    "1100011",
    "1111111",
    "0111110",
  ],
};

function maskedTerm() {
  const cell = 36;
  const y0 = 2;
  let cells = "";
  let cursor = 168;
  for (const key of ["7", "d"]) {
    const rows = TERM_GLYPHS[key];
    rows.forEach((row, ry) => {
      let runStart = -1;
      for (let rx = 0; rx <= row.length; rx++) {
        const on = row[rx] === "1";
        if (on && runStart < 0) runStart = rx;
        if (!on && runStart >= 0) {
          cells +=
            '<rect x="' + (cursor + runStart * cell) + '" y="' + (y0 + ry * cell) +
            '" width="' + (rx - runStart) * cell + '" height="' + cell + '" style="--r:' + ry + '"/>';
          runStart = -1;
        }
      }
    });
    cursor += 8 * cell + 40;
  }

  return (
    '<svg class="mask-word" data-reveal viewBox="0 0 860 330" role="img" aria-label="Seven days, fixed">' +
    '<defs><mask id="termMask" maskUnits="userSpaceOnUse" x="0" y="0" width="860" height="330">' +
    '<rect width="860" height="330" fill="#000"/><g fill="#fff">' + cells + "</g></mask></defs>" +
    '<g mask="url(#termMask)" shape-rendering="crispEdges">' +
    '<rect width="860" height="196" fill="#29a9f2"/>' +
    '<rect y="196" width="860" height="26" fill="#a9de6d"/>' +
    '<rect y="222" width="860" height="108" fill="#68b42f"/>' +
    "</g></svg>"
  );
}

/* ---------- icons ---------- */
const ICONS = {
  arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  down: '<path d="M12 4v12m0 0 4-4m-4 4-4-4M4 20h16"/>',
  up: '<path d="M12 20V8m0 0 4 4M12 8 8 12M4 4h16"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  out: '<path d="M14 4h6v6m0-6L10 14M18 14v5H5V5h5"/>',
  lock: '<rect x="4" y="10" width="16" height="11" rx="2.5"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',
  check: '<path d="M4 12.5l5 5L20 6.5"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 3h4v4"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>',
  cloud: '<path d="M7 18h10a4 4 0 0 0 .6-8 6 6 0 0 0-11.5 1.5A3.5 3.5 0 0 0 7 18z"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
  eye: '<path d="M2 12s3.5-6.5 10-6.5S22 12 22 12s-3.5 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="2.6"/>',
  bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  files: '<path d="M4 8l8-4 8 4v8l-8 4-8-4z"/><path d="M4 8l8 4 8-4M12 12v8"/>',
};

function icon(name, size) {
  return (
    '<svg viewBox="0 0 24 24" width="' + (size || 16) + '" height="' + (size || 16) +
    '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    (ICONS[name] || "") + "</svg>"
  );
}

/* ---------- chrome ---------- */
const NAV = [
  ["/#drop", "drop"],
  ["/#expiry", "term"],
  ["/#api", "api"],
  ["/docs", "docs"],
  ["/#patch", "sign in"],
];

function siteHeader(active) {
  let links = "";
  for (const item of NAV) {
    const on = active === item[1] ? " class=\"on\"" : "";
    links += '<a href="' + item[0] + '"' + on + ">" + item[1] + "</a>";
  }
  return (
    '<header class="bar"><a class="brand" href="/">' + BRAND_MARK + "content delivery</a>" +
    '<nav aria-label="main">' + links +
    THEME_TOGGLE + '<a class="cta" href="/dashboard">dashboard</a></nav>' +
    '<details class="menu"><summary><span class="vh">menu</span><span class="br" aria-hidden="true"><span class="burger"><i></i><i></i><i></i></span></span></summary>' +
    '<nav aria-label="every page">' +
    '<a href="/#drop">drop</a><a href="/#expiry">term</a><a href="/#api">api</a>' +
    '<a href="/docs">docs</a><a href="/#patch">sign in</a>' +
    '<a class="cta" href="/dashboard">dashboard</a>' +
    "</nav></details></header>"
  );
}

const SITE_HEADER = siteHeader("");

function siteFooter() {
  return (
    '<footer><div class="foot-in">' +
    '<div class="foot-brand"><a class="brand" href="/">' + BRAND_MARK + "content delivery</a>" +
    "<p>A file store and a public drop box in one Cloudflare Worker, backed by R2.</p>" +
    '<a class="foot-mail" href="/docs">read the API reference</a></div>' +
    "<div><h2>send</h2>" +
    '<a class="fl" href="/#drop">public drop</a>' +
    '<a class="fl" href="/#expiry">the seven-day term</a>' +
    '<a class="fl" href="/#api">endpoints</a></div>' +
    "<div><h2>use</h2>" +
    '<a class="fl" href="/docs">api docs</a>' +
    '<a class="fl" href="/dashboard">dashboard</a>' +
    '<a class="fl" href="/api/health">health</a></div>' +
    "<div><h2>build</h2>" +
    '<a class="fl" href="https://github.com/truepushkar/R2-storage" rel="noopener">source on github</a>' +
    '<a class="fl" href="/#patch">sign in with a key</a>' +
    '<a class="fl" href="/docs#lifetimes">lifetime values</a></div>' +
    "</div>" +
    '<div class="foot-fine"><span>Content Delivery v' + VERSION + " &middot; Cloudflare Workers &amp; R2</span>" +
    '<span class="sp">public drops expire after 7 days, always</span></div>' +
    "</footer>"
  );
}

const SITE_FOOTER = siteFooter();

function htmlPage(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      ...SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}
