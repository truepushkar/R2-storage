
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

const HEAD = FONTS + FAVICON + "<style>" + JK_STYLE + "</style>";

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
  const sky = "#29a9f2";
  const hi = "#5ec2f7";
  const lo = "#1f93d8";
  const lime = "#8ed24a";
  const limeDark = "#68b42f";
  const grass = "#5aa32c";

  return (
    '<svg class="sky" viewBox="0 0 1200 700" preserveAspectRatio="xMidYMax slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect width="1200" height="700" fill="' + sky + '"/>' +
    '<rect y="0" width="1200" height="300" fill="' + hi + '"/>' +
    '<rect y="0" width="1200" height="170" fill="#79d0f9"/>' +
    '<rect x="0" y="586" width="1200" height="114" fill="' + lime + '"/>' +
    '<rect x="0" y="586" width="1200" height="12" fill="#a9de6d"/>' +
    '<rect x="0" y="636" width="1200" height="64" fill="' + grass + '"/>' +
    '<rect x="150" y="614" width="320" height="22" fill="' + limeDark + '"/>' +
    '<rect x="700" y="622" width="380" height="18" fill="' + limeDark + '"/>' +
    '<rect x="40" y="660" width="140" height="14" fill="#4a8f22"/>' +
    '<rect x="900" y="664" width="200" height="12" fill="#4a8f22"/>' +
    '<rect y="696" width="1200" height="4" fill="' + lo + '"/>' +
    "</svg>"
  );
}

function sceneCoast() {
  const cream = "#fdf4e0";
  const creamShade = "#e6d8b8";
  return (
    '<svg class="coast" viewBox="0 0 1200 560" preserveAspectRatio="xMidYMid slice" aria-hidden="true" shape-rendering="crispEdges">' +
    '<rect width="1200" height="560" fill="#5ec2f7"/>' +
    '<rect y="0" width="1200" height="200" fill="#7fd0f9"/>' +
    '<rect y="0" width="1200" height="110" fill="#9ddcfb"/>' +
    '<rect y="250" width="1200" height="130" fill="#2ea0e2"/>' +
    '<rect y="380" width="1200" height="120" fill="#1a8fd1"/>' +
    '<rect y="500" width="1200" height="60" fill="#1279b4"/>' +
    '<rect x="60" y="440" width="220" height="10" fill="#59c3f0"/>' +
    '<rect x="420" y="470" width="300" height="10" fill="#59c3f0"/>' +
    '<rect x="860" y="430" width="260" height="10" fill="#59c3f0"/>' +
    '<rect x="200" y="520" width="180" height="8" fill="#4fb8e8"/>' +
    '<rect x="700" y="538" width="240" height="8" fill="#4fb8e8"/>' +
    '<rect x="160" y="330" width="10" height="52" fill="' + cream + '"/>' +
    '<rect x="170" y="292" width="6" height="40" fill="' + cream + '"/>' +
    '<rect x="176" y="330" width="64" height="52" fill="' + cream + '"/>' +
    '<rect x="176" y="382" width="80" height="12" fill="' + creamShade + '"/>' +
    '<rect x="980" y="350" width="8" height="44" fill="' + cream + '"/>' +
    '<rect x="988" y="318" width="5" height="34" fill="' + cream + '"/>' +
    '<rect x="993" y="350" width="52" height="44" fill="' + cream + '"/>' +
    '<rect x="993" y="390" width="64" height="10" fill="' + creamShade + '"/>' +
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
            '" width="' + (rx - runStart) * cell + '" height="' + cell + '"/>';
          runStart = -1;
        }
      }
    });
    cursor += 8 * cell + 40;
  }

  return (
    '<svg class="mask-word" viewBox="0 0 860 330" role="img" aria-label="Seven days, fixed">' +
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
    '<a class="cta" href="/dashboard">dashboard</a></nav>' +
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
