
/* ============================================================
   DASHBOARD
   ============================================================ */

function dashboardShell() {
  return (
    '<header class="bar"><a class="brand" href="/">' + BRAND_MARK + "content delivery</a>" +
    '<nav aria-label="main">' +
    '<a href="/docs">docs</a><a href="/">public drop</a>' +
    THEME_TOGGLE + '<span class="dashbar-actions">' +
    '<button id="refresh" class="btn sm ghost" type="button" style="margin-left:8px">refresh</button>' +
    '<button id="logout" class="btn sm dng" type="button">log out</button>' +
    "</span></nav>" +
    '<details class="menu"><summary><span class="vh">menu</span><span class="br" aria-hidden="true"><span class="burger"><i></i><i></i><i></i></span></span></summary>' +
    '<nav aria-label="every page">' +
    '<a href="/docs">docs</a><a href="/">public drop</a>' +
    '<button type="button" id="refresh-m" class="mnav">refresh</button><button type="button" id="logout-m" class="mnav danger">log out</button>' +
    "</nav></details></header>"
  );
}

function dashboardPage() {
  const lifetimeOptions = [
    ["1h", "1 hour"],
    ["6h", "6 hours"],
    ["12h", "12 hours"],
    ["1d", "1 day"],
    ["3d", "3 days"],
    ["7d", "7 days"],
    ["30d", "30 days"],
    ["90d", "90 days"],
    ["never", "Never"],
  ]
    .map(
      (option) =>
        '<option value="' + option[0] + '"' +
        (option[0] === "7d" ? " selected" : "") +
        ">" + option[1] + "</option>"
    )
    .join("");

  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>dashboard &mdash; content delivery</title>
<meta name="description" content="Manage files in your Content Delivery bucket.">
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
${HEAD}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
${dashboardShell()}
<main id="main">
<div class="dash">

  <div class="stats">
    <div class="stat"><div class="k">files</div><div id="stat-files" class="v loading"><span class="vh">loading</span></div></div>
    <div class="stat"><div class="k">storage used</div><div id="stat-storage" class="v loading"><span class="vh">loading</span></div></div>
    <div class="stat"><div class="k">public</div><div id="stat-public" class="v loading"><span class="vh">loading</span></div></div>
    <div class="stat am"><div class="k">expired</div><div id="stat-expired" class="v loading"><span class="vh">loading</span></div></div>
  </div>

  <section class="up" aria-label="Upload">
    <div class="top">
      <div class="h">private upload <em>streams to R2, no size cap</em></div>
      <div class="h" style="font:400 12px/1.4 var(--m);color:var(--ink-3)">bucket: ${BUCKET_NAME} &middot; v${VERSION}</div>
    </div>
    <div class="row">
      <input id="file-input" type="file" aria-label="Choose a file">
      <label class="vh" for="lifetime">Lifetime</label>
      <select id="lifetime" aria-label="Lifetime">${lifetimeOptions}</select>
      <button id="upload-button" class="btn dark" type="button">upload</button>
    </div>
    <div id="progress" role="status"></div>
  </section>

  <section class="files" aria-label="Files">
    <div class="files-in">
      <div class="files-h">
        <div class="t">Files <em id="result-count">&mdash;</em></div>
        <button id="refresh-2" class="btn sm" type="button">refresh</button>
      </div>

      <div class="bulkbar" id="bulk">
        <span class="n" id="selected-text">0 selected</span>
        <div>
          <button id="clear-selection" class="btn sm" type="button">clear</button>
          <button id="bulk-delete" class="btn sm dng" type="button">delete selected</button>
        </div>
      </div>

      <div class="filters">
        <input id="search" type="search" placeholder="search by filename" aria-label="Search files">
        <select id="type-filter" aria-label="Filter by type">
          <option value="">all types</option>
          <option value="image/">images</option>
          <option value="video/">videos</option>
          <option value="audio/">audio</option>
          <option value="application/pdf">pdf</option>
          <option value="text/">text</option>
          <option value="application/zip">zip</option>
        </select>
        <select id="sort" aria-label="Sort by">
          <option value="uploaded">newest first</option>
          <option value="name">name</option>
          <option value="size">size</option>
        </select>
      </div>

      <div class="tablewrap">
        <table class="files-t">
          <thead>
            <tr>
              <th class="cb"><input id="select-all" type="checkbox" aria-label="Select all"></th>
              <th>file</th>
              <th>size</th>
              <th>uploaded</th>
              <th>expires</th>
              <th>actions</th>
            </tr>
          </thead>
          <tbody id="rows"></tbody>
        </table>
      </div>
    </div>
  </section>

</div>
</main>
<div class="toast" id="toast" role="status"></div>
<div class="modal" id="modal" role="dialog" aria-modal="true" aria-label="File information">
  <div class="card">
    <div class="mh">
      <span>File information</span>
      <button id="modal-close" class="ib" type="button" aria-label="Close">${icon("x", 16)}</button>
    </div>
    <div id="modal-body" class="kv"></div>
  </div>
</div>
<script>${CLIENT_DASH}</script>
<script>${CLIENT_CHROME}</script>
</body>
</html>`
  );
}
