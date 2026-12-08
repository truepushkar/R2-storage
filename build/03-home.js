
/* ============================================================
   PUBLIC SITE
   ============================================================ */

function momentCards() {
  return (
    '<div class="moments" data-reveal>' +

    '<article class="moment"><h3>Stream the body, not a form</h3>' +
    "<p>Raw <code>PUT</code> pipes straight into R2. The multipart form exists for browsers, not because the API needs it.</p>" +
    '<figure class="fig hang" aria-label="Streaming request preview">' +
    '<div class="cap">request · stream in</div>' +
    '<div class="tiny">PUT /public/upload?filename=clip.mp4</div>' +
    '<div class="track"><i></i><u></u></div>' +
    '<div class="seeks"><span>0 MB</span><span>100 MB cap</span></div>' +
    "</figure></article>" +

    '<article class="moment"><h3>Paste, drop, or pick</h3>' +
    "<p>Three ways in, one result. The link lands in this browser only; nothing is stored on the server about who sent it.</p>" +
    '<figure class="fig hang" aria-label="Paste target preview">' +
    '<div class="paste"><b>Drop files here</b><span>or paste from the clipboard</span>' +
    "<kbd>⌘ V</kbd></div>" +
    '<div class="tiny">the link appears right here</div>' +
    "</figure></article>" +

    '<article class="moment"><h3>Range requests just work</h3>' +
    "<p>A video seeks and a download resumes because the Worker passes <code>Range</code> through and returns <code>206</code>.</p>" +
    '<figure class="fig hang" aria-label="Range response preview">' +
    '<div class="cap">response · 206</div>' +
    '<div class="bytes"><span>0–1023</span><span class="on">partial</span><span>bytes</span></div>' +
    '<div class="tiny">content-range: bytes 0-1023/184320000</div>' +
    '<div class="tiny">accept-ranges: bytes</div>' +
    "</figure></article>" +

    '<article class="moment"><h3>Clean up a thousand at a time</h3>' +
    "<p>Expiry is a feature, not a warning. The cron sweep clears what passed; the dashboard can also delete in bulk.</p>" +
    '<figure class="fig hang" aria-label="Bulk delete preview">' +
    '<div class="brow on"><i></i><b>clip.mp4</b><span>176 MB</span></div>' +
    '<div class="brow on"><i></i><b>board-deck.pdf</b><span>4.2 MB</span></div>' +
    '<div class="brow"><i></i><b>old-shot.png</b><span>812 KB</span></div>' +
    '<div class="bulkbar"><em>2 selected</em><span>delete selected</span></div>' +
    "</figure></article>" +

    "</div>"
  );
}

const FAQS = [
  [
    "Does the public drop need an account?",
    "No. <code>/public/upload</code> is open, capped at 100 MB per file, and always expires in seven days. There is no sign-up and no key to paste.",
  ],
  [
    "Why seven days, and can I change it?",
    "The public term is fixed by the Worker so nobody has to clean up. If you want a different lifetime, use the private API with your key &mdash; it accepts <code>1h</code> through <code>90d</code>, or <code>never</code>.",
  ],
  [
    "What happens to a link after it expires?",
    "A download past its date deletes the object on the spot and returns <code>410</code>. The scheduled sweep clears anything else that has passed.",
  ],
  [
    "Can I host this myself?",
    "Yes. It is one Worker file with no build step. Create an R2 bucket, set <code>API_KEY</code> with <code>wrangler secret put</code>, and deploy.",
  ],
  [
    "Is the dashboard required?",
    "No. Every action in it is a plain HTTP request. The dashboard is a convenience for listing, searching and deleting.",
  ],
  [
    "What does it cost to run?",
    "Whatever Cloudflare charges for Workers requests and R2 storage. There is no egress fee from R2 and no subscription here.",
  ],
];

function faqBlock() {
  return (
    '<div class="qs" data-reveal>' +
    FAQS.map(
      (item) =>
        "<details><summary>" + item[0] +
        '<span class="plus" aria-hidden="true"></span></summary>' +
        '<div class="a">' + item[1] + "</div></details>"
    ).join("") +
    "</div>"
  );
}

function publicPage() {
  return htmlPage(
    `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>content delivery &mdash; send a file, get a link</title>
<meta name="description" content="Drop a file, get a link. Files are stored on Cloudflare R2 and delete themselves after seven days.">
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)"><meta name="theme-color" content="#0d0e11" media="(prefers-color-scheme: dark)">
${HEAD}
</head>
<body class="is-home">
<a class="skip" href="#main">Skip to content</a>
${siteHeader("drop")}
<main id="main">

<section class="hero">
  <a class="avail" href="#drop">
    <b><span class="dot"></span>edge</b><i></i>
    <span>cloudflare r2<i></i><em>100 MB</em>per file<i></i><em>7 days</em>always</span>
  </a>
  <h1><span class="ln">send a file.</span> ${sprite("can", "Say hello to the delivery bot")} <span class="ln">get a link.</span></h1>
  <p class="lede">Anyone with the link can open it in a browser or pull the bytes down. Seven days later it is deleted, and nobody has to clean up.</p>
  <div class="actions">
    <a class="btn dark" href="#drop">drop a file <span class="ar">${icon("down", 17)}</span></a>
    <a class="btn" href="/docs">read the api</a>
  </div>
  <p class="hint">no account, no key, no library &mdash; just a <span class="mono">PUT</span></p>
</section>

<div class="stage-wrap" id="drop">
  <div class="stage">
    ${sceneSky()}
    <div class="stage-in">
      <div class="win-wrap">
        <div class="peek" data-crew>
          ${sprite("dome", "Greet the green dome bot", "clamp(34px,3.7vw,48px)")}
          ${sprite("stack", "Greet the orange stack bot", "clamp(34px,3.7vw,48px)")}
          ${sprite("folder", "Greet the violet folder bot", "clamp(34px,3.7vw,48px)")}
        </div>
        <div class="win">
        <div class="win-bar">
          <span class="lights" aria-hidden="true"><i></i><i></i><i></i></span>
          <span class="win-title">public drop</span>
          <span class="win-note">POST /public/upload &middot; fixed 7d</span>
        </div>
        <div class="win-body">
          <div class="dropzone" id="drop-target">
            <input id="file-input" type="file" multiple aria-label="Choose files to upload">
            <span class="dz-icon" aria-hidden="true">${icon("up", 24)}</span>
            <div class="dz-say">
              <b>Drop files here</b>
              <em>or paste from the clipboard &mdash; the link appears right here</em>
            </div>
            <button class="btn dark dz-go" type="button" id="pick-button">choose files</button>
          </div>
          <div class="facts">
            <span>${icon("lock", 13)}<b>7 days</b> fixed</span>
            <span><b>100 MB</b> per file</span>
            <span><b>any</b> file type</span>
            <span><b>no</b> account needed</span>
          </div>
          <div id="queue" class="queue" aria-live="polite"></div>
          <div id="links-panel" class="links-panel" hidden>
            <div class="links-head">
              <div><b>Your links</b><em>kept in this browser only</em></div>
              <button id="clear-links" class="btn sm" type="button">clear all</button>
            </div>
            <div id="links"></div>
          </div>
        </div>
        </div>
      </div>
    </div>
  </div>
</div>

<div class="rail">
  <p>the whole surface</p>
  <ul>
    <li><span class="v put">PUT</span>/public/upload</li>
    <li><span class="v get">GET</span>/f/:id</li>
    <li><span class="v put">PUT</span>/api/upload</li>
    <li><span class="v get">GET</span>/api/files</li>
    <li><span class="v del">DEL</span>/api/files</li>
  </ul>
</div>

<section class="statement" aria-labelledby="say" data-reveal>
  <h2 class="vh" id="say">What this is</h2>
  <p>One Worker, one bucket, one URL between you and the bytes. ${
    '<svg class="stk clk" viewBox="0 0 40 40" width="1em" height="1em" aria-hidden="true" shape-rendering="crispEdges"><g fill="currentColor"><rect x="2" y="6" width="36" height="22"/><rect class="scr" x="6" y="10" width="28" height="14" fill="#e2f3ff"/><rect x="16" y="30" width="8" height="4"/><rect x="8" y="34" width="24" height="4"/></g></svg>'
  } No SDK, no client library, no account system \u2014 ${
    '<svg class="stk cld" viewBox="0 0 44 40" width="1.1em" height="1em" aria-hidden="true" shape-rendering="crispEdges"><g fill="#5ec2f7"><rect x="14" y="6" width="16" height="4"/><rect x="8" y="10" width="28" height="6"/><rect x="2" y="16" width="40" height="8"/><rect x="6" y="24" width="32" height="6"/></g><g fill="#3aa8e8"><rect x="6" y="30" width="32" height="4"/></g></svg>'
  } and the same deployment is both a private API and an anonymous drop box.</p>
</section>

<section class="sec" id="expiry" aria-labelledby="term-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="term-h">Public drops have one term, and it is seven days.</h2>
    </div>
    <p>It is not a setting. There is no control for it, in the page or in the API: the Worker assigns the term and sweeps whatever has passed. The private API is where you choose.</p>
  </div>

  <div class="mask-sec" style="margin:44px auto 0;padding:0">
    ${maskedTerm()}
    <div class="mask-facts">
      <span>fixed for /public/upload</span>
      <span>nobody can extend it from the browser</span>
      <span>nothing is kept past it</span>
    </div>
  </div>
</section>

<section class="sec" id="lifetimes" aria-labelledby="life-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="life-h">With a key, you pick the lifetime.</h2>
    </div>
    <p>The private API takes any of these at upload. A scheduled sweep clears what has expired, and a download past its date deletes the object on the spot.</p>
  </div>

  <div class="life-grid" data-reveal>
    <div class="card locked">
      <div class="big"><b>7d</b><span>fixed term for<br><code style="font-family:var(--m);font-size:12px;color:var(--ink-2)">/public/upload</code></span></div>
      <span class="lock-tag">${icon("lock", 13)} locked</span>
      <p class="note">Nobody can extend it from the browser, and nothing is kept past it. Every file uploaded through the public drop is deleted after seven days.</p>
      <a class="btn ghost sm" href="/#drop" style="align-self:flex-start">back to the drop</a>
    </div>

    <div class="card">
      <h3 style="font-size:19px">Available with your key</h3>
      <p class="sub" style="margin-top:5px;font-size:14px">Pick a lifetime to see when an upload would be deleted.</p>
      <div class="sched life-list" id="sched" role="group" aria-label="Lifetimes available to the private API"></div>
      <div class="readout"><span>Upload now &rarr; deletes <b id="ro-date">&mdash;</b></span><span class="sep"></span><span id="ro-note">&nbsp;</span></div>
    </div>
  </div>
</section>

<section class="sec" aria-labelledby="mom-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="mom-h">Four behaviours worth knowing before you paste a command.</h2>
    </div>
    <p>These are the parts of the system people ask about after the first upload: how the body travels, how a link comes back, how a seek works, and how things get deleted.</p>
  </div>
  ${momentCards()}
</section>

<section class="sec" id="api" aria-labelledby="api-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="api-h">No client library. Every action is a plain request.</h2>
    </div>
    <p>The dashboard is a convenience. Anything in it you can send from a terminal, a script, or anything that speaks HTTP. Range requests work, so video seeks and downloads resume.</p>
  </div>

  <div class="api-shell" data-reveal>
    <div class="api">
      <div class="tabs" role="tablist" id="tabs" aria-label="Endpoints"></div>
      <div class="pane" id="pane"></div>
    </div>
  </div>
</section>

<section class="sec" aria-labelledby="how-h">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="how-h">The whole setup is four steps.</h2>
    </div>
    <p>No bundle, no framework, no separate asset host. The Worker serves every page you are reading.</p>
  </div>
  <ol class="steps" data-reveal>
    <li class="step"><span class="n">01</span><h3>Create the bucket</h3><p>One R2 bucket, bound to the Worker as <code>BUCKET</code>.</p></li>
    <li class="step"><span class="n">02</span><h3>Set the key</h3><p>Generate a secret and store it with <code>wrangler secret put API_KEY</code>.</p></li>
    <li class="step"><span class="n">03</span><h3>Deploy</h3><p>Push the single Worker file and the cron trigger for the sweep.</p></li>
    <li class="step"><span class="n">04</span><h3>Send something</h3><p>Open the drop, or <code>curl -X PUT</code> with your key and a lifetime.</p></li>
  </ol>
</section>

<section class="sec" id="patch" aria-labelledby="patch-h" style="margin-top:150px">
  <div class="sec-head" data-reveal>
    <div>
      <h2 id="patch-h">Your API key opens everything behind the drop.</h2>
    </div>
    <p>It is the only credential in the system. The dashboard lists every file, totals the storage, and can delete a thousand at a time.</p>
  </div>

  <div class="signin" data-reveal>
    <div class="copy">
      <h3>Behind the key</h3>
      <p>Everything the dashboard does is a request you could send yourself. It just saves you typing.</p>
      <ul>
        <li>every file, searchable by name, type and size</li>
        <li>storage totals, count and expired objects</li>
        <li>bulk delete, up to 1000 per call</li>
        <li>per-file metadata: etag, expiry, download url</li>
      </ul>
    </div>
    <div class="form-card">
      <h3>Sign in</h3>
      <p class="help">Paste the key you set with <code>wrangler secret put API_KEY</code>.</p>
      <form id="login" novalidate action="/auth/login" method="post">
        <div class="fld">
          <label for="key">API key</label>
          <div class="inp">
            <input id="key" type="password" autocomplete="current-password" placeholder="paste your key">
            <button id="reveal" class="ib" type="button" aria-label="Show key">${icon("eye", 17)}</button>
          </div>
        </div>
        <div class="err" id="login-err" role="alert"></div>
        <button class="btn dark" type="submit" style="width:100%;margin-top:16px" id="login-btn"><span id="login-label">sign in</span></button>
      </form>
    </div>
  </div>
</section>

<section class="sec" aria-label="Questions">
  <div class="faq">
    <div class="faq-side">
      <h2>Things people ask after the first upload.</h2>
      <p>If yours is not here, the API reference covers every endpoint and every lifetime value.</p>
      ${sprite("folder", "Ask the violet folder bot a question", "112px")}
    </div>
    ${faqBlock()}
  </div>
</section>

<div class="close" data-reveal>
  ${sceneCoast()}
  <div class="close-in">
    <h2>Send the file. Forget the cleanup.</h2>
    <p>Seven days from now it is gone, and nobody has to remember to delete it.</p>
    <div class="actions">
      <a class="btn dark" href="#drop">drop a file ${icon("arrow", 17)}</a>
      <a class="btn light" href="/docs">read the api</a>
    </div>
    <p class="sub">100 MB per file &middot; 7-day term &middot; no account</p>
  </div>
</div>

</main>
${siteFooter()}
<div class="toast" id="toast" role="status"></div>
<script>${CLIENT_MASCOT}</script>
<script>${CLIENT_HOME}</script>
<script>${CLIENT_CHROME}</script>
</body>
</html>`
  );
}
