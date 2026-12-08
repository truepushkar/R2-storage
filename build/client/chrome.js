// Shared page chrome: sticky header state, home scrollspy, scroll reveals,
// and pausing decorative loops while they are offscreen.
(function () {
  var root = document.documentElement;
  var bar = document.querySelector("header.bar");

  /* ---------- header: hairline once the page has scrolled ---------- */
  if (bar) {
    var ticking = false;
    var onScroll = function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () {
        bar.classList.toggle("scrolled", window.scrollY > 8);
        ticking = false;
      });
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    onScroll();
  }

  /* ---------- theme toggle: explicit choice wins over the system ---------- */
  var darkQuery = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  function activeTheme() {
    var set = root.getAttribute("data-theme");
    if (set === "dark" || set === "light") return set;
    return darkQuery && darkQuery.matches ? "dark" : "light";
  }
  function labelToggles() {
    var next = activeTheme() === "dark" ? "light" : "dark";
    Array.prototype.forEach.call(document.querySelectorAll("[data-theme-toggle]"), function (button) {
      button.setAttribute("aria-label", "Switch to " + next + " theme");
      button.title = "Switch to " + next + " theme";
    });
  }
  function applyTheme(next) {
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("cd.theme", next); } catch (error) {}
    labelToggles();
  }
  document.addEventListener("click", function (event) {
    var button = event.target.closest && event.target.closest("[data-theme-toggle]");
    if (!button) return;
    var next = activeTheme() === "dark" ? "light" : "dark";
    if (document.startViewTransition && root.classList.contains("motion")) {
      document.startViewTransition(function () { applyTheme(next); });
    } else {
      applyTheme(next);
    }
  });
  if (darkQuery && darkQuery.addEventListener) darkQuery.addEventListener("change", labelToggles);
  labelToggles();

  if (!("IntersectionObserver" in window)) return;

  /* ---------- scrollspy: header links on home, jump bar on docs ---------- */
  function spyOn(links, strip, margin, sticky) {
    var spied = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = document.getElementById(link.getAttribute("href").slice(strip));
      if (section) spied.push({ link: link, section: section });
    });
    if (!spied.length) return;
    var current = null;
    var spy = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        spied.forEach(function (s) { if (s.section === entry.target) s.visible = entry.isIntersecting; });
      });
      var next = spied.filter(function (s) { return s.visible; }).pop() || null;
      if (next === current || (sticky && !next)) return;
      spied.forEach(function (s) { s.link.classList.toggle("on", s === next); });
      current = next;
    }, { rootMargin: margin });
    spied.forEach(function (s) { spy.observe(s.section); });
  }
  if (bar) spyOn(bar.querySelectorAll('nav a[href^="/#"]'), 2, "-35% 0px -55% 0px");
  spyOn(document.querySelectorAll('.doc-toc a[href^="#"]'), 1, "0px 0px -70% 0px", true);

  /* ---------- decorative loops run only while visible ---------- */
  var loops = document.querySelectorAll("[data-loop]");
  if (loops.length) {
    var loopWatch = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        entry.target.classList.toggle("live", entry.isIntersecting && !document.hidden);
      });
    });
    Array.prototype.forEach.call(loops, function (el) { loopWatch.observe(el); });
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) Array.prototype.forEach.call(loops, function (el) { el.classList.remove("live"); });
    });
  }

  /* ---------- scroll reveals (only when motion is welcome) ---------- */
  if (!root.classList.contains("motion")) return;
  var items = document.querySelectorAll("[data-reveal]");
  if (!items.length) return;
  root.classList.add("io");
  var reveal = new IntersectionObserver(function (entries) {
    entries.forEach(function (entry) {
      if (!entry.isIntersecting) return;
      entry.target.classList.add("in");
      reveal.unobserve(entry.target);
    });
  }, { rootMargin: "0px 0px -12% 0px", threshold: 0.08 });
  Array.prototype.forEach.call(items, function (el) { reveal.observe(el); });

  // Never leave content hidden: anything still waiting after 4s is shown.
  setTimeout(function () {
    Array.prototype.forEach.call(items, function (el) {
      var r = el.getBoundingClientRect();
      if (r.top < window.innerHeight && r.bottom > 0) el.classList.add("in");
    });
  }, 4000);
})();
