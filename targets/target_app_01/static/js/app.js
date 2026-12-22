/* ============================================================
   AURELIA FOUNDATION — motion layer (vanilla, 60fps)
   Reproduces the Framer-Motion smooth-scroll-hero, parallax,
   staggered reveals & count-ups. Never touches form behaviour.
   ============================================================ */
(function () {
  "use strict";
  var REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var clamp = function (v, a, b) { return Math.max(a, Math.min(b, v)); };

  /* ---- page-in ---- */
  document.documentElement.classList.add("js");

  /* ---------- 1. Nav: scroll state + mobile toggle ---------- */
  var nav = document.querySelector(".nav");
  var navLinks = document.querySelector(".nav-links");
  var navToggle = document.querySelector(".nav-toggle");
  if (navToggle && navLinks) {
    navToggle.addEventListener("click", function () {
      navLinks.classList.toggle("nav-open");
    });
  }
  function onScrollNav() {
    if (nav) nav.classList.toggle("is-scrolled", window.scrollY > 24);
  }
  onScrollNav();

  /* ---------- 2. Gold particle canvas ---------- */
  (function particles() {
    var canvas = document.getElementById("fx");
    if (!canvas || REDUCED || document.querySelector(".coin-bg")) return; // video bg replaces particles on landing
    var ctx = canvas.getContext("2d");
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var w, h, parts = [];
    var COUNT = window.innerWidth < 760 ? 26 : 46;

    function resize() {
      w = canvas.width = window.innerWidth * dpr;
      h = canvas.height = window.innerHeight * dpr;
      canvas.style.width = window.innerWidth + "px";
      canvas.style.height = window.innerHeight + "px";
    }
    function spawn() {
      return {
        x: Math.random() * w,
        y: Math.random() * h,
        r: (Math.random() * 1.8 + 0.6) * dpr,
        vy: -(Math.random() * 0.28 + 0.06) * dpr,
        vx: (Math.random() - 0.5) * 0.18 * dpr,
        a: Math.random() * 0.5 + 0.15,
        tw: Math.random() * Math.PI * 2
      };
    }
    function init() {
      resize();
      parts = [];
      for (var i = 0; i < COUNT; i++) parts.push(spawn());
    }
    function tick() {
      ctx.clearRect(0, 0, w, h);
      for (var i = 0; i < parts.length; i++) {
        var p = parts[i];
        p.y += p.vy; p.x += p.vx; p.tw += 0.02;
        if (p.y < -10) { p.y = h + 10; p.x = Math.random() * w; }
        if (p.x < -10) p.x = w + 10; else if (p.x > w + 10) p.x = -10;
        var flick = (Math.sin(p.tw) * 0.4 + 0.6) * p.a;
        var g = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, p.r * 4);
        g.addColorStop(0, "rgba(245,220,150," + flick + ")");
        g.addColorStop(1, "rgba(202,138,4,0)");
        ctx.fillStyle = g;
        ctx.beginPath(); ctx.arc(p.x, p.y, p.r * 4, 0, Math.PI * 2); ctx.fill();
      }
      requestAnimationFrame(tick);
    }
    init();
    tick();
    var rt;
    window.addEventListener("resize", function () {
      clearTimeout(rt); rt = setTimeout(init, 200);
    });
  })();

  /* ---------- 3. Reveal on scroll (staggered) ---------- */
  (function reveal() {
    var items = document.querySelectorAll(".reveal");
    if (!items.length) return;
    if (REDUCED || !("IntersectionObserver" in window)) {
      items.forEach(function (el) { el.classList.add("in"); });
      return;
    }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) {
          var el = e.target;
          var d = parseFloat(el.getAttribute("data-delay") || "0");
          setTimeout(function () { el.classList.add("in"); }, d * 1000);
          io.unobserve(el);
        }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -8% 0px" });
    items.forEach(function (el) { io.observe(el); });
  })();

  /* ---------- 4. Smooth-scroll clip hero ---------- */
  (function clipHero() {
    var stage = document.querySelector("[data-clip]");
    if (!stage) return;
    var sticky = stage.querySelector(".clip-sticky");
    var bg = stage.querySelector(".clip-bg");
    var content = stage.querySelector(".clip-content");
    if (REDUCED) return; // CSS reduced-motion already opens it fully
    var INIT = 25, FINAL = 75;
    var ticking = false;

    function frame() {
      ticking = false;
      var rect = stage.getBoundingClientRect();
      var scrolled = -rect.top;
      var scrollHeight = stage.offsetHeight - window.innerHeight;
      var p = clamp(scrolled / scrollHeight, 0, 1);

      var cs = INIT * (1 - p);            // 25 -> 0
      var ce = FINAL + (100 - FINAL) * p; // 75 -> 100
      sticky.style.clipPath =
        "polygon(" + cs + "% " + cs + "%, " + ce + "% " + cs + "%, " +
        ce + "% " + ce + "%, " + cs + "% " + ce + "%)";

      var scale = 1.18 - 0.18 * clamp(scrolled / (scrollHeight + 500), 0, 1);
      if (bg) bg.style.transform = "scale(" + scale + ")";
      if (content) {
        content.style.transform = "translateY(" + (-p * 40) + "px)";
        content.style.opacity = String(clamp(1 - p * 0.25, 0, 1));
      }
    }
    function onScroll() {
      if (!ticking) { requestAnimationFrame(frame); ticking = true; }
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    frame();
  })();

  /* ---------- 4b. Coin video background (landing) — autoplay loop, NO scrubbing (smooth) ---------- */
  (function coinBg() {
    var bg = document.querySelector(".coin-bg");
    if (!bg) return;
    var video = bg.querySelector("video");
    if (!video) return;

    // Video is the only ambiance on the landing — drop the particle canvas + animated glows for max smoothness.
    var glows = document.querySelector(".bg-fx"); if (glows) glows.style.display = "none";
    var fxc = document.getElementById("fx"); if (fxc) fxc.style.display = "none";

    video.muted = true; // required for autoplay
    function ready() { video.classList.add("is-ready"); }
    if (video.readyState >= 2) ready();
    video.addEventListener("loadeddata", ready);

    if (REDUCED) {
      // reduced motion: hold a single frame, no playback
      video.removeAttribute("loop");
      function hold() { try { video.pause(); video.currentTime = (video.duration || 2) * 0.55; } catch (e) {} ready(); }
      if (video.readyState >= 1) hold(); else video.addEventListener("loadedmetadata", hold);
      return;
    }
    var pr = video.play();
    if (pr && pr.catch) pr.catch(function () { ready(); }); // autoplay blocked → still reveal the frame
  })();

  /* ---------- 5. Count-up stats (real value lives in HTML; we zero then animate) ---------- */
  (function countUp() {
    var nums = document.querySelectorAll("[data-count]");
    if (!nums.length) return;
    function fmt(el, val) {
      var prefix = el.getAttribute("data-prefix") || "";
      var suffix = el.getAttribute("data-suffix") || "";
      var dec = parseInt(el.getAttribute("data-dec") || "0", 10);
      return prefix + val.toLocaleString("en-US", {
        minimumFractionDigits: dec, maximumFractionDigits: dec
      }) + suffix;
    }
    function run(el) {
      var target = parseFloat(el.getAttribute("data-count"));
      var dur = 1700, start = null;
      function step(ts) {
        if (!start) start = ts;
        var t = clamp((ts - start) / dur, 0, 1);
        var eased = 1 - Math.pow(1 - t, 3);
        el.textContent = fmt(el, target * eased);
        if (t < 1) requestAnimationFrame(step); else el.textContent = fmt(el, target);
      }
      requestAnimationFrame(step);
    }
    if (REDUCED) return;                       // keep the real HTML values, no motion
    nums.forEach(function (el) { el.textContent = fmt(el, 0); }); // zero out for the animation
    if (!("IntersectionObserver" in window)) { nums.forEach(run); return; }
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { if (e.isIntersecting) { run(e.target); io.unobserve(e.target); } });
    }, { threshold: 0.4 });
    nums.forEach(function (el) { io.observe(el); });
  })();

  /* ---------- 6. Hero parallax (login brand / generic) ---------- */
  (function parallax() {
    var layers = document.querySelectorAll("[data-parallax]");
    if (!layers.length || REDUCED) return;
    var ticking = false;
    function frame() {
      ticking = false;
      var y = window.scrollY;
      layers.forEach(function (el) {
        var s = parseFloat(el.getAttribute("data-parallax")) || 0.1;
        el.style.transform = "translate3d(0," + (y * s) + "px,0)";
      });
    }
    window.addEventListener("scroll", function () {
      if (!ticking) { requestAnimationFrame(frame); ticking = true; }
    }, { passive: true });
  })();

  /* ---------- 7. Donation amount chips (sets the real #amount input) ---------- */
  (function amountChips() {
    var chips = document.querySelectorAll(".chip[data-amount]");
    var input = document.getElementById("amount");
    if (!chips.length || !input) return;
    chips.forEach(function (chip) {
      chip.addEventListener("click", function () {
        chips.forEach(function (c) { c.classList.remove("active"); });
        chip.classList.add("active");
        input.value = chip.getAttribute("data-amount");
      });
    });
    input.addEventListener("input", function () {
      chips.forEach(function (c) {
        c.classList.toggle("active", c.getAttribute("data-amount") === input.value);
      });
    });
  })();

  /* ---------- master scroll listener (nav) ---------- */
  window.addEventListener("scroll", onScrollNav, { passive: true });
})();
