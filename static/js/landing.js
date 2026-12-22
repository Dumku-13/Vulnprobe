"use strict";
(() => {
  /* Lamps */
  const lamps = [...document.querySelectorAll("#wall .lamp")], say = document.getElementById("say");
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let testing = false;
  const pick = (l) => { lamps.forEach((x) => { x.className = "lamp"; }); l.classList.add("on"); say.textContent = l.dataset.say; };
  lamps.forEach((l) => l.addEventListener("click", () => { if (!testing) pick(l); }));
  async function lampTest() {
    if (testing) return; testing = true;
    const cols = ["critical", "medium", "clear"];
    for (const c of calm ? ["clear"] : cols) {
      for (const l of lamps) { l.className = "lamp " + c; if (!calm) await wait(28); }
      await wait(calm ? 600 : 170);
    }
    for (const l of lamps) { l.className = "lamp"; if (!calm) await wait(22); }
    pick(lamps[0]); testing = false;
  }
  document.getElementById("lamptest").addEventListener("click", lampTest);
  if (calm) pick(lamps[0]); else setTimeout(lampTest, 350);

  /* Hero: a waterfall display, as on a radio receiver. Newest line on top, frequency
     across. Bursts are people. The three upright lines that never drift are timers. */
  const fall = document.getElementById("fall"), fx = fall.getContext("2d", { alpha: false });
  const tones = [.008, .47, .985], bursts = []; let cols, line, row = 0, visible = true;
  const heat = Array.from({ length: 256 }, (_, i) => { const v = i / 255; return [14 + 241 * Math.min(1, v * 1.5), 10 + 190 * Math.max(0, v - .18) ** 1.25, 8 + 130 * Math.max(0, v - .72)]; });
  function size() { fall.width = cols = Math.max(200, Math.round(fall.clientWidth / 3)); fall.height = Math.round(fall.clientHeight / 3); line = fx.createImageData(cols, 1); for (let i = 0; i < fall.height; i++) step(); }
  function step() {
    if (Math.random() < .05) bursts.push({ x: Math.random(), w: .004 + Math.random() * .03, a: .25 + Math.random() * .4, n: 6 + Math.random() * 40, d: (Math.random() - .5) * .002 });
    for (let x = 0; x < cols; x++) {
      const u = x / cols; let v = Math.random() ** 3 * .22;
      for (const b of bursts) v += b.a * Math.exp(-(((u - b.x) / b.w) ** 2)) * (.6 + Math.random() * .4);
      tones.forEach((t, k) => { const d = Math.abs(x - Math.round(t * cols)); if (d < 2 && (row + k * 5) % 9 < 5) v += d ? .28 : .85; });
      const c = heat[Math.min(255, v * 255 | 0)]; line.data.set([c[0], c[1], c[2], 255], x * 4);
    }
    for (let i = bursts.length; i--;) { bursts[i].x += bursts[i].d; if (--bursts[i].n < 0) bursts.splice(i, 1); }
    fx.drawImage(fall, 0, 1); fx.putImageData(line, 0, 0); row++;
  }
  size();
  let wide = fall.clientWidth; addEventListener("resize", () => { if (fall.clientWidth && fall.clientWidth !== wide) { wide = fall.clientWidth; size(); } });
  if (!calm) { new IntersectionObserver(([e]) => { visible = e.isIntersecting; }).observe(fall); setInterval(() => { if (visible && !document.hidden) step(); }, 55); }

  /* Spot the fake */
  const pairs = [
    ["security@microsoft.com", "security@rnicrosoft.com", "The first letter is really r and n side by side. In most fonts rn looks like m."],
    ["care@icici.bank.in", "care@icici.bank.in.verify-kyc.com", "Read a domain from the right. This one belongs to verify-kyc.com; everything before it is decoration."],
    ["orders@amazon.in", "orders@amazom.in", "One letter changed: amazom. A one-letter difference is easy to miss when you expect the right word."],
    ["no-reply@paypal.com", "no-reply@paypa1.com", "The last letter is the digit 1."],
    ["billing@netflix.com", "billing@netflix-billing.com", "Anyone can register netflix-billing.com. Extra words make it a different domain."],
  ];
  const box = document.getElementById("choices"), why = document.getElementById("quiz-why"),
    next = document.getElementById("quiz-next"), score = document.getElementById("quiz-score");
  let i = 0, right = 0;
  function show() {
    const [real, fake, text] = pairs[i % pairs.length], first = Math.random() < .5;
    why.textContent = "\u00a0"; next.disabled = true;
    const make = (addr, isFake) => VP.el("button", { class: "choice", type: "button", text: addr, onclick: (e) => {
      [...box.children].forEach((b) => { b.disabled = true; b.classList.add(b.textContent === fake ? "fake" : "real"); });
      if (isFake) right++; i++;
      why.textContent = (isFake ? "Correct. " : "That one is real. ") + text; next.disabled = false;
      score.textContent = `${right} of ${i} right`; next.focus({ preventScroll: true });
    } });
    box.replaceChildren(...(first ? [make(real, false), make(fake, true)] : [make(fake, true), make(real, false)]));
  }
  next.addEventListener("click", show); show();

  /* Beacon demo: same steps as beacon.py, at 1024 bins */
  const N = 1024, SPAN = 4 * 3600, PERIOD = 60;
  function rng(a) { return () => { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
  function power(times) {
    const re = new Float64Array(N), im = new Float64Array(N);
    times.forEach((t) => { re[Math.min(N - 1, Math.floor(t / SPAN * N))]++; });
    const mean = times.length / N;
    for (let k = 0; k < N; k++) re[k] = (re[k] - mean) * (.5 - .5 * Math.cos(2 * Math.PI * k / (N - 1)));
    for (let a = 1, b = 0; a < N; a++) { let bit = N >> 1; for (; b & bit; bit >>= 1) b ^= bit; b ^= bit; if (a < b) { [re[a], re[b]] = [re[b], re[a]]; } }
    for (let len = 2; len <= N; len <<= 1) for (let s = 0; s < N; s += len) for (let k = 0; k < len / 2; k++) {
      const an = -2 * Math.PI * k / len, c = Math.cos(an), d = Math.sin(an), p = s + k, q = p + len / 2;
      const x = re[q] * c - im[q] * d, y = re[q] * d + im[q] * c;
      re[q] = re[p] - x; im[q] = im[p] - y; re[p] += x; im[p] += y;
    }
    const pw = Array.from({ length: N / 2 }, (_, k) => re[k] ** 2 + im[k] ** 2);
    return pw.map((v, k) => { const a = pw.slice(Math.max(1, k - 24), k + 25).sort((x, y) => x - y); return v / (a[a.length >> 1] / Math.LN2 + 1e-12); });
  }
  const jit = document.getElementById("jit"), mix = document.getElementById("mix"), cv = document.getElementById("tone"), out = document.getElementById("tone-say");
  function draw() {
    const r = rng(11), j = jit.value / 100, times = [];
    for (let t = r() * PERIOD; t < SPAN; t += PERIOD * (1 + (r() * 2 - 1) * j)) times.push(t);
    const own = times.length;
    for (let s = 0; s < +mix.value; s++) { let t = r() * SPAN; for (let k = 3 + Math.floor(r() * 12); k--;) { t += Math.exp(2.2 + 1.1 * Math.sqrt(-2 * Math.log(1 - r())) * Math.cos(6.2832 * r())); if (t < SPAN) times.push(t); } }
    const sp = power(times); let pk = 6; for (let k = 6; k < sp.length; k++) if (sp[k] > sp[pk]) pk = k;
    const p = Math.min(1, sp.length * Math.exp(-sp[pk])), hit = p < 1e-5;
    document.getElementById("jit-o").textContent = `±${jit.value}%`;
    document.getElementById("mix-o").textContent = `${times.length - own} connections`;
    out.textContent = hit ? `Found: something here repeats every ${Math.round(SPAN / pk)} seconds.`
      : `Hidden. No spike rises clearly above the noise. The full tool also compares the gaps between connections, which still works when jitter defeats the spectrum.`;
    VP.drawSignal(cv, times.map((t) => t / SPAN), sp, pk / sp.length, hit);
  }
  jit.addEventListener("input", draw); mix.addEventListener("input", draw); addEventListener("resize", draw); draw();
})();
