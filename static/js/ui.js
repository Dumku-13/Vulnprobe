/* Shared by every page: API calls, small DOM helper, examples, theme, alerts. */
"use strict";
const VP = {
  csrf: document.querySelector('meta[name="csrf"]').content,

  /** Create an element. Text is always set as text, never parsed as HTML. */
  el(tag, props = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    n.append(...kids.filter((k) => k != null));
    return n;
  },

  async api(url, body, method) {
    const opt = { method: method || (body ? "POST" : "GET"), headers: { "X-CSRF-Token": VP.csrf } };
    if (body) { opt.headers["Content-Type"] = "application/json"; opt.body = JSON.stringify(body); }
    let res, data;
    try { res = await fetch(url, opt); } catch { throw new Error("VulnProbe isn't answering. Check that it is still running."); }
    try { data = await res.json(); } catch { throw new Error(`The server answered with an error (${res.status}).`); }
    if (!res.ok) throw Object.assign(new Error(data.error || `Error ${res.status}`), { data });
    return data;
  },

  /** Run fn while a key blinks; show any error in box. */
  async busy(btn, box, fn) {
    if (btn.getAttribute("aria-busy")) return;
    btn.setAttribute("aria-busy", "true"); box.hidden = true;
    try { await fn(); } catch (e) { box.textContent = e.message; box.hidden = false; } finally { btn.removeAttribute("aria-busy"); }
  },

  /** The joined keys above an input. Each loads an example through load(name); the
      one with an empty data-load clears the box for the reader's own data. The
      last answer stays on screen until there is a new one, labelled with its source. */
  bench({ field, go, err, load, run, first }) {
    const keys = [...document.querySelectorAll("#picks button")], own = keys.find((k) => !k.dataset.load);
    const press = (k) => keys.forEach((x) => x.setAttribute("aria-pressed", x === k));
    const pick = (k) => VP.busy(go, err, async () => {
      press(k); field.readOnly = false;
      if (k === own) { field.value = ""; field.focus(); return; }
      field.value = await load(k.dataset.load, k); field.scrollTop = 0;
      await run(field.value, k.textContent, k.dataset.load);
    });
    keys.forEach((k) => k.addEventListener("click", () => pick(k)));
    field.addEventListener("input", () => press(own));
    go.addEventListener("click", () => {
      const k = keys.find((x) => x.getAttribute("aria-pressed") === "true");
      VP.busy(go, err, () => run(field.value, k === own ? "" : k.textContent, k.dataset.load));
    });
    pick(keys.find((k) => k.dataset.load === first));
  },
  /** Says whose data an answer is about. */
  from: (name, own) => VP.el("p", { class: "source", text: name ? `Example: ${name}` : own }),

  trace(steps) {
    return VP.el("ol", { class: "trace" }, ...steps.map((s) => VP.el("li", {},
      VP.el("span", { class: "n", text: s.line }), VP.el("code", { text: s.code }),
      VP.el("span", { class: "note", text: s.note }))));
  },

  /** Show one of the coloured verdict bars. */
  verdict(kind, big, title, small) {
    return VP.el("div", { class: `verdict ${kind.split(" ")[0]}` }, big ? VP.el("b", { text: big }) : null,
      VP.el("div", {}, VP.el("h2", { text: title }), small ? VP.el("p", { class: "small", text: small }) : null));
  },
  points: (rows) => VP.el("ul", { class: "points" }, ...rows.map((r) => VP.el("li", {}, VP.el("strong", { text: r.title }), VP.el("p", { class: "muted", style: "overflow-wrap:anywhere", text: r.detail })))),

  /** Size a canvas for the display and return its context in CSS pixels. */
  canvas(c, h) {
    const w = c.clientWidth, r = devicePixelRatio || 1;
    c.width = w * r; c.height = h * r; c.style.height = h + "px";
    const g = c.getContext("2d"); g.scale(r, r); g.clearRect(0, 0, w, h);
    const css = getComputedStyle(document.documentElement);
    return { g, w, h, trace: css.getPropertyValue("--trace").trim(), dim: css.getPropertyValue("--screen-line").trim(), hot: "#ff3b4e" };
  },

  /** Timeline ticks above, spectrum below, peak marked. */
  drawSignal(c, timeline, spec, peakAt, isBeacon) {
    const { g, w, h, trace, dim, hot } = VP.canvas(c, 230);
    g.fillStyle = trace; g.globalAlpha = .75;
    for (const t of timeline) g.fillRect(t * (w - 2), 6, 1.5, 34);
    g.globalAlpha = 1; g.fillStyle = dim; g.fillRect(0, 52, w, 1);
    const top = Math.max(...spec, 12), base = h - 2, room = h - 74;
    g.strokeStyle = trace; g.lineWidth = 1.5; g.beginPath();
    spec.forEach((v, i) => { const x = i / (spec.length - 1) * w, y = base - v / top * room; i ? g.lineTo(x, y) : g.moveTo(x, y); });
    g.stroke();
    if (isBeacon) {
      const i = Math.min(spec.length - 1, Math.round(peakAt * spec.length)), x = i / (spec.length - 1) * w;
      g.strokeStyle = hot; g.lineWidth = 2; g.beginPath(); g.moveTo(x, 60); g.lineTo(x, base); g.stroke();
    }
  },
};

(() => {
  /* Times are stored in UTC. Show them on the reader's clock. */
  const clock = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  document.querySelectorAll("time[datetime]").forEach((t) => { const d = new Date(t.dateTime); if (!isNaN(d)) t.textContent = clock.format(d); });

  const rail = document.getElementById("rail"), menu = document.getElementById("menu");
  menu.addEventListener("click", () => menu.setAttribute("aria-expanded", rail.classList.toggle("open")));

  const theme = document.getElementById("theme"), root = document.documentElement;
  const label = () => { theme.textContent = root.dataset.theme ? "Dark colours" : "Light colours"; };
  label();
  theme.addEventListener("click", () => {
    if (root.dataset.theme) delete root.dataset.theme; else root.dataset.theme = "day";
    try { localStorage.setItem("vp-theme", root.dataset.theme || "dark"); } catch {}
    label(); dispatchEvent(new Event("resize"));
  });
  document.addEventListener("click", (e) => {
    document.querySelectorAll("details.pop[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") document.querySelectorAll("details.pop[open]").forEach((d) => { d.open = false; d.querySelector("summary").focus(); });
  });

  const notes = document.getElementById("notes"), badge = document.getElementById("note-count");
  async function load() {
    let d; try { d = await VP.api("/api/notifications"); } catch { return; }
    badge.hidden = !d.unread_count; badge.textContent = d.unread_count;
    notes.replaceChildren(...(d.notifications.length ? d.notifications.map((n) =>
      VP.el("a", { href: n.link || "#", class: n.read ? "" : "new", text: n.message })) :
      [VP.el("p", { text: "Finished scheduled scans show up here." })]));
    if (d.unread_count) notes.append(VP.el("button", { text: "Mark all as read", onclick: async () => { await VP.api("/api/notifications/read-all", null, "POST"); load(); } }));
  }
  load(); setInterval(load, 30000);
})();
