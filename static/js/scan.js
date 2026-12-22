"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const lamps = [...document.querySelectorAll("#wall .lamp")], go = $("go"), err = $("err"), status = $("status"), open = $("open"), log = $("log");
  let running = false;
  const small = (l) => l.querySelector("small");
  const on = () => lamps.filter((l) => l.getAttribute("aria-pressed") === "true");
  const label = () => { const n = on().length; go.textContent = n === 1 ? "Run 1 check" : `Run ${n} checks`; go.disabled = !n; };
  function reset(l) {
    const yes = l.getAttribute("aria-pressed") === "true";
    l.className = "lamp" + (yes ? " on" : ""); small(l).textContent = yes ? l.dataset.asks : "Left out";
  }
  lamps.forEach((l) => l.addEventListener("click", () => {
    if (running) return;
    open.hidden = true; status.textContent = "Ready. Press a lamp to leave that check out.";
    l.setAttribute("aria-pressed", l.getAttribute("aria-pressed") !== "true"); lamps.forEach(reset); label();
  }));

  const words = (c) => ({ waiting: "Waiting", running: "Running", clear: "Clear", failed: "Couldn't run" }[c.state]
    || `${c.state[0].toUpperCase()}${c.state.slice(1)}, ${c.count} found`);

  const say = (text) => { log.append(VP.el("li", { text: `${new Date().toLocaleTimeString("en-GB")}  ${text}` })); };

  async function follow(id) {
    const told = new Set();
    for (;;) {
      const j = await VP.api(`/api/jobs/${id}`), states = Object.values(j.checks);
      for (const l of lamps) { const c = j.checks[l.dataset.key]; if (c) { l.className = "lamp " + c.state; small(l).textContent = words(c);
        if (!["waiting", "running"].includes(c.state) && !told.has(l)) { told.add(l); say(`${l.dataset.name}: ${words(c).toLowerCase()}`); } } }
      const left = states.filter((c) => ["waiting", "running"].includes(c.state)).length;
      if (j.done) {
        if (j.error) throw new Error(j.error);
        const bad = states.filter((c) => c.state === "failed").length;
        status.textContent = (j.findings ? `Done. ${j.findings} finding${j.findings === 1 ? "" : "s"} to read.` : "Done. Nothing found by these checks.")
          + (bad ? ` ${bad} couldn't run; see the server log.` : "");
        open.href = `/reports/${j.scan_id}`; open.hidden = false; return;
      }
      status.textContent = `${states.length - left} of ${states.length} checks finished.`;
      await new Promise((r) => setTimeout(r, 500));
    }
  }

  document.querySelectorAll(".again button").forEach((b) => { b.onclick = () => { $("url").value = b.dataset.url; $("url").focus(); }; });

  $("scan").addEventListener("submit", async (e) => {
    e.preventDefault(); if (running) return;
    err.hidden = $("scope-err").hidden = open.hidden = true; lamps.forEach(reset); running = true; label(); status.textContent = "Starting."; log.replaceChildren(); say(`Scanning ${$("url").value.trim()}`); go.setAttribute("aria-busy", "true");
    try {
      const { job } = await VP.api("/api/jobs", { url: $("url").value.trim(), checks: on().map((l) => l.dataset.key),
        cookies: $("cookies").value, param: $("param").value.trim(), method: $("method").value });
      await follow(job);
    } catch (x) {
      const host = x.data?.needs_scope, at = host ? $("scope-err") : err;
      at.textContent = x.message; at.hidden = false; status.textContent = host ? "Refused. Permit this host first." : "Stopped."; say(x.message);
      if (host) { $("scopebox").open = true; $("host").value = host; $("basis").focus(); $("scopebox").scrollIntoView({ block: "nearest" }); }
    }
    running = false; go.removeAttribute("aria-busy"); label();
  });

  /* Permitted targets */
  const list = $("scopelist");
  function draw(scope) {
    list.replaceChildren(...scope.map((s) => VP.el("li", { class: "row", style: "justify-content:space-between" },
      VP.el("span", { text: `${s.host} (${s.basis.toLowerCase()})` }),
      VP.el("button", { class: "link small", type: "button", text: "Remove", "aria-label": `Remove ${s.host}`,
        onclick: async () => draw((await VP.api(`/api/scope/${s.id}`, null, "DELETE")).scope) }))));
  }
  draw(JSON.parse(list.dataset.scope));
  $("addscope").addEventListener("click", (e) => VP.busy(e.target, $("scope-err"), async () => {
    draw((await VP.api("/api/scope", { host: $("host").value, basis: $("basis").value, confirm: $("confirm").checked })).scope);
    $("host").value = ""; $("confirm").checked = false; status.textContent = "Permitted. Run the scan again.";
  }));
  label(); if (location.hash === "#scopebox") $("scopebox").open = true;
  else if (!$("url").value) $("url").focus();
})();
