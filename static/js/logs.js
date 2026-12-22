"use strict";
(() => {
  const $ = (id) => document.getElementById(id), out = $("out"), NS = "http://www.w3.org/2000/svg";
  const WORD = { attack: "Attacking", watch: "Suspicious", normal: "Looks normal" }, SEV = { attack: "critical", watch: "medium", normal: "clear" };

  function ticks(marks) {                       // one tick per request, matched requests drawn taller
    const s = document.createElementNS(NS, "svg"); s.setAttribute("viewBox", "0 0 1000 26"); s.setAttribute("preserveAspectRatio", "none"); s.setAttribute("aria-hidden", "true");
    for (const bad of [false, true]) {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", marks.filter((m) => m[1] === bad).map((m) => `M${m[0] * 996 + 2} ${bad ? 1 : 8}V${bad ? 25 : 18}`).join(""));
      p.setAttribute("stroke", bad ? "#ff3b4e" : "#ffb676"); p.setAttribute("stroke-width", bad ? 4 : 2.5); s.append(p);
    }
    return s;
  }
  function render(d, name) {
    const bad = d.visitors.filter((v) => v.level !== "normal").length, detail = VP.el("div");
    const lanes = d.visitors.slice(0, 40).map((v) => VP.el("button", { class: "lane", type: "button", "aria-pressed": "false", onclick: (e) => pick(v, e.currentTarget) },
      VP.el("span", { text: v.ip }), ticks(v.marks), VP.el("span", { class: `sev ${SEV[v.level]}`, text: WORD[v.level] })));
    function pick(v, lane) {
      lanes.forEach((l) => l.setAttribute("aria-pressed", l === lane));
      detail.replaceChildren(VP.verdict(v.level, String(v.score), v.ip, `${v.requests} requests. Answers: ${Object.entries(v.statuses).map(([s, n]) => `${n} x ${s}`).join(", ")}`),
        v.signs.length ? VP.points(v.signs.map((s) => ({ title: `${s.title}${s.count > 1 ? `, ${s.count} times` : ""}`,
          detail: s.example + (["sql", "script", "path", "secret"].includes(s.kind) && s.answered ? `  The server answered ${s.answered} of these, so check those pages first.` : "") })))
          : VP.el("p", { style: "margin-top:16px", text: "Nothing this visitor asked for matches a known attack." }));
    }
    out.replaceChildren(VP.el("div", {}, VP.from(name, "Your log"), VP.el("h2", { style: "font-size:2.5rem;margin-top:8px", text: bad ? `${bad} of ${d.visitors.length} visitors need a look` : "No attackers found" }),
      VP.el("p", { class: "muted", style: "margin-top:8px", text: `${d.requests} requests read.${d.skipped ? ` ${d.skipped} lines were not in log format.` : ""} Tall red ticks matched an attack pattern.` })),
      VP.el("div", { class: "lanes" }, ...lanes), detail);
    pick(d.visitors[0], lanes[0]);
  }
  VP.bench({ field: $("log"), go: $("go"), err: $("err"), first: "demo", load: async () => (await VP.api("/api/logs/demo")).log,
    run: async (log, name) => render(await VP.api("/api/logs", { log }), name) });
})();
