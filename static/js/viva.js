"use strict";
(async () => {
  const $ = (id) => document.getElementById(id), card = $("card");
  let all = [], now = null;
  try { all = await VP.api("/api/viva"); } catch (e) { $("err").textContent = e.message; $("err").hidden = false; return; }
  const wall = (lamps) => VP.el("div", { class: "wall points-wall", style: `--n:${lamps.length}` }, ...lamps);
  const topics = [...new Set(all.map((q) => q.topic))]; all.sort((a, b) => topics.indexOf(a.topic) - topics.indexOf(b.topic));

  const tone = (s) => s == null ? "" : s >= .99 ? "good" : s >= .5 ? "part" : "bad", SAID = { good: "solid", part: "shaky", bad: "weak", "": "not tried" };
  function board() {
    $("topics").replaceChildren(...topics.map((t) => VP.el("section", {}, VP.el("h2", { text: t }),
      VP.el("div", { class: "dots" }, ...all.map((q, i) => [q, i]).filter(([q]) => q.topic === t).map(([q, i]) => VP.el("button", {
        type: "button", class: tone(q.last), text: i + 1, title: q.q, "aria-label": `Question ${i + 1}, ${SAID[tone(q.last)]}`, "aria-current": q === now ? "true" : null, onclick: () => ask(q) }))))));
    const done = all.filter((q) => q.last != null), solid = done.filter((q) => q.last >= .99).length;
    $("tally").textContent = `${solid} solid, ${done.length - solid} shaky, ${all.length - done.length} not tried`;
  }
  /* Next up: not tried yet, then weakest, starting after the current one. */
  function next() {
    const at = all.indexOf(now) + 1, rest = [...all.slice(at), ...all.slice(0, at)].filter((q) => q !== now);
    ask(rest.reduce((a, b) => ((b.last ?? -1) < (a.last ?? -1) ? b : a)), true);
  }
  function ask(q, focus) {
    now = q; board();
    const answer = VP.el("textarea", { id: "answer", placeholder: "Say it as you would to the examiner." });
    card.replaceChildren(VP.el("p", { class: "muted", text: `${q.topic}, question ${all.indexOf(q) + 1} of ${all.length}` }), VP.el("p", { class: "q", text: q.q }),
      VP.el("label", { for: "answer", class: "sr", text: "Your answer" }), answer,
      wall(q.points.map(() => VP.el("div", { class: "lamp" }, VP.el("small", { text: "A point the examiner listens for" })))),
      VP.el("div", { class: "keys" }, VP.el("button", { class: "key", type: "button", text: "Check my answer", onclick: () => check(q, answer) }),
        VP.el("button", { class: "key off", type: "button", text: "Skip", onclick: next })));
    if (focus) answer.focus({ preventScroll: true });
  }
  function check(q, answer) {
    answer.readOnly = true; const said = answer.value.toLowerCase();
    /* A lamp lights when your words suggest you covered its point. Press to correct it. */
    const lamps = q.points.map((p) => {
      const lamp = VP.el("button", { type: "button", onclick: () => light(lamp.getAttribute("aria-pressed") !== "true") }, VP.el("span"), VP.el("small", { text: p.t }));
      const light = (yes) => { lamp.setAttribute("aria-pressed", yes); lamp.className = `lamp${yes ? " clear" : ""}`; lamp.firstChild.textContent = yes ? "Covered" : "Missed"; };
      light(p.k.some((w) => said.includes(w))); return lamp;
    });
    const err = VP.el("p", { class: "msg", hidden: true });
    card.lastChild.remove(); card.lastChild.remove();
    card.append(VP.el("p", {}, "Lit lamps are guesses from words in your answer. Press one to correct it, honestly."), wall(lamps),
      q.follow ? VP.el("p", {}, VP.el("strong", { text: "They may follow up with: " }), q.follow) : "",
      q.source ? VP.el("details", { class: "more" }, VP.el("summary", { text: `Show the code: ${q.source.file}, line ${q.source.line}` }), VP.el("pre", { class: "out", text: q.source.code })) : "",
      err, VP.el("div", { class: "keys" }, VP.el("button", { class: "key", type: "button", text: "Save and continue", onclick: (e) => VP.busy(e.target, err, async () => {
        const score = lamps.filter((l) => l.getAttribute("aria-pressed") === "true").length / lamps.length;
        await VP.api("/api/viva", { id: q.id, score }); q.last = score; next();
      }) })));
  }
  ask(all.reduce((a, b) => ((b.last ?? -1) < (a.last ?? -1) ? b : a)));
})();
