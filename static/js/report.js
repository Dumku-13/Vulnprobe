"use strict";
(() => {
  /* List page */
  const filter = document.getElementById("filter");
  filter?.addEventListener("input", () => {
    const q = filter.value.toLowerCase(); let n = 0;
    document.querySelectorAll("#reports tbody tr").forEach((r) => { r.hidden = !r.textContent.toLowerCase().includes(q); n += !r.hidden; });
    document.getElementById("none").hidden = n > 0;
  });

  /* Detail page */
  const del = document.getElementById("delete"); if (!del) return;
  const id = del.dataset.id;
  del.addEventListener("click", async () => {
    if (!confirm("Delete this report? This can't be undone.")) return;
    try { await VP.api(`/api/report/${id}`, null, "DELETE"); location.href = "/reports"; } catch (e) { alert(e.message); }
  });
  /* The list picks which finding is on the screen. The address keeps the choice. */
  const links = [...document.querySelectorAll("#entries a")], all = [...document.querySelectorAll("article.finding")];
  function choose(move) {
    const want = links.find((a) => a.hash === location.hash) || links[0]; if (!want) return;
    links.forEach((a) => (a === want ? a.setAttribute("aria-current", "true") : a.removeAttribute("aria-current")));
    all.forEach((f) => f.classList.toggle("shown", `#${f.id}` === want.hash));
    const box = document.getElementById(want.hash.slice(1)), narrow = matchMedia("(max-width: 900px)").matches;
    if (move) { box.focus({ preventScroll: true }); scrollTo({ top: narrow ? box.offsetTop - 12 : 0 }); }
  }
  addEventListener("hashchange", () => choose(true)); choose(false);
  document.getElementById("source")?.addEventListener("change", (e) => { e.target.form.action = location.pathname + location.hash; e.target.form.submit(); });

  document.querySelectorAll(".finding").forEach((box) => {
    const base = `/api/report/${id}/finding/${box.dataset.idx}`, note = box.querySelector("textarea.note"), saved = box.querySelector(".saved");
    note.addEventListener("change", async () => {
      try { await VP.api(`${base}/note`, { note: note.value }, "PATCH"); saved.textContent = "Saved."; } catch (e) { saved.textContent = e.message; }
    });
    box.querySelector(".fpbtn").addEventListener("click", async (e) => {
      try {
        const d = await VP.api(`${base}/false-positive`, null, "PATCH");
        box.classList.toggle("fp", d.false_positive); links.find((a) => a.hash === `#${box.id}`)?.classList.toggle("fp", d.false_positive); e.target.textContent = d.false_positive ? "Restore finding" : "Mark as false alarm";
        const lit = Object.entries(d.severity_summary).filter(([, n]) => n);
        document.getElementById("sevs").replaceChildren(VP.el("span", { class: "sevs" }, ...(lit.length
          ? lit.map(([s, n]) => VP.el("span", { class: `sev ${s.toLowerCase()} num`, title: s, text: n })) : [VP.el("span", { class: "sev clear", text: "Clear" })])));
      } catch (x) { saved.textContent = x.message; }
    });
    box.querySelector(".aibtn").addEventListener("click", async (e) => {
      const d = e.target.dataset;
      const text = `Fix this vulnerability in my web application.\n\nType: ${d.vuln}\nWhere: ${d.where}\nInput used: ${d.payload}\nEvidence: ${d.evidence}\n\nExplain the root cause, show the smallest safe code change, and tell me how to test that it is fixed.`;
      try { await navigator.clipboard.writeText(text); e.target.textContent = "Copied"; } catch { e.target.textContent = "Couldn't copy"; }
      setTimeout(() => { e.target.textContent = "Copy AI prompt"; }, 1800);
    });
  });
})();
