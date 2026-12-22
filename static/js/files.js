"use strict";
(() => {
  const $ = (id) => document.getElementById(id), drop = $("drop"), input = $("file"), err = $("err");
  let last = null;
  $("pick").onclick = () => input.click();
  input.onchange = () => input.files[0] && send(input.files[0]);
  for (const t of ["dragenter", "dragover"]) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); });
  for (const t of ["dragleave", "drop"]) drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); });
  drop.addEventListener("drop", (e) => e.dataTransfer.files[0] && send(e.dataTransfer.files[0]));

  const send = (file, name) => VP.busy($("pick"), err, async () => {
    if (file.size > 20e6) throw new Error("That file is over 20 MB.");
    const body = new FormData(); body.append("file", file); let res;
    try { res = await fetch("/api/file", { method: "POST", headers: { "X-CSRF-Token": VP.csrf }, body }); } catch { throw new Error("VulnProbe isn't answering. Check that it is still running."); }
    const d = await res.json().catch(() => ({ error: `The server answered with an error (${res.status}).` }));
    if (!res.ok) throw new Error(d.error);
    keys.forEach((k) => k.setAttribute("aria-pressed", k.textContent === name)); show(d, name); input.value = "";
  });
  const HEAD = { risky: "Don't open this", "look closer": "Look closer before opening", ordinary: "Nothing unusual" };
  const size = (n) => n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
  function show(d, name) {
    last = d; const cv = VP.el("canvas", { id: "ent", role: "img", "aria-label": `Entropy along the file, average ${d.entropy} bits per byte` });
    $("out").replaceChildren(VP.el("div", { class: "stack" }, VP.from(name, "Your file"), VP.verdict(d.verdict, null, HEAD[d.verdict], d.name),
      d.notes.length ? VP.points(d.notes) : VP.el("p", { text: "Its contents match its name, and it has none of the features checked here. An antivirus scan covers known malware; this does not." }),
      VP.el("div", {}, VP.el("p", { style: "margin-bottom:10px", text: `Entropy from start to end: ${d.entropy} on average, out of 8` }), cv),
      VP.el("dl", { class: "facts" }, ...[["Real type", d.kind], ["Size", size(d.size)], ["SHA-256", d.sha256]].flatMap(([k, v]) => [VP.el("dt", { text: k }), VP.el("dd", { text: v })]))));
    draw();
  }
  function draw() {
    const { g, w, h, dim } = VP.canvas($("ent"), 150), v = last.profile, bw = w / v.length;
    v.forEach((e, i) => { const t = e / 8; g.fillStyle = e > 7.2 ? "#ffe08a" : `rgb(${90 + 165 * t | 0},${40 + 95 * t | 0},${15 + 20 * t | 0})`; g.fillRect(i * bw, h - t * h, Math.max(1, bw - 1), t * h); });
    g.fillStyle = dim; g.fillRect(0, h - 7.2 / 8 * h, w, 1);
  }
  addEventListener("resize", () => last && draw());

  /* Two harmless files made here, so there is something to look at straight away. */
  const keys = [...document.querySelectorAll("#picks button")];
  const make = {
    disguised() {                       // starts like a program, then random bytes, as packed code looks
      const b = new Uint8Array(52000), text = new TextEncoder().encode("This program cannot be run in DOS mode.");
      b.set([0x4d, 0x5a, 0x90]); b.set(text, 78); for (let i = 1200; i < 6000; i++) b[i] = 32 + (i * i) % 61;
      crypto.getRandomValues(b.subarray(6000, 46000)); return new File([b], "holiday-photo.jpg");
    },
    async picture() {
      const c = VP.el("canvas", { width: 320, height: 200 }), g = c.getContext("2d");
      for (let i = 0; i < 700; i++) { g.fillStyle = `hsl(${20 + Math.random() * 30} 80% ${15 + Math.random() * 45}%)`; g.fillRect(Math.random() * 320, Math.random() * 200, 34, 9); }
      return new File([await new Promise((r) => c.toBlob(r))], "sunset.png");
    },
  };
  keys.forEach((k) => k.addEventListener("click", async () => send(await make[k.dataset.load](), k.textContent)));
  keys[0].click();
})();
