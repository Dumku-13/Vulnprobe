"use strict";
/* Estimates guesses the way an attacker spends them: common words, dates and
   keyboard runs first, brute force only for whatever is left over. */
(() => {
  const $ = (id) => document.getElementById(id);
  const WORDS = "password passw0rd admin welcome letmein monkey dragon football cricket iloveyou princess sunshine master shadow superman batman qwerty login hello freedom whatever trustno starwars computer internet summer winter spring autumn monday friday january india bharat mumbai delhi bangalore bengaluru karnataka chennai kolkata krishna ganesh shiva lakshmi sachin virat kohli dhoni rahul priya google facebook samsung apple secret love angel baby michael jordan charlie daniel thomas test guest root user".split(" ");
  const RUNS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "abcdefghijklmnopqrstuvwxyz", "01234567890"];
  const LEET = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i" };
  const plain = (s) => s.toLowerCase().replace(/[013457@$!]/g, (c) => LEET[c]);

  /** Returns {log10 guesses, reasons}. */
  function estimate(pw) {
    const why = [], used = Array(pw.length).fill(false), low = pw.toLowerCase(), un = plain(pw); let log = 0;
    const take = (i, n, guesses, title, detail) => { for (let k = i; k < i + n; k++) used[k] = true; log += Math.log10(guesses); why.push({ title, detail }); };
    const free = (i, n) => !used.slice(i, i + n).includes(true);
    for (const w of [...WORDS].sort((a, b) => b.length - a.length)) for (const text of [low, un]) {
      const i = text.indexOf(w); if (w.length < 4 || i < 0 || !free(i, w.length)) continue;
      const bit = pw.slice(i, i + w.length), tricks = (bit !== bit.toLowerCase() ? 3 : 1) * (bit.toLowerCase() !== w ? 8 : 1);
      take(i, w.length, 200 * tricks, `"${bit}" is a common word`, tricks > 1 ? "Capitals and swaps like @ for a are the first variations attackers try." : "Word lists are tried before anything else.");
    }
    for (const m of pw.matchAll(/(19|20)\d\d/g)) if (free(m.index, 4)) take(m.index, 4, 100, `"${m[0]}" looks like a year`, "There are only about a hundred likely ones.");
    for (const r of RUNS) for (const run of [r, [...r].reverse().join("")]) for (let n = Math.min(pw.length, run.length); n >= 4; n--) for (let i = 0; i + n <= pw.length; i++)
      if (free(i, n) && run.includes(low.slice(i, i + n))) take(i, n, 40, `"${pw.slice(i, i + n)}" is a keyboard or counting run`, "Length doesn't help when the next key is predictable.");
    for (const m of pw.matchAll(/(.)\1{2,}/g)) if (free(m.index, m[0].length)) take(m.index, m[0].length, 30 * m[0].length, `"${m[0]}" repeats one character`, "Repeats add almost nothing.");
    /* Any other run of letters may be a word from a bigger list. Assume it is: about
       30,000 guesses per word. Better to be too harsh than to promise too much. */
    for (const m of pw.matchAll(/[a-z]{4,}/gi)) if (free(m.index, m[0].length) && /[aeiouy]/i.test(m[0])) {
      const words = Math.ceil(m[0].length / 9), caps = /[A-Z]/.test(m[0]) ? 3 : 1;
      take(m.index, m[0].length, Math.min(3e4 ** words * caps, 52 ** m[0].length), `"${m[0]}" may be a dictionary word`, "Counted as one guessable word, not as random letters. Several unrelated words together are still strong.");
    }
    const rest = [...pw].filter((_, i) => !used[i]).join("");
    if (rest) {
      const pool = (/[a-z]/.test(rest) ? 26 : 0) + (/[A-Z]/.test(rest) ? 26 : 0) + (/\d/.test(rest) ? 10 : 0) + (/[^a-zA-Z0-9]/.test(rest) ? 33 : 0);
      log += rest.length * Math.log10(pool);
    }
    if (why.length > 1) log += Math.log10(why.length);
    return { log, why };
  }
  const RATES = [["MD5, no salt", 11], ["SHA-256 with a salt", 10], ["bcrypt", 3]], SAMPLE = "Summer2026!";
  function time(logSec) {
    if (logSec < 0) return "Instantly"; const s = 10 ** logSec;
    if (logSec > 17.6) return "Longer than the age of the universe";
    for (const [n, u] of [[31557600, "year"], [86400, "day"], [3600, "hour"], [60, "minute"], [1, "second"]]) if (s >= n) {
      const v = s / n, t = v >= 1e9 ? `${(v / 1e9).toPrecision(2)} billion` : v >= 1e6 ? `${(v / 1e6).toPrecision(2)} million` : Math.round(v).toLocaleString("en-IN"); return `${t} ${u}${t === "1" ? "" : "s"}`;
    }
    return "1 second";
  }
  function draw() {
    const pw = $("pw").value, shown = pw || SAMPLE, e = estimate(shown); $("breach").disabled = !pw; $("found").hidden = $("err").hidden = true;
    $("whose").textContent = pw ? "Your password, depending on how the site stored it." : `Example: ${SAMPLE}. The same password, depending on how the site stored it.`;
    $("times").replaceChildren(...RATES.map(([n, r]) => VP.el("div", {}, VP.el("dt", { text: n }), VP.el("dd", { text: time(e.log - r) }))));
    const part = pw ? Math.min(1, e.log / 20) : 0;
    $("bar").style.transform = `scaleX(${part})`; $("bar").style.background = e.log < 8 ? "#d3162f" : e.log < 13 ? "#f5c62c" : "#35b588";
    $("say").textContent = !pw ? "Type one to begin." : e.log < 8 ? "Weak. It falls quickly, however the site stored it." : e.log < 13 ? "Fair. It depends on the site having stored it properly." : "Strong, as long as you don't use it anywhere else.";
    $("why").replaceChildren(VP.el("h2", { text: e.why.length ? "What makes it easier" : "Nothing predictable found" }), e.why.length ? VP.points(e.why) : VP.el("p", { class: "muted", style: "margin-top:8px", text: "No common words, dates or keyboard runs. What is left has to be guessed one character at a time." }));
  }
  $("ladder").append(...[SAMPLE, "P@ssw0rd", "kR7#vQ2xLm", "copper lantern thunder orbit"].map((p) => VP.el("tr", {},
    VP.el("td", {}, VP.el("button", { class: "link", type: "button", text: p, onclick: () => { $("pw").value = p; $("show").checked = true; $("pw").type = "text"; draw(); } })),
    ...RATES.map(([, r]) => VP.el("td", { class: "num", text: time(estimate(p).log - r) })))));
  $("pw").addEventListener("input", draw); $("show").onchange = (e) => { $("pw").type = e.target.checked ? "text" : "password"; }; draw();

  $("breach").onclick = (e) => VP.busy(e.target, $("err"), async () => {
    const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode($("pw").value));
    const hash = [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
    const n = (await VP.api(`/api/breached/${hash.slice(0, 5)}`)).matches[hash.slice(5)];
    $("found").textContent = n ? `This password appears ${n.toLocaleString("en-IN")} times in known breaches. Never use it.` : "Not in any breach on that list. That doesn't make it strong, only unseen."; $("found").hidden = false;
  });
})();
