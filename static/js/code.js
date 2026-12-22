"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const SHORT = `from flask import Flask, request
import os
import sqlite3

app = Flask(__name__)
app.secret_key = "change-me-later"


@app.route("/login", methods=["POST"])
def login():
    name = request.form["name"]
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    row = sqlite3.connect("app.db").execute(query).fetchone()
    return "Welcome " + name if row else "No such user"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    return os.popen("ping -n 1 " + host).read()
`;
  const ORDER = ["Critical", "High", "Medium", "Low"];

  function render({ files, issues }, name, folder) {
    issues.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
    const where = files === 1 ? "1 file" : `${files} files`;
    $("out").replaceChildren(folder ? VP.el("p", { class: "source", text: name }) : VP.from(name, "Your code"),
      VP.el("h2", { style: "font-size:2.5rem;margin:8px 0 18px", text: issues.length ? `${issues.length} to look at in ${where}` : `No known patterns in ${where}` }),
      ...issues.map((i, n) => VP.el("details", { class: "finding case", open: n === 0 },
        VP.el("summary", {}, VP.el("span", { class: `sev ${i.severity.toLowerCase()}`, text: i.severity }), VP.el("h3", { text: i.title }),
          VP.el("span", { class: "small muted", text: `${i.file}, line ${i.line}${i.param ? `, input "${i.param}"` : ""}` })),
        VP.el("div", { class: "body" }, VP.trace(i.trace),
          VP.el("div", {}, VP.el("h3", { text: "How to fix it" }), VP.el("pre", { class: "out", style: "margin-top:8px", text: i.fix })),
          VP.el("p", { class: "small muted", text: `Reference: ${i.cwe}` })))));
  }

  /* "short" and the reader's own code go up as text. A folder is named, never sent. */
  const isFolder = (which) => which && which !== "short";
  VP.bench({ field: $("src"), go: $("go"), err: $("err"), first: "short",
    load: (which, key) => {
      $("src").readOnly = isFolder(which);
      return isFolder(which) ? `# Every Python file in ${key.dataset.name} is read on the server.\n# Choose My code to paste something else.` : SHORT;
    },
    run: async (source, name, which) => render(await VP.api("/api/code", isFolder(which) ? { folder: which } : { source }), name, isFolder(which)) });
})();
