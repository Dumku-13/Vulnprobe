// Reads the open Gmail message and shows VulnProbe's verdict above it.
// Gmail has no public page structure, so every selector lives here. If the panel
// stops appearing after a Gmail redesign, this is the only thing to update.
const SEL = { message: ".adn.ads", sender: ".gD[email]", body: ".a3s", subject: "h2.hP", attachment: ".aZo[download_url], span[download_url]" };

function readMessage(box) {
  const sender = box.querySelector(SEL.sender), body = box.querySelector(SEL.body);
  if (!sender || !body) return null;
  return {
    // Apart, never joined: a sender may put quotes or a fake address in the name.
    from_name: sender.getAttribute("name") || sender.textContent, from_address: sender.getAttribute("email"),
    subject: document.querySelector(SEL.subject)?.textContent || "",
    text: body.innerText.slice(0, 50000),
    html: body.querySelector("form, input") ? "<form></form>" : "",
    links: [...body.querySelectorAll("a[href]")].slice(0, 300).map((a) => ({ href: a.href, text: a.innerText.trim() })),
    attachments: [...box.querySelectorAll(SEL.attachment)].map((a) => (a.getAttribute("download_url") || "").split(":")[1]).filter(Boolean).map(safeDecode),
  };
}
function safeDecode(s) { try { return decodeURIComponent(s); } catch { return s; } }

const TITLE = { phishing: "Treat this as phishing", suspicious: "Suspicious. Check before you act", "no strong signs": "No strong signs of phishing" };

function panel(result) {
  const p = document.createElement("details");
  const kind = result.error ? "off" : result.verdict.split(" ")[0];
  p.className = `vp-panel vp-${kind}`; p.open = kind === "phishing" || kind === "suspicious";
  const head = document.createElement("summary");
  head.textContent = result.error ? `VulnProbe: ${result.error}` : `VulnProbe: ${TITLE[result.verdict]} (${Math.min(99, Math.max(1, Math.round(result.probability * 100)))}%)`;
  p.append(head);
  for (const s of result.signals || []) {
    const row = document.createElement("div"), b = document.createElement("strong");
    b.textContent = s.title; row.append(b, ` ${s.detail}`); p.append(row);     // text only, never HTML
  }
  if (!result.error) {
    const n = document.createElement("div"); n.className = "vp-note";
    n.textContent = "SPF, DKIM and DMARC are not visible here. For a full check, paste Show original into VulnProbe."; p.append(n);
  }
  return p;
}

function scan() {
  for (const box of document.querySelectorAll(SEL.message)) {
    if (box.dataset.vp) continue;
    const mail = readMessage(box);
    if (!mail) continue;                       // still loading; the observer will call again
    box.dataset.vp = "1";
    chrome.runtime.sendMessage({ type: "check", mail }, (r) => box.prepend(panel(r || { error: "Reload Gmail to reconnect." })));
  }
}
let timer;
new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(scan, 300); }).observe(document.body, { childList: true, subtree: true });
scan();
