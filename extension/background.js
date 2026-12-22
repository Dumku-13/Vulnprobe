// The page script can't reach localhost from Gmail, so this worker makes the call.
// Mail goes to one place only: the VulnProbe address saved in the options, which
// must be on this computer.
const LOCAL = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/;

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.type !== "check") return false;
  (async () => {
    const { base = "http://127.0.0.1:5000", key = "" } = await chrome.storage.local.get(["base", "key"]);
    if (!LOCAL.test(base)) return reply({ error: "The VulnProbe address must be on this computer." });
    if (!key) return reply({ error: "Add your API key in the extension's options." });
    try {
      const res = await fetch(`${base}/api/mail/analyze`, {
        method: "POST", credentials: "omit",
        headers: { "Content-Type": "application/json", "X-API-Key": key },
        body: JSON.stringify(msg.mail),
      });
      const data = await res.json();
      reply(res.ok ? data : { error: data.error });
    } catch { reply({ error: "VulnProbe isn't running on this computer." }); }
  })();
  return true;   // reply comes later
});
