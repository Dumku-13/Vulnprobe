const base = document.getElementById("base"), key = document.getElementById("key"), done = document.getElementById("done");
chrome.storage.local.get(["base", "key"]).then((s) => { base.value = s.base || "http://127.0.0.1:5000"; key.value = s.key || ""; });
document.getElementById("save").addEventListener("click", async () => {
  const b = base.value.trim().replace(/\/$/, "");
  if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(b)) { done.textContent = "The address must be on this computer."; return; }
  await chrome.storage.local.set({ base: b, key: key.value.trim() }); done.textContent = "Saved.";
});
