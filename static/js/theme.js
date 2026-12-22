/* Loaded first, before paint, so the page never flashes. */
document.documentElement.classList.add("js");
try { if (localStorage.getItem("vp-theme") === "day") document.documentElement.dataset.theme = "day"; } catch (e) {}
