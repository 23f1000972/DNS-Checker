// Applies the saved colour theme before first paint (avoids a flash of the wrong theme).
// Kept as an external file so the Content-Security-Policy can forbid inline scripts.
try {
  var t = localStorage.getItem("theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch (e) { /* storage unavailable – fall back to the system theme */ }
