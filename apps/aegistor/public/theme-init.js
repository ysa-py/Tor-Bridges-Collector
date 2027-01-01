// Zero-flash theme/language init. Runs synchronously before first paint
// (external file because the Tauri CSP forbids inline scripts). Reads only
// this app's own localStorage keys; any failure falls back to fa/RTL +
// system theme, matching the React defaults in src/lib.ts.
(function () {
  var root = document.documentElement;
  var lang = "fa";
  var theme = "system";
  try {
    var savedLang = JSON.parse(localStorage.getItem("aegistor-lang") || "null");
    if (savedLang === "en" || savedLang === "fa") lang = savedLang;
    var settings = JSON.parse(localStorage.getItem("aegistor-settings") || "null");
    if (settings && (settings.theme === "dark" || settings.theme === "light")) {
      theme = settings.theme;
    }
  } catch (e) { /* storage blocked/corrupt: defaults above */ }
  var dark = theme === "dark" ||
    (theme === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  root.lang = lang;
  root.dir = lang === "fa" ? "rtl" : "ltr";
  root.classList.toggle("dark", dark);
  root.style.colorScheme = dark ? "dark" : "light";
  root.style.backgroundColor = dark ? "#020617" : "#f8fafc";
})();
