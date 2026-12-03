// Reloads the page every [data-refresh] seconds, with that button to pause
// it: an automatic reload the reader can't stop fails WCAG 2.2.1. Without
// JavaScript the page simply doesn't refresh.
//
// A reload shouldn't undo what the reader was doing: open <details id=…>
// stay open across it (sessionStorage), and the reload waits while a chart
// is zoomed (charts.js sets data-zoomed on <html>) or a form is being
// filled in (a field has focus or a typed value).
(function () {
  "use strict";
  var button = document.querySelector("[data-refresh]");
  if (!button) return;
  var KEY = "shoveler-refresh-paused";
  var paused = false;
  try { paused = localStorage.getItem(KEY) === "1"; } catch (e) { /* private mode */ }
  var timer = null;
  var seconds = Number(button.dataset.refresh);

  document.querySelectorAll("details[id]").forEach(function (d) {
    var key = "shoveler-open-" + d.id;
    try { if (sessionStorage.getItem(key) === "1") d.open = true; } catch (e) { /* ignore */ }
    d.addEventListener("toggle", function () {
      try { sessionStorage.setItem(key, d.open ? "1" : "0"); } catch (e) { /* ignore */ }
    });
  });

  function busy() {
    if (document.documentElement.dataset.zoomed) return true;
    var active = document.activeElement;
    if (active && active.matches("input, textarea, select")) return true;
    return Array.prototype.some.call(
      document.querySelectorAll("input[type=text], textarea"),
      function (f) { return f.value !== ""; });
  }

  function reload() {
    if (busy()) {
      timer = setTimeout(reload, seconds * 1000);
      return;
    }
    location.reload();
  }

  function update() {
    button.textContent = paused ? "Resume auto-refresh" : "Pause auto-refresh";
    button.setAttribute("aria-pressed", String(paused));
    clearTimeout(timer);
    if (!paused) timer = setTimeout(reload, seconds * 1000);
  }

  button.addEventListener("click", function () {
    paused = !paused;
    try { localStorage.setItem(KEY, paused ? "1" : "0"); } catch (e) { /* ignore */ }
    update();
  });
  button.hidden = false;
  update();
})();
