// Copy buttons: each .js-copy button copies the text of the element just
// before it. Where the clipboard is refused (plain http, a denied
// permission), it selects the text instead and says how to copy it. Results
// are announced through #copy-status (role=status), and a successful copy
// fires a bubbling "copied" event on the button.
(function () {
  "use strict";
  var status = document.getElementById("copy-status");
  var keys = /Mac|iPhone|iPad/.test(navigator.platform) ? "Cmd-C" : "Ctrl-C";

  function say(btn, label, message) {
    var text = btn.firstChild;
    var original = btn.dataset.label || (btn.dataset.label = text.textContent);
    text.textContent = label;
    if (status) status.textContent = message;
    setTimeout(function () { text.textContent = original; }, 2500);
  }

  function select(el) {
    var range = document.createRange();
    range.selectNodeContents(el);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  document.querySelectorAll(".js-copy").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = btn.previousElementSibling;
      var fallback = function () {
        select(target);
        say(btn, "Press " + keys, "Couldn't copy automatically; the text is selected, press " + keys + ".");
      };
      if (!navigator.clipboard) return fallback();
      navigator.clipboard.writeText(target.textContent).then(function () {
        say(btn, "Copied", "Copied to the clipboard.");
        btn.dispatchEvent(new CustomEvent("copied", { bubbles: true }));
      }, fallback);
    });
  });
})();
