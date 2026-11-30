// Contraseña del router: se pide al servidor solo al tocar el ojo o copiar (nunca viene en el HTML).
(function () {
  var MASK = "••••••••";
  document.querySelectorAll("[data-pw]").forEach(function (box) {
    var val = box.querySelector(".pwval"), timer = null, shown = false;
    function get(purpose) {
      var fd = new FormData(); fd.append("csrf", box.dataset.csrf); fd.append("purpose", purpose);
      if (box.dataset.iface) fd.append("iface", box.dataset.iface);   // clave de una red WiFi
      return fetch(box.dataset.url, { method: "POST", body: fd, credentials: "same-origin", cache: "no-store" })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (j) { return j.pw; });
    }
    function flash(btn, text) {
      var old = btn.getAttribute("data-old") || btn.innerHTML; btn.setAttribute("data-old", old);
      btn.classList.add("flashed"); btn.title = text;
      if (btn.classList.contains("btn")) btn.textContent = text;
      setTimeout(function () { btn.classList.remove("flashed"); if (btn.classList.contains("btn")) btn.innerHTML = old; }, 1600);
    }
    function hide() {
      if (val) val.textContent = MASK; shown = false; clearTimeout(timer);
      var eye = box.querySelector("[data-act=ver]"); if (eye) eye.classList.remove("on");
    }
    box.addEventListener("click", function (e) {
      var b = e.target.closest("[data-act]"); if (!b) return;
      var act = b.dataset.act;
      if (act === "ver") {
        if (shown) { hide(); return; }
        get("ver").then(function (pw) {
          val.textContent = pw; shown = true; b.classList.add("on");
          timer = setTimeout(hide, 30000);
        }).catch(function () { flash(b, box.dataset.tError); });
      } else if (act === "copiar") {
        get("copiar").then(function (pw) { return navigator.clipboard.writeText(pw); })
          .then(function () { flash(b, box.dataset.tCopied); })
          .catch(function () { flash(b, box.dataset.tError); });
      } else if (act === "editar") {
        var f = document.querySelector(box.dataset.form); if (!f) return;
        f.hidden = !f.hidden; if (!f.hidden) f.querySelector("input[name=password]").focus();
      }
    });
  });
  document.querySelectorAll("[data-toggle-pw]").forEach(function (b) {
    b.addEventListener("click", function () {
      var i = document.getElementById(b.dataset.togglePw); i.type = i.type === "password" ? "text" : "password";
      b.classList.toggle("on", i.type === "text");
    });
  });
  document.querySelectorAll("[data-close]").forEach(function (b) {
    b.addEventListener("click", function () { var f = document.querySelector(b.dataset.close); if (f) { f.hidden = true; f.querySelector("form").reset(); } });
  });
  // al salir de la página, no dejar la contraseña a la vista
  window.addEventListener("pagehide", function () { document.querySelectorAll(".pwval").forEach(function (v) { if (!v.classList.contains("pwempty")) v.textContent = MASK; }); });
})();
