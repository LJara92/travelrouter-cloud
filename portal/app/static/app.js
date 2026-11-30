// TR Console: refresco en vivo de la tabla de equipos, filtro y botones de copiar. Sin dependencias.
(function () {
  var LANG = (document.documentElement.lang || "en").slice(0, 2);
  var EN = {
    "Seleccioná al menos un equipo.": "Select at least one device.", "conectado ": "connected ",
    "— sin asignar —": "— unassigned —", "No hay equipos para mostrar.": "No devices to show.",
    "Pendiente": "Pending", "Ejecutando": "Running", "Error": "Failed", "Offline · no ejecutado": "Offline · not run",
    "terminado": "finished", "Copiado": "Copied",
    "Al día": "Up to date", "Para actualizar": "Update available", "Vulnerable": "Vulnerable",
    "No oficial / beta": "Unofficial / beta", "Sin datos": "No data", "última": "latest",
    "VPN conectada": "VPN connected", "VPN desconectada": "VPN disconnected",
    "Servidor VPN activo": "VPN server running", "equipos conectados": "devices connected", "Servidor VPN caído": "VPN server down"
  };
  var FWL = { current: "Al día", outdated: "Para actualizar", vulnerable: "Vulnerable", unofficial: "No oficial / beta", unknown: "Sin datos" };
  function T(t) { return LANG === "es" ? t : (EN[t] || t); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function ago(ts) {
    if (!ts) return "—";
    var d = Math.floor(Date.now() / 1000) - ts;
    if (LANG === "es") {
      if (d < 60) return "hace segundos";
      if (d < 3600) return "hace " + Math.floor(d / 60) + " min";
      if (d < 86400) return "hace " + Math.floor(d / 3600) + " h";
      return "hace " + Math.floor(d / 86400) + " d";
    }
    if (d < 60) return "seconds ago";
    if (d < 3600) return Math.floor(d / 60) + " min ago";
    if (d < 86400) return Math.floor(d / 3600) + " h ago";
    return Math.floor(d / 86400) + " d ago";
  }
  function dur(s) {
    if (s == null) return "—";
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? d + "d " + h + "h" : h ? h + "h " + m + "m" : m + "m";
  }

  var table = document.getElementById("devtable");
  if (table) {
    var admin = table.dataset.admin === "1";
    var showclient = table.dataset.showclient === "1";
    var filter = document.getElementById("devfilter");
    var tbody = table.querySelector("tbody");
    var lastData = null;
    var selected = new Set();
    function syncCount() { var e = document.getElementById("selcount"); if (e) e.textContent = selected.size; }
    tbody.addEventListener("change", function (e) {
      if (e.target.classList.contains("sel")) { e.target.checked ? selected.add(e.target.value) : selected.delete(e.target.value); syncCount(); }
    });
    var selall = document.getElementById("selall");
    if (selall) selall.addEventListener("change", function () {
      tbody.querySelectorAll("input.sel").forEach(function (c) { c.checked = selall.checked; selall.checked ? selected.add(c.value) : selected.delete(c.value); });
      syncCount();
    });
    var bform = document.getElementById("batchform");
    if (bform) bform.querySelectorAll("[data-batch-confirm]").forEach(function (btn) {
      btn.addEventListener("click", function () { bform.dataset.confirm = btn.dataset.batchConfirm; });
    });
    if (bform) { var orig = bform.dataset.confirm; bform.querySelector("button.btn-run").addEventListener("click", function () { bform.dataset.confirm = orig; }); }
    if (bform) bform.addEventListener("submit", function (e) {
      var box = document.getElementById("batchtargets"); box.innerHTML = "";
      var scope = bform.querySelector("input[name=scope]:checked").value;
      var del = e.submitter && e.submitter.value === "delete";   // borrar: siempre solo los seleccionados
      if ((scope === "selected" || del) && selected.size === 0) { e.preventDefault(); e.stopImmediatePropagation(); alert(T("Seleccioná al menos un equipo.")); return; }
      selected.forEach(function (v) { var i = document.createElement("input"); i.type = "hidden"; i.name = "t"; i.value = v; box.appendChild(i); });
    }, true);

    function rowHtml(d) {
      var name = d.label || d.hostname || d.devid;
      var url = "/d/" + encodeURIComponent(d.grp) + "/" + encodeURIComponent(d.devid);
      var st = d.online ? '<span class="badge b-on">Online</span>' : '<span class="badge b-off">Offline</span>';
      var since = d.online ? T("conectado ") + dur(Math.floor(Date.now() / 1000) - d.connected_since) : ago(d.last_seen);
      var key = d.grp + "/" + d.devid;
      var cb = admin ? '<td><input type="checkbox" class="sel" value="' + esc(key) + '"' + (selected.has(key) ? " checked" : "") + "></td>" : "";
      return "<tr>" + cb +
        "<td>" + st + '<div class="sub">' + esc(since) + "</div></td>" +
        '<td><a href="' + url + '"><b>' + esc(name) + '</b></a>' +
        (d.vpn ? ' <span class="pill vpn-' + d.vpn + '" title="' + esc(d.vpn === "on" ? T("VPN conectada") : T("VPN desconectada")) + '">VPN</span>' : "") +
        (d.srv ? ' <span class="pill srv-' + (d.srv.on ? "on" : "off") + '" title="' + esc(d.srv.on ? T("Servidor VPN activo") + " · " + d.srv.online + "/" + d.srv.total + " " + T("equipos conectados") : T("Servidor VPN caído")) + '">SERVER' + (d.srv.on && d.srv.total ? " " + d.srv.online + "/" + d.srv.total : "") + '</span>' : "") +
        '<div class="sub mono">' + esc(d.devid) + "</div></td>" +
        (showclient ? "<td>" + esc(d.client || T("— sin asignar —")) + "</td>" : "") +
        "<td>" + esc(d.kind === "opnsense" ? "OPNsense" : (d.model ? d.model.toUpperCase() : "—")) + "</td>" +
        '<td><span class="pill fw-' + esc(d.fw_status || "unknown") + '" title="' + esc(T(FWL[d.fw_status] || "Sin datos") + (d.fw_ref ? " · " + T("última") + " " + d.fw_ref : "")) + '">' + esc(d.fw || "—") + "</span></td>" +
        '<td class="mono">' + esc(d.mac || "—") + "</td>" +
        '<td class="mono">' + esc(d.public_ip || "—") + '<div class="sub">WAN ' + esc(d.wan_ip || "—") + "</div></td>" +
        "<td>" + esc(dur(d.uptime)) + "</td></tr>";
    }
    function render() {
      if (!lastData) return;
      var f = (filter && filter.value || "").toLowerCase();
      var rows = lastData.filter(function (d) {
        return !f || [d.label, d.hostname, d.devid, d.client, d.model, d.fw, d.mac, d.public_ip, d.wan_ip]
          .join(" ").toLowerCase().indexOf(f) >= 0;
      });
      tbody.innerHTML = rows.length ? rows.map(rowHtml).join("") :
        '<tr><td colspan="9" class="muted">' + T("No hay equipos para mostrar.") + "</td></tr>";
      var on = lastData.filter(function (d) { return d.online; }).length;
      var el = document.getElementById("st-online"); if (el) el.textContent = on;
      el = document.getElementById("st-total"); if (el) el.textContent = lastData.length;
      el = document.getElementById("st-off"); if (el) el.textContent = lastData.length - on;
    }
    function load() {
      fetch("/api/devices" + location.search, { credentials: "same-origin" })
        .then(function (r) { if (r.status === 401) { location.href = "/login"; } return r.json(); })
        .then(function (d) { lastData = d; render(); })
        .catch(function () {});
    }
    if (filter) filter.addEventListener("input", render);
    var sel = document.getElementById("clientsel");
    if (sel) sel.addEventListener("change", function () { location.search = sel.value ? "?client=" + sel.value : ""; });
    load();
    setInterval(load, 15000);
  }


  var jt = document.getElementById("jobtable");
  if (jt) {
    var jid = jt.dataset.job, jbody = jt.querySelector("tbody"), timer = null;
    var label = { pending: ["b-off", T("Pendiente")], running: ["b-warn", T("Ejecutando")], ok: ["b-on", "OK"], error: ["b-bad", T("Error")], offline: ["b-off", T("Offline · no ejecutado")] };
    function jload() {
      fetch("/api/jobs/" + jid, { credentials: "same-origin" }).then(function (r) { return r.json(); }).then(function (d) {
        var m = d.summary || {};
        document.getElementById("n-ok").textContent = m.ok || 0;
        document.getElementById("n-error").textContent = m.error || 0;
        document.getElementById("n-other").textContent = (m.offline || 0) + (m.pending || 0) + (m.running || 0);
        var st = document.getElementById("jobstatus");
        if (d.status === "done") { st.textContent = T("terminado"); st.className = ""; if (timer) clearInterval(timer); }
        jbody.innerHTML = d.results.map(function (r) {
          var l = label[r.state] || ["b-off", r.state];
          var out = (r.out || "") + (r.err ? "\n--- stderr ---\n" + r.err : "");
          return "<tr><td><b>" + esc(r.name) + '</b><div class="sub mono">' + esc(r.grp + "/" + r.devid) + "</div></td>" +
            "<td>" + esc(r.client || "—") + '</td><td><span class="badge ' + l[0] + '">' + l[1] + "</span></td>" +
            "<td>" + (r.code == null ? "—" : esc(r.code)) + "</td>" +
            "<td>" + (out.trim() ? '<pre class="out">' + esc(out.trim()) + "</pre>" : '<span class="muted">—</span>') + "</td></tr>";
        }).join("");
      });
    }
    jload(); timer = setInterval(jload, 2000);
  }
  // selector de clientes: buscador y contador
  document.querySelectorAll(".picker").forEach(function (pk) {
    var f = pk.querySelector(".picker-filter"), cnt = pk.querySelector(".picker-count");
    function count() { cnt.textContent = pk.querySelectorAll("input[name=client_ids]:checked").length; }
    pk.addEventListener("change", count);
    f.addEventListener("input", function () {
      var t = f.value.toLowerCase();
      pk.querySelectorAll(".picker-item").forEach(function (it) { it.style.display = it.textContent.toLowerCase().indexOf(t) >= 0 ? "" : "none"; });
    });
    f.addEventListener("keydown", function (e) { if (e.key === "Enter") e.preventDefault(); });
    count();
  });
  document.querySelectorAll("[data-copy]").forEach(function (b) {
    b.addEventListener("click", function () {
      var t = document.getElementById(b.dataset.copy);
      navigator.clipboard.writeText(t.textContent.trim()).then(function () {
        var o = b.textContent; b.textContent = T("Copiado"); setTimeout(function () { b.textContent = o; }, 1500);
      });
    });
  });
  document.querySelectorAll("form[data-confirm]").forEach(function (f) {
    f.addEventListener("submit", function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  });
  document.querySelectorAll("[data-toggle]").forEach(function (b) {
    b.addEventListener("click", function () {
      var el = document.getElementById(b.dataset.toggle); if (!el) return;
      el.hidden = !el.hidden;
      if (!el.hidden) { var i = el.querySelector("input:not([type=hidden])"); if (i) { i.focus(); i.select(); } }
    });
  });
  document.querySelectorAll("form[data-busy]").forEach(function (f) {
    f.addEventListener("submit", function (e) {
      if (e.defaultPrevented) return;
      var b = f.querySelector("button"); if (!b) return;
      setTimeout(function () { b.disabled = true; b.textContent = f.dataset.busy; }, 0);
    });
  });
  // Topología: líneas del host a cada equipo, panel de detalle y recarga cada 2 minutos (si no hay un panel abierto)
  var trees = document.querySelectorAll(".tp-tree");
  if (trees.length) {
    var drawer = document.getElementById("tpdrawer"), tbody = document.getElementById("tpbody");
    var wires = function () {
      trees.forEach(function (t) {
        var svg = t.querySelector(".tp-wires"), root = t.querySelector(".tp-node.root");
        if (!svg || !root) return;
        var tb = t.getBoundingClientRect(), rb = root.getBoundingClientRect();
        var x0 = rb.left + rb.width / 2 - tb.left, y0 = rb.bottom - tb.top, out = "";
        var grp = t.querySelector(".tp-groups");
        if (grp) {   // muchos equipos: una sola línea del host al bloque agrupado
          svg.innerHTML = '<path class="w-on" d="M' + x0 + " " + y0 + " V" + (grp.getBoundingClientRect().top - tb.top) + '"/>';
          return;
        }
        t.querySelectorAll(".tp-kids .tp-node").forEach(function (k) {
          var r = k.getBoundingClientRect(), x1 = r.left + r.width / 2 - tb.left, y1 = r.top - tb.top;
          out += '<path class="' + (k.dataset.on === "1" ? "w-on" : "w-off") + '" d="M' + x0 + " " + y0 + " V" + (y0 + 22) + " H" + x1 + " V" + y1 + '"/>';
        });
        svg.innerHTML = out;
      });
    };
    var close = function () {
      drawer.classList.remove("open");
      document.querySelectorAll(".tp-node.sel").forEach(function (x) { x.classList.remove("sel"); });
    };
    document.addEventListener("click", function (e) {
      var n = e.target.closest(".tp-node"); if (!n) return;
      var det = document.getElementById(n.dataset.det); if (!det) return;
      document.querySelectorAll(".tp-node.sel").forEach(function (x) { x.classList.remove("sel"); });
      n.classList.add("sel");
      tbody.innerHTML = det.innerHTML;
      drawer.classList.add("open");
    });
    document.getElementById("tpclose").addEventListener("click", close);
    document.addEventListener("keydown", function (e) { if (e.key === "Escape") close(); });
    document.querySelectorAll(".tp-search").forEach(function (inp) {
      var box = inp.closest(".tp-groups"), cnt = box.querySelector(".tp-count");
      inp.addEventListener("input", function () {
        var t = inp.value.trim().toLowerCase(), n = 0;
        box.querySelectorAll(".tp-node").forEach(function (nd) {
          var det = document.getElementById(nd.dataset.det);
          var hit = !t || (nd.textContent + " " + (det ? det.textContent : "")).toLowerCase().indexOf(t) >= 0;
          nd.hidden = !hit; if (hit) n++;
        });
        box.querySelectorAll(".tp-grp").forEach(function (g) {
          var any = g.querySelector(".tp-node:not([hidden])");
          g.hidden = !any; if (t && any) g.open = true;
        });
        cnt.hidden = !t; cnt.querySelector("b").textContent = n;
      });
    });
    window.addEventListener("resize", wires);
    wires();
    var cs = document.getElementById("clientsel");
    if (cs && !document.getElementById("devtable")) cs.addEventListener("change", function () { location.search = cs.value ? "?client=" + cs.value : ""; });
    setInterval(function () { if (!drawer.classList.contains("open")) location.reload(); }, 120000);
  }
  // Clientes: buscador en la tabla
  var cf = document.getElementById("clientfilter"), ct = document.getElementById("clienttable");
  if (cf && ct) cf.addEventListener("input", function () {
    var t = cf.value.trim().toLowerCase(), n = 0;
    ct.querySelectorAll("tbody tr[data-client]").forEach(function (tr) {
      var hit = !t || tr.dataset.client.indexOf(t) >= 0; tr.hidden = !hit; if (hit) n++;
    });
    var none = document.getElementById("clientnone"); if (none) none.hidden = n > 0;
  });
  var rl = document.querySelector("[data-reload]");
  if (rl) setTimeout(function () { location.reload(); }, (parseInt(rl.dataset.reload, 10) || 10) * 1000);
})();
