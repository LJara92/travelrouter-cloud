(() => {
  const el = document.getElementById("term"), st = document.getElementById("st"), re = document.getElementById("re");
  const T = k => el.dataset["t" + k] || k;
  const term = new Terminal({ cursorBlink: true, fontSize: 14, scrollback: 5000,
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    theme: { background: "#0b1020", foreground: "#e6ebf5", cursor: "#d255f5", selectionBackground: "#7449e955" } });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit); term.open(el); fit.fit(); term.focus();
  const enc = new TextEncoder();
  let ws = null, ready = false, unack = 0;

  function status(text, cls) { st.textContent = text; st.className = "pill " + (cls || ""); }
  function sendSize() {
    if (ws && ready) ws.send(JSON.stringify({ type: "winsize", cols: term.cols, rows: term.rows }));
  }
  function connect() {
    re.hidden = true; ready = false; unack = 0;
    status("…");
    const url = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + el.dataset.ws;
    ws = new WebSocket(url); ws.binaryType = "arraybuffer";
    ws.onmessage = ev => {
      if (typeof ev.data === "string") {
        let m; try { m = JSON.parse(ev.data); } catch (e) { return; }
        if (m.type === "login") { ready = true; status(T("Ok"), "fw-current"); sendSize(); }
        return;
      }
      const u8 = new Uint8Array(ev.data);
      if (u8[0] !== 0) return;
      term.write(u8.subarray(1));
      unack += u8.length - 1;
      if (unack > 4096) { ws.send(JSON.stringify({ type: "ack", ack: unack })); unack = 0; }
    };
    ws.onclose = ev => {
      ready = false; re.hidden = false;
      const msg = { 4000: T("Offline"), 4001: T("Busy"), 4002: T("Timeout"), 4403: T("Denied") }[ev.code] || T("Closed");
      status(msg, "fw-vulnerable");
      term.write("\r\n\x1b[2m[" + msg + "]\x1b[0m\r\n");
    };
  }
  term.onData(d => {
    if (!ws || !ready) return;
    const b = enc.encode(d), out = new Uint8Array(b.length + 1);
    out.set(b, 1); ws.send(out);
  });
  term.onResize(sendSize);
  window.addEventListener("resize", () => fit.fit());
  re.addEventListener("click", () => { term.reset(); connect(); });
  connect();
})();
