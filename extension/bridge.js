(() => {
  const ext = globalThis.browser ?? globalThis.chrome;
  const panel = document.querySelector("[data-browser-capture]");
  const match = location.pathname.match(/^\/p\/([\w-]+)\/evidence$/);
  if (!panel || !match || window !== top) return;
  const csrf = panel.querySelector("[name=capture-csrf]").value;
  const endpoint = `/p/${match[1]}/capture`;
  const port = ext.runtime.connect({ name: "rustscope-recorder" });
  let ticket;
  let current;
  let expires;
  let ending = false;
  let heartbeat;

  const send = data => window.postMessage({ source: "rustscope-recorder", ...data }, location.origin);

  function state(value, message = "", count = 0) {
    current = { type: "state", state: value, message, count };
    send(current);
  }

  async function request(packet) {
    const response = await fetch(endpoint, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ csrf, ...packet }),
      signal: AbortSignal.timeout(7000),
    });
    if (!response.ok) throw new Error(response.status);
    return response;
  }

  function command(op, extra = {}) {
    return request({ op, id: ticket.id, credential: ticket.credential, ...extra });
  }

  async function discard(message) {
    clearInterval(heartbeat);
    if (ticket) await command("cancel").catch(() => {});
    ticket = undefined;
    state("disconnected", message);
  }

  port.onDisconnect.addListener(() => {
    window.removeEventListener("message", onPage);
    if (!ending) {
      state("disconnected", "Recorder disconnected. Reconnect from the toolbar to start again.");
      void discard("Recorder disconnected. Reconnect from the toolbar to start again.");
    }
  });

  port.onMessage.addListener(async data => {
    if (data.type === "state") {
      state(data.state, data.message, data.count);
      return;
    }
    clearInterval(heartbeat);
    if (!ticket) return;
    if (data.type === "finished") {
      ending = true;
      try {
        await command("finish", { entries: data.entries, cause: data.cause });
        send({ type: "preview", path: `${endpoint}/${ticket.id}` });
      } catch {
        await discard("Could not send the capture to RustScope. Reconnect and start a new capture.");
      } finally {
        port.disconnect();
      }
    } else {
      ending = true;
      const message = data.type === "cancelled" ? "Capture canceled." : "Could not start the recorder.";
      await discard(message);
      port.disconnect();
    }
  });

  async function onPage({ source, origin, data }) {
    if (source !== window || origin !== location.origin || data?.source !== "rustscope-page") return;
    if (data.type === "probe" && current) send(current);
    if (data.type === "start" && current?.state === "ready") {
      state("starting");
      try {
        ticket = await (await request({ op: "begin", same_origin: data.sameOrigin === true })).json();
        expires = Date.now() + ticket.seconds * 1000;
        port.postMessage({ type: "start", target: ticket.target, seconds: ticket.seconds, sameOrigin: data.sameOrigin === true });
      } catch {
        ending = true;
        void discard("Could not open a capture session. Confirm you are signed in and reconnect.");
        port.disconnect();
      }
    }
    if ((data.type === "stop" || data.type === "cancel") && current?.state === "recording") {
      state("finishing", "", current.count);
      port.postMessage({ type: data.type });
    }
  }
  heartbeat = setInterval(async () => {
    if (ending) return;
    // A message from the capture page also keeps Chrome's worker alive while the tab is quiet.
    try {
      port.postMessage({ type: "heartbeat" });
      if (ticket) await command("ping");
    } catch (error) {
      if (ending || (error.message === "410" && Date.now() >= expires - 2000)) return;
      clearInterval(heartbeat);
      ending = true;
      port.postMessage({ type: "connection_lost" });
      const message = "Connection to RustScope was lost. Reconnect and start a new capture.";
      state("disconnected", message);
      void discard(message);
    }
  }, 10000);
  window.addEventListener("message", onPage);
})();
