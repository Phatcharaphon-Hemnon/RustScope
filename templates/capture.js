(() => {
  const panel = document.querySelector("[data-browser-capture]");
  const state = panel.querySelector("#capture-state");
  const count = panel.querySelector("#capture-count");
  const message = panel.querySelector("#capture-message");
  const origin = panel.querySelector("#capture-origin");
  const start = panel.querySelector("#capture-start");
  const stop = panel.querySelector("#capture-stop");
  const cancel = panel.querySelector("#capture-cancel");
  const connect = panel.querySelector("#capture-connect");
  const firefox = navigator.userAgent.includes("Firefox/");
  panel.querySelector(firefox ? "#capture-install-chrome" : "#capture-install-firefox").hidden = true;

  function render(status, text = "", total = 0) {
    const labels = {
      ready: "Recorder connected",
      starting: "Starting recorder…",
      recording: "Recording",
      finishing: "Preparing report…",
      disconnected: "Recorder not connected",
    };
    state.textContent = labels[status];
    count.textContent = `${total} responses captured`;
    message.textContent = text;
    start.disabled = status !== "ready";
    stop.disabled = cancel.disabled = status !== "recording";
    origin.disabled = status === "starting" || status === "recording" || status === "finishing";
    connect.open = status === "disconnected";
  }

  function send(type) {
    window.postMessage({ source: "rustscope-page", type, sameOrigin: origin.checked }, location.origin);
  }

  window.addEventListener("message", ({ source, origin: sender, data }) => {
    if (source !== window || sender !== location.origin || data?.source !== "rustscope-recorder") return;
    if (data.type === "preview" && /^\/p\/[\w-]+\/capture\/[\w-]+$/.test(data.path)) {
      location.assign(data.path);
    } else if (data.type === "state") {
      render(data.state, data.message, data.count);
    }
  });
  start.addEventListener("click", () => { render("starting"); send("start"); });
  stop.addEventListener("click", () => send("stop"));
  cancel.addEventListener("click", () => send("cancel"));
  send("probe");
})();
