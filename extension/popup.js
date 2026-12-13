const ext = globalThis.browser ?? globalThis.chrome;
const status = document.querySelector("#status");
const connect = document.querySelector("#connect");

async function configure() {
  const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || !/^http:\/\/(?:127\.0\.0\.1|localhost):\d+\/p\/[\w-]+\/evidence(?:[?#].*)?$/.test(tab.url)) {
    throw new Error("Open Browser Capture in your local RustScope project.");
  }
  const [{ result }] = await ext.scripting.executeScript({
    target: { tabId: tab.id },
    func: () => document.querySelector("[data-browser-capture] #project-url")?.value,
  });
  if (!result) throw new Error("Open Browser Capture in your local RustScope project.");
  const url = new URL(result);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("The project needs an HTTP(S) URL.");
  const pattern = `${url.protocol}//${url.hostname}/*`;
  status.textContent = `Connect to ${url.origin} for this capture.`;
  connect.disabled = false;
  connect.addEventListener("click", async () => {
    connect.disabled = true;
    let granted = false;
    try {
      granted = await ext.permissions.request({ origins: [pattern] });
      if (!granted) throw new Error("Project access was not granted.");
      const previous = await ext.runtime.sendMessage({ type: "reserve", tabId: tab.id, url: tab.url, pattern });
      if (previous !== "reserved") {
        status.textContent = "A Header Review page is already connected. Finish its capture or close it first.";
        return;
      }
      await ext.scripting.executeScript({ target: { tabId: tab.id }, files: ["bridge.js"] });
      status.textContent = "Connected. Return to Header Review and choose Start Capture.";
    } catch {
      if (granted) await ext.permissions.remove({ origins: [pattern] });
      status.textContent = "Could not connect. Reopen Browser Capture and allow project access.";
      connect.disabled = false;
    }
  });
}

configure().catch(error => { status.textContent = error.message; });
