const ext = globalThis.browser ?? globalThis.chrome;
let reservation;
let connected;

function state(connection, value, message = "", count = 0) {
  connection.port.postMessage({ type: "state", state: value, message, count });
}

ext.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.url !== ext.runtime.getURL("popup.html") || message.type !== "reserve") return;
  if (connected || reservation) {
    if (message.pattern !== (connected?.pattern ?? reservation?.pattern)) {
      void ext.permissions.remove({ origins: [message.pattern] });
    }
    respond("busy");
    return;
  }
  const pending = { ...message };
  reservation = pending;
  setTimeout(() => {
    if (reservation !== pending) return;
    reservation = undefined;
    void ext.permissions.remove({ origins: [pending.pattern] });
  }, 5000);
  respond("reserved");
});

function release(connection) {
  if (connected !== connection) return;
  connected = undefined;
  clearTimeout(connection.idle);
  void ext.permissions.remove({ origins: [connection.pattern] });
}

function detach(recording) {
  clearTimeout(recording.expiry);
  const api = ext.webRequest;
  api.onHeadersReceived.removeListener(recording.headers);
  api.onErrorOccurred.removeListener(recording.failed);
  api.onCompleted.removeListener(recording.clear);
  api.onBeforeRedirect.removeListener(recording.clear);
}

function end(connection, cause) {
  const recording = connection.recording;
  if (!recording) return;
  connection.recording = undefined;
  detach(recording);
  release(connection);
  if (cause === "disconnect") return;
  if (cause === "cancel") {
    connection.port.postMessage({ type: "cancelled" });
    return;
  }
  state(connection, "finishing", "", recording.count);
  connection.port.postMessage({ type: "finished", cause, entries: recording.entries });
}

async function start(connection, message) {
  if (connection.recording || connection.starting || connected !== connection) return;
  connection.starting = true;
  let tab;
  try {
    const project = new URL(message.target);
    const pattern = `${project.protocol}//${project.hostname}/*`;
    if (pattern !== connection.pattern || !await ext.permissions.contains({ origins: [pattern] })) throw Error();
    if (!Number.isInteger(message.seconds) || message.seconds < 1 || message.seconds > 300) throw Error();
    tab = await ext.tabs.create({ url: "about:blank", openerTabId: connection.port.sender.tab.id });
    if (connected !== connection) {
      await ext.tabs.remove(tab.id);
      return;
    }
    const api = ext.webRequest;
    const filter = { urls: [pattern], tabId: tab.id };
    const seen = new Set();
    const expires = Date.now() + message.seconds * 1000;
    const recording = { tab: tab.id, entries: [], bytes: 2, count: 0 };
    const encoder = new TextEncoder();

    function add(entry) {
      if (connection.recording !== recording) return;
      if (Date.now() >= expires) {
        end(connection, "expired");
        return;
      }
      const bytes = encoder.encode(JSON.stringify(entry)).byteLength + 1;
      // Leave room for the session credential and JSON envelope.
      if (recording.bytes + bytes > 511 * 1024) {
        end(connection, "byte_limit");
        return;
      }
      recording.entries.push(entry);
      recording.bytes += bytes;
      if (entry.kind === "response") recording.count++;
      state(connection, "recording", "", recording.count);
      if (recording.entries.length === 500) end(connection, "entry_limit");
    }

    recording.headers = details => {
      if (details.tabId !== tab.id) return;
      seen.add(details.requestId);
      const url = captureURL(details.url, project, message.sameOrigin);
      if (!url) add({ kind: "outside" });
      else if (!details.responseHeaders) add({ kind: "unavailable", url });
      else add({ kind: "response", url, status: details.statusCode, method: details.method,
        headers: captureHeaders(details.responseHeaders) });
    };
    recording.failed = details => {
      if (details.tabId !== tab.id || seen.delete(details.requestId)) return;
      const url = captureURL(details.url, project, message.sameOrigin);
      add(url ? { kind: "failed", url } : { kind: "outside" });
    };
    recording.clear = details => { seen.delete(details.requestId); };
    connection.recording = recording;
    const extras = Boolean(ext.runtime.getManifest().background.service_worker) ? ["responseHeaders", "extraHeaders"] : ["responseHeaders"];
    api.onHeadersReceived.addListener(recording.headers, filter, extras);
    api.onErrorOccurred.addListener(recording.failed, filter);
    api.onCompleted.addListener(recording.clear, filter);
    api.onBeforeRedirect.addListener(recording.clear, filter);
    recording.expiry = setTimeout(() => end(connection, "expired"), message.seconds * 1000);
    await ext.tabs.update(tab.id, { url: project.href, active: true });
    if (connection.recording === recording) state(connection, "recording", "", recording.count);
  } catch {
    end(connection, "disconnect");
    release(connection);
    if (tab) await ext.tabs.remove(tab.id).catch(() => {});
    connection.port.postMessage({ type: "start_failed" });
  } finally {
    connection.starting = false;
  }
}

ext.runtime.onConnect.addListener(port => {
  if (port.name !== "rustscope-recorder" || !reservation || connected ||
      port.sender?.tab?.id !== reservation.tabId || port.sender.url !== reservation.url || port.sender.frameId !== 0) {
    port.disconnect();
    return;
  }
  const connection = { port, pattern: reservation.pattern };
  reservation = undefined;
  connected = connection;
  connection.idle = setTimeout(() => {
    if (connection.recording) return;
    release(connection);
    state(connection, "disconnected", "Connection expired. Reconnect from the recorder toolbar.");
    port.disconnect();
  }, 300000);
  port.onDisconnect.addListener(() => {
    end(connection, "disconnect");
    release(connection);
  });
  port.onMessage.addListener(message => {
    if (message.type === "start") void start(connection, message);
    if (message.type === "stop") end(connection, "stopped");
    if (message.type === "cancel") end(connection, "cancel");
    if (message.type === "connection_lost") {
      end(connection, "disconnect");
      release(connection);
      port.disconnect();
    }
  });
  state(connection, "ready");
});

ext.tabs.onRemoved.addListener(tab => {
  if (connected?.recording?.tab === tab) end(connected, "target_closed");
});

ext.permissions.onRemoved.addListener(({ origins }) => {
  if (!connected || !origins?.includes(connected.pattern)) return;
  if (connected.recording) end(connected, "permission_lost");
  else {
    const connection = connected;
    release(connection);
    state(connection, "disconnected", "Project permission was removed.");
    connection.port.disconnect();
  }
});
