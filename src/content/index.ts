// Isolated-world content script: bridges `window.earth` page messages to the MV3 service worker.

export {};

const REQ_SOURCE = "earth-wallet-inpage";
const RES_SOURCE = "earth-wallet-content";

window.addEventListener("message", (event) => {
  if (event.source !== window) return;
  const msg = event.data;
  if (!msg || msg.source !== REQ_SOURCE || msg.type !== "REQUEST") return;

  chrome.runtime.sendMessage(
    {
      type: "DAPP_REQUEST",
      origin: window.location.origin,
      title: document.title || window.location.hostname,
      method: msg.method,
      params: msg.params,
    },
    (response) => {
      const lastErr = chrome.runtime.lastError;
      if (lastErr) {
        window.postMessage(
          {
            source: RES_SOURCE,
            type: "RESPONSE",
            id: msg.id,
            ok: false,
            error: lastErr.message || "Earth Wallet extension unavailable",
          },
          "*",
        );
        return;
      }
      window.postMessage(
        {
          source: RES_SOURCE,
          type: "RESPONSE",
          id: msg.id,
          ok: Boolean(response?.ok),
          result: response?.result,
          error: response?.error,
        },
        "*",
      );
    },
  );
});

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type === "EARTH_PROVIDER_EVENT") {
    window.postMessage(
      {
        source: RES_SOURCE,
        type: "EVENT",
        event: message.event,
        payload: message.payload,
      },
      "*",
    );
  }
});
