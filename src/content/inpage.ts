// Injected into the MAIN world at document_start.
// Exposes `window.earth` for Earth Network web apps and dApps.

export {};

const REQ_SOURCE = "earth-wallet-inpage";
const RES_SOURCE = "earth-wallet-content";

type Listener = (payload: unknown) => void;

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

(function initEarthProvider() {
  if ((window as unknown as { earth?: unknown }).earth) return;

  let nextId = 1;
  const pending = new Map<number, PendingCall>();
  const listeners = new Map<string, Set<Listener>>();

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    const msg = event.data;
    if (!msg || msg.source !== RES_SOURCE) return;

    if (msg.type === "EVENT") {
      const set = listeners.get(msg.event);
      if (set) {
        for (const fn of set) {
          try {
            fn(msg.payload);
          } catch {
            // ignore listener error
          }
        }
      }
      return;
    }

    if (msg.type === "RESPONSE" && typeof msg.id === "number") {
      const entry = pending.get(msg.id);
      if (!entry) return;
      pending.delete(msg.id);
      if (msg.ok) entry.resolve(msg.result);
      else entry.reject(new Error(msg.error || "Earth Wallet request rejected"));
    }
  });

  const targetOrigin = window.location.origin !== "null" ? window.location.origin : "*";

  function request<T = unknown>(method: string, params?: unknown): Promise<T> {
    const id = nextId++;
    return new Promise<T>((resolve, reject) => {
      pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
      });
      window.postMessage(
        { source: REQ_SOURCE, type: "REQUEST", id, method, params: params ?? {} },
        targetOrigin,
      );
    });
  }

  const provider = {
    isEarthWallet: true,
    version: "1.0.0",
    chainId: "earth-3",

    request,
    connect: (options?: { scope?: "fvk" | "ivk" | "identity" }) =>
      request("connect", options ?? {}),
    disconnect: () => request("disconnect"),
    getAccount: () => request("getAccount"),
    getViewingKeys: () => request("getViewingKeys"),
    verifyPaymentDisclosure: (disclosure: string) =>
      request("verifyPaymentDisclosure", { disclosure }),
    getBalances: () => request("getBalances"),
    sync: () => request("sync"),

    send: (params: {
      recipient: string;
      denom: string;
      amount: string;
      mode?: "shielded" | "public";
      memo?: string;
    }) => request("send", params),

    shield: (params: { denom: string; amount: string; recipient?: string; memo?: string }) =>
      request("shield", params),

    swap: (params: {
      denomIn: string;
      amountIn: string;
      denomOut: string;
      minAmountOut: string;
      mode?: "shielded" | "public";
    }) => request("swap", params),

    addLiquidity: (params: {
      poolId: number;
      amountA: string;
      amountB: string;
      minShares: string;
    }) => request("addLiquidity", params),

    removeLiquidity: (params: { poolId: number; shares: string }) =>
      request("removeLiquidity", params),

    claimAnml: (params?: { days?: number }) => request("claimAnml", params ?? {}),

    setCaretaker: (params: { percentages: Array<{ optionId: number; percent: number }> }) =>
      request("setCaretaker", params),

    voteProposal: (params: { proposalId: number | string; option: 1 | 2; round?: number }) =>
      request("voteProposal", params),

    bindHandle: (params: { handle: string }) => request("bindHandle", params),

    executeContract: (params: {
      contract: string;
      msg: Record<string, unknown> | string;
      funds?: Array<{ denom: string; amount: string }>;
      privateDeposit?: { denom: string; amount: string };
      wasmGasLimit?: number;
    }) => request("executeContract", params),

    executeContractPrivate: (params: {
      contract: string;
      title?: string;
      msg: Record<string, unknown> | string;
      denom?: string;
      amount?: string | number;
      wasmGasLimit?: number;
      membershipProofs?: Array<{
        appScopeB64: string;
        signalB64: string;
        maxActivation?: number | string;
        maxPredecessor?: number | string;
      }>;
    }) => request("executeContractPrivate", params),

    on(event: string, listener: Listener) {
      let set = listeners.get(event);
      if (!set) {
        set = new Set();
        listeners.set(event, set);
      }
      set.add(listener);
    },

    off(event: string, listener: Listener) {
      listeners.get(event)?.delete(listener);
    },
  };

  Object.defineProperty(window, "earth", {
    value: Object.freeze(provider),
    writable: false,
    configurable: false,
  });

  window.dispatchEvent(new CustomEvent("earth#initialized", { detail: { version: "1.0.0" } }));
})();
