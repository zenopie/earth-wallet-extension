// Earth Wallet Chrome MV3 Background Service Worker.
// Coordinates VaultManager, shielded sync cache, Offscreen UltraHonk Prover,
// popup UI commands, and dApp approval queue.

import {
  DEFAULT_NETWORK,
  EARTH_CHAIN_ID,
  NetworkSettings,
  UANML,
  UERTH,
  denomSymbol,
  formatMicro,
} from "../chain/config";
import {
  ActivityItem,
  SyncedWalletState,
  computeShieldedBalances,
  emptySyncedState,
  fetchPublicBalances,
  syncWalletWithIndexer,
} from "../chain/sync";
import {
  BroadcastResult,
  ProveFn,
  addLiquidityPublic,
  bindHandlePrivate,
  buyAnmlPublic,
  claimAnmlDaysPrivate,
  executeContractPrivate,
  executeContractPublic,
  removeLiquidityPublic,
  sendPublicTokens,
  sendShieldedOrUnshield,
  setCaretakerAllocation,
  shieldPublicTokens,
  swapShielded,
  voteHumanChamberProposal,
} from "../chain/tx";
import { hexToBytes } from "../crypto/fr";
import type { CircuitKind } from "../prover/localProver";
import { VaultManager, WalletMeta } from "../wallet/vault";

const STORAGE_NETWORK_KEY = "earth_network_v1";
const STORAGE_ORIGINS_KEY = "earth_approved_origins_v1";
const SYNC_KEY_PREFIX = "earth_sync_v1_";

const vault = new VaultManager();

export interface PendingApproval {
  id: string;
  origin: string;
  siteTitle: string;
  method: string;
  params: Record<string, unknown>;
  summaryTitle: string;
  summaryRows: Array<{ label: string; value: string }>;
  isPrivate: boolean;
  createdAt: number;
}

interface DeferredApproval {
  request: PendingApproval;
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  windowId?: number;
}

const approvalQueue: DeferredApproval[] = [];
let syncingNow = false;
let syncStatusMessage = "";

async function getNetwork(): Promise<NetworkSettings> {
  const res = await chrome.storage.local.get(STORAGE_NETWORK_KEY);
  return { ...DEFAULT_NETWORK, ...(res[STORAGE_NETWORK_KEY] as Partial<NetworkSettings> | undefined) };
}

async function setNetwork(settings: NetworkSettings): Promise<void> {
  await chrome.storage.local.set({ [STORAGE_NETWORK_KEY]: settings });
}

async function getApprovedOrigins(): Promise<string[]> {
  const res = await chrome.storage.local.get(STORAGE_ORIGINS_KEY);
  return (res[STORAGE_ORIGINS_KEY] as string[] | undefined) ?? [];
}

async function approveOrigin(origin: string): Promise<void> {
  const list = await getApprovedOrigins();
  if (!list.includes(origin)) {
    await chrome.storage.local.set({ [STORAGE_ORIGINS_KEY]: [...list, origin] });
  }
}

async function revokeOrigin(origin: string): Promise<void> {
  const list = await getApprovedOrigins();
  await chrome.storage.local.set({ [STORAGE_ORIGINS_KEY]: list.filter((o) => o !== origin) });
}

async function loadSyncState(walletId: string): Promise<SyncedWalletState> {
  const key = SYNC_KEY_PREFIX + walletId;
  const res = await chrome.storage.local.get(key);
  return (res[key] as SyncedWalletState | undefined) ?? emptySyncedState();
}

async function saveSyncState(walletId: string, state: SyncedWalletState): Promise<void> {
  await chrome.storage.local.set({ [SYNC_KEY_PREFIX + walletId]: state });
}

async function appendActivity(walletId: string, item: ActivityItem): Promise<void> {
  const state = await loadSyncState(walletId);
  state.activity = [item, ...state.activity].slice(0, 50);
  await saveSyncState(walletId, state);
}

async function ensureOffscreenProver(): Promise<void> {
  const contexts = await chrome.runtime.getContexts({
    contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT],
    documentUrls: [chrome.runtime.getURL("offscreen.html")],
  });
  if (contexts.length > 0) return;
  await chrome.offscreen.createDocument({
    url: "offscreen.html",
    reasons: [chrome.offscreen.Reason.WORKERS],
    justification: "Generate local zero-knowledge UltraHonk proofs for private Earth transactions.",
  });
}

const offscreenProve: ProveFn = async (
  kind: CircuitKind,
  inputs: Record<string, unknown>,
): Promise<Uint8Array> => {
  await ensureOffscreenProver();
  const res = (await chrome.runtime.sendMessage({
    target: "offscreen-prover",
    type: "PROVE_CIRCUIT",
    payload: { kind, inputs },
  })) as { ok: boolean; proofHex?: string; error?: string };
  if (!res?.ok || !res.proofHex) {
    throw new Error(res?.error || `Failed to prove ${kind} circuit`);
  }
  return hexToBytes(res.proofHex);
};

async function broadcastProviderEvent(event: string, payload: unknown): Promise<void> {
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (tab.id != null) {
      chrome.tabs.sendMessage(tab.id, { type: "EARTH_PROVIDER_EVENT", event, payload }).catch(() => {});
    }
  }
}

async function buildAccountSnapshot(meta: WalletMeta) {
  const state = await loadSyncState(meta.id);
  const network = await getNetwork();
  return {
    chainId: EARTH_CHAIN_ID,
    id: meta.id,
    name: meta.name,
    address: meta.address,
    shieldedAddress: meta.shieldedAddress,
    handle: state.handle,
    isRegistered: state.identityRegistered,
    publicBalances: state.publicBalances,
    shieldedBalances: computeShieldedBalances(state.notes),
    noteCount: state.notes.filter((n) => !n.spent && BigInt(n.value) > 0n).length,
    verifiedHeight: state.verifiedHeight,
    lastSyncedAt: state.lastSyncedAt,
    activity: state.activity,
    network,
  };
}

async function runSync(): Promise<SyncedWalletState> {
  if (syncingNow) {
    const { meta } = await vault.getActiveKeys();
    return loadSyncState(meta.id);
  }
  syncingNow = true;
  syncStatusMessage = "Syncing shielded state…";
  try {
    const { meta, keys } = await vault.getActiveKeys();
    const network = await getNetwork();
    const prev = await loadSyncState(meta.id);
    const updated = await syncWalletWithIndexer({
      keys,
      network,
      prevState: prev,
      onProgress: (m) => {
        syncStatusMessage = m;
      },
    });
    await saveSyncState(meta.id, updated);
    const snap = await buildAccountSnapshot(meta);
    void broadcastProviderEvent("balancesChanged", {
      publicBalances: snap.publicBalances,
      shieldedBalances: snap.shieldedBalances,
      handle: snap.handle,
    });
    return updated;
  } finally {
    syncingNow = false;
    syncStatusMessage = "";
  }
}

async function executeWalletAction(
  method: string,
  params: Record<string, unknown>,
): Promise<BroadcastResult> {
  const { meta, keys } = await vault.getActiveKeys();
  const network = await getNetwork();
  let state = await loadSyncState(meta.id);

  const ensureSynced = async () => {
    if (state.noteTreeLeaves.length === 0 || Date.now() - state.lastSyncedAt > 120_000) {
      state = await runSync();
    }
  };

  let res: BroadcastResult;
  let activity: Omit<ActivityItem, "id" | "timestamp" | "status">;

  switch (method) {
    case "send": {
      const recipient = String(params.recipient ?? "").trim();
      const denom = String(params.denom ?? UERTH);
      const amount = String(params.amount ?? "0");
      const mode = String(params.mode ?? (recipient.startsWith("erthz1") ? "shielded" : "public"));
      const memo = typeof params.memo === "string" ? params.memo : "";

      if (mode === "shielded" || recipient.startsWith("erthz1")) {
        await ensureSynced();
        res = await sendShieldedOrUnshield({
          keys,
          state,
          network,
          prove: offscreenProve,
          recipient,
          denom,
          amount: BigInt(amount),
          memo,
        });
        activity = {
          kind: recipient.startsWith("earth1") ? "unshield" : "send",
          summary: recipient.startsWith("earth1")
            ? `Unshield to ${recipient.slice(0, 12)}…`
            : `Private send to ${recipient.slice(0, 12)}…`,
          amountText: `-${formatMicro(amount)} ${denomSymbol(denom)}`,
          txHash: res.txHash,
        };
      } else {
        res = await sendPublicTokens({
          keys,
          network,
          toAddress: recipient,
          denom,
          amount,
          memo,
        });
        activity = {
          kind: "send",
          summary: `Send to ${recipient.slice(0, 12)}…`,
          amountText: `-${formatMicro(amount)} ${denomSymbol(denom)}`,
          txHash: res.txHash,
        };
      }
      break;
    }

    case "shield": {
      const denom = String(params.denom ?? UERTH);
      const amount = String(params.amount ?? "0");
      res = await shieldPublicTokens({
        keys,
        network,
        denom,
        amount,
        recipientShieldedAddress:
          typeof params.recipient === "string" && params.recipient ? params.recipient : undefined,
        memo: typeof params.memo === "string" ? params.memo : "",
      });
      activity = {
        kind: "shield",
        summary: "Shielded to private pool",
        amountText: `${formatMicro(amount)} ${denomSymbol(denom)}`,
        txHash: res.txHash,
      };
      break;
    }

    case "swap": {
      const denomIn = String(params.denomIn ?? UERTH);
      const amountIn = String(params.amountIn ?? "0");
      const denomOut = String(params.denomOut ?? UANML);
      const minAmountOut = String(params.minAmountOut ?? "1");
      const mode = String(params.mode ?? "shielded");

      if (mode === "public" && denomOut === UANML) {
        res = await buyAnmlPublic({
          keys,
          network,
          denomIn,
          amountIn,
          minAmountOut,
        });
      } else {
        await ensureSynced();
        res = await swapShielded({
          keys,
          state,
          network,
          prove: offscreenProve,
          denomIn,
          amountIn: BigInt(amountIn),
          denomOut,
          minAmountOut: BigInt(minAmountOut),
        });
      }
      activity = {
        kind: "swap",
        summary: `Swap ${denomSymbol(denomIn)} → ${denomSymbol(denomOut)}`,
        amountText: `${formatMicro(amountIn)} ${denomSymbol(denomIn)}`,
        txHash: res.txHash,
      };
      break;
    }

    case "addLiquidity": {
      res = await addLiquidityPublic({
        keys,
        network,
        poolId: Number(params.poolId),
        amountA: String(params.amountA),
        amountB: String(params.amountB),
        minShares: String(params.minShares ?? "1"),
      });
      activity = {
        kind: "swap",
        summary: `Add Liquidity Pool #${params.poolId}`,
        amountText: `${formatMicro(String(params.amountA))} ERTH`,
        txHash: res.txHash,
      };
      break;
    }

    case "removeLiquidity": {
      res = await removeLiquidityPublic({
        keys,
        network,
        poolId: Number(params.poolId),
        shares: String(params.shares),
      });
      activity = {
        kind: "swap",
        summary: `Remove Liquidity Pool #${params.poolId}`,
        amountText: `${formatMicro(String(params.shares))} LP`,
        txHash: res.txHash,
      };
      break;
    }

    case "claimAnml": {
      await ensureSynced();
      const days = Number(params.days ?? 1);
      res = await claimAnmlDaysPrivate({
        keys,
        state,
        network,
        prove: offscreenProve,
        days,
      });
      activity = {
        kind: "claim",
        summary: `Claimed ${days}d ANML`,
        amountText: `+${days} ANML`,
        txHash: res.txHash,
      };
      break;
    }

    case "setCaretaker": {
      await ensureSynced();
      const percentages = params.percentages as Array<{ optionId: number; percent: number }>;
      res = await setCaretakerAllocation({
        keys,
        state,
        network,
        prove: offscreenProve,
        percentages,
      });
      activity = {
        kind: "vote",
        summary: "Updated Caretaker split",
        amountText: `${percentages.length} option${percentages.length === 1 ? "" : "s"}`,
        txHash: res.txHash,
      };
      break;
    }

    case "voteProposal": {
      await ensureSynced();
      const proposalId = BigInt(String(params.proposalId));
      const option = Number(params.option) === 1 ? 1 : 2;
      res = await voteHumanChamberProposal({
        keys,
        state,
        network,
        prove: offscreenProve,
        proposalId,
        option,
        round: params.round != null ? BigInt(String(params.round)) : 0n,
      });
      activity = {
        kind: "vote",
        summary: `Voted ${option === 1 ? "YES" : "NO"} on Prop #${proposalId}`,
        amountText: "Human chamber",
        txHash: res.txHash,
      };
      break;
    }

    case "bindHandle": {
      await ensureSynced();
      const handle = String(params.handle ?? "");
      res = await bindHandlePrivate({
        keys,
        state,
        network,
        prove: offscreenProve,
        handle,
      });
      activity = {
        kind: "vote",
        summary: handle ? `Bound handle @${handle}` : "Released handle",
        amountText: handle ? `@${handle}` : "Released",
        txHash: res.txHash,
      };
      break;
    }

    case "executeContract": {
      const contract = String(params.contract);
      const msgJson =
        typeof params.msg === "string" ? params.msg : JSON.stringify(params.msg ?? {});
      const privateDeposit = params.privateDeposit as
        | { denom: string; amount: string }
        | undefined;
      if (privateDeposit) {
        await ensureSynced();
        res = await executeContractPrivate({
          keys,
          state,
          network,
          prove: offscreenProve,
          contract,
          msgJson,
          depositDenom: privateDeposit.denom,
          depositAmount: BigInt(privateDeposit.amount),
          wasmGasLimit: params.wasmGasLimit ? BigInt(String(params.wasmGasLimit)) : 500_000n,
        });
        activity = {
          kind: "contract",
          summary: `Shielded call ${contract.slice(0, 12)}…`,
          amountText: `${formatMicro(privateDeposit.amount)} ${denomSymbol(privateDeposit.denom)}`,
          txHash: res.txHash,
        };
      } else {
        const funds = params.funds as Array<{ denom: string; amount: string }> | undefined;
        res = await executeContractPublic({
          keys,
          network,
          contract,
          msgJson,
          funds,
          gasLimit: params.wasmGasLimit ? Number(params.wasmGasLimit) : 500_000,
        });
        activity = {
          kind: "contract",
          summary: `Contract call ${contract.slice(0, 12)}…`,
          amountText: funds?.[0]
            ? `${formatMicro(funds[0].amount)} ${denomSymbol(funds[0].denom)}`
            : "Execute",
          txHash: res.txHash,
        };
      }
      break;
    }

    default:
      throw new Error(`Unsupported action: ${method}`);
  }

  await appendActivity(meta.id, {
    ...activity,
    id: crypto.randomUUID(),
    timestamp: Date.now(),
    status: "confirmed",
  });

  // Trigger background balance refresh
  void fetchPublicBalances(network.lcdUrl, keys.address)
    .then(async (pub) => {
      const s = await loadSyncState(meta.id);
      s.publicBalances = pub;
      await saveSyncState(meta.id, s);
    })
    .catch(() => {});

  return res;
}

function summarizeDappRequest(
  method: string,
  params: Record<string, unknown>,
): { title: string; rows: Array<{ label: string; value: string }>; isPrivate: boolean } {
  switch (method) {
    case "connect":
      return {
        title: "Connect Earth Wallet",
        rows: [
          { label: "Permissions", value: "View addresses, balances & request txs" },
          { label: "Chain", value: EARTH_CHAIN_ID },
        ],
        isPrivate: true,
      };
    case "send": {
      const recipient = String(params.recipient ?? "");
      const denom = String(params.denom ?? UERTH);
      const amount = String(params.amount ?? "0");
      const priv = params.mode === "shielded" || recipient.startsWith("erthz1");
      return {
        title: priv ? "Private Transfer" : "Public Transfer",
        rows: [
          { label: "Recipient", value: `${recipient.slice(0, 16)}…${recipient.slice(-6)}` },
          { label: "Amount", value: `${formatMicro(amount)} ${denomSymbol(denom)}` },
          { label: "Privacy", value: priv ? "Zero-Knowledge Shielded" : "Public" },
        ],
        isPrivate: priv,
      };
    }
    case "shield":
      return {
        title: "Shield Tokens",
        rows: [
          {
            label: "Amount",
            value: `${formatMicro(String(params.amount ?? "0"))} ${denomSymbol(String(params.denom ?? UERTH))}`,
          },
          { label: "Destination", value: "Your shielded pool" },
        ],
        isPrivate: true,
      };
    case "swap": {
      const priv = params.mode !== "public";
      return {
        title: priv ? "Shielded Swap" : "Public Swap",
        rows: [
          {
            label: "Pay",
            value: `${formatMicro(String(params.amountIn ?? "0"))} ${denomSymbol(String(params.denomIn ?? UERTH))}`,
          },
          {
            label: "Receive (min)",
            value: `${formatMicro(String(params.minAmountOut ?? "0"))} ${denomSymbol(String(params.denomOut ?? UANML))}`,
          },
          { label: "Proof", value: priv ? "Local UltraHonk ZK" : "Public secp256k1" },
        ],
        isPrivate: priv,
      };
    }
    case "addLiquidity":
      return {
        title: `Add Liquidity (Pool #${params.poolId})`,
        rows: [
          { label: "ERTH", value: `${formatMicro(String(params.amountA ?? "0"))} ERTH` },
          { label: "Token", value: `${formatMicro(String(params.amountB ?? "0"))}` },
        ],
        isPrivate: false,
      };
    case "removeLiquidity":
      return {
        title: `Remove Liquidity (Pool #${params.poolId})`,
        rows: [{ label: "LP Shares", value: formatMicro(String(params.shares ?? "0")) }],
        isPrivate: false,
      };
    case "claimAnml":
      return {
        title: "Claim Shielded ANML",
        rows: [
          { label: "Days", value: `${params.days ?? 1} day(s)` },
          { label: "Proof", value: "Anonymous PoP Claim ZK" },
        ],
        isPrivate: true,
      };
    case "setCaretaker": {
      const pcts = (params.percentages as Array<{ optionId: number; percent: number }>) ?? [];
      return {
        title: "Set Caretaker Allocation",
        rows: pcts.map((p) => ({ label: `Option #${p.optionId}`, value: `${p.percent}%` })),
        isPrivate: true,
      };
    }
    case "voteProposal":
      return {
        title: `Vote Proposal #${params.proposalId}`,
        rows: [
          { label: "Choice", value: Number(params.option) === 1 ? "YES" : "NO" },
          { label: "Chamber", value: "Human Assembly (Anonymous)" },
        ],
        isPrivate: true,
      };
    case "bindHandle":
      return {
        title: params.handle ? `Claim @${params.handle}` : "Release Handle",
        rows: [{ label: "Handle", value: params.handle ? `@${params.handle}` : "(release)" }],
        isPrivate: true,
      };
    case "executeContract": {
      const priv = Boolean(params.privateDeposit);
      const dep = params.privateDeposit as { denom: string; amount: string } | undefined;
      return {
        title: priv ? "Private Contract Call" : "Contract Call",
        rows: [
          { label: "Contract", value: `${String(params.contract ?? "").slice(0, 18)}…` },
          ...(dep
            ? [{ label: "Deposit", value: `${formatMicro(dep.amount)} ${denomSymbol(dep.denom)}` }]
            : []),
        ],
        isPrivate: priv,
      };
    }
    default:
      return { title: method, rows: [], isPrivate: false };
  }
}

async function openApprovalPopup(item: DeferredApproval): Promise<void> {
  const win = await chrome.windows.create({
    url: chrome.runtime.getURL("popup.html?approval=1"),
    type: "popup",
    width: 396,
    height: 620,
    focused: true,
  });
  item.windowId = win?.id;
}

function enqueueApproval(
  origin: string,
  siteTitle: string,
  method: string,
  params: Record<string, unknown>,
): Promise<unknown> {
  const summary = summarizeDappRequest(method, params);
  const request: PendingApproval = {
    id: crypto.randomUUID(),
    origin,
    siteTitle,
    method,
    params,
    summaryTitle: summary.title,
    summaryRows: summary.rows,
    isPrivate: summary.isPrivate,
    createdAt: Date.now(),
  };

  return new Promise((resolve, reject) => {
    const deferred: DeferredApproval = { request, resolve, reject };
    approvalQueue.push(deferred);
    void openApprovalPopup(deferred);
  });
}

// Reject pending approval if its popup window is closed by the user
chrome.windows.onRemoved.addListener((windowId) => {
  const idx = approvalQueue.findIndex((a) => a.windowId === windowId);
  if (idx !== -1) {
    const [removed] = approvalQueue.splice(idx, 1);
    removed.reject(new Error("User closed approval window"));
  }
});

// MARK: - Message Router

async function handleDappRequest(msg: {
  origin: string;
  title: string;
  method: string;
  params?: Record<string, unknown>;
}): Promise<unknown> {
  const { origin, title, method } = msg;
  const params = msg.params ?? {};
  const approved = await getApprovedOrigins();
  const isApproved = approved.includes(origin);

  if (method === "getAccount") {
    if (!isApproved || !vault.isUnlocked()) return null;
    const { meta } = await vault.getActiveKeys();
    return buildAccountSnapshot(meta);
  }

  if (method === "disconnect") {
    await revokeOrigin(origin);
    return { disconnected: true };
  }

  if (method === "connect") {
    if (isApproved && vault.isUnlocked()) {
      const { meta } = await vault.getActiveKeys();
      return buildAccountSnapshot(meta);
    }
    return enqueueApproval(origin, title, "connect", params);
  }

  if (!isApproved) {
    throw new Error("Site not connected. Call window.earth.connect() first.");
  }

  if (method === "getBalances") {
    if (!vault.isUnlocked()) throw new Error("Earth Wallet is locked");
    const { meta, keys } = await vault.getActiveKeys();
    const network = await getNetwork();
    try {
      const pub = await fetchPublicBalances(network.lcdUrl, keys.address);
      const s = await loadSyncState(meta.id);
      s.publicBalances = pub;
      await saveSyncState(meta.id, s);
    } catch {
      // use cached balances
    }
    return buildAccountSnapshot(meta);
  }

  if (method === "sync") {
    if (!vault.isUnlocked()) throw new Error("Earth Wallet is locked");
    await runSync();
    const { meta } = await vault.getActiveKeys();
    return buildAccountSnapshot(meta);
  }

  // Every write action requires explicit user confirmation in the popup
  return enqueueApproval(origin, title, method, params);
}

async function handlePopupRequest(msg: {
  action: string;
  payload?: Record<string, unknown>;
}): Promise<unknown> {
  const payload = msg.payload ?? {};

  switch (msg.action) {
    case "GET_STATUS": {
      const hasVault = await vault.hasVault();
      const unlocked = vault.isUnlocked();
      const { wallets, activeId } = await vault.getMetadata();
      const network = await getNetwork();
      const origins = await getApprovedOrigins();
      let account = null;
      if (unlocked && activeId) {
        const active = wallets.find((w) => w.id === activeId) ?? wallets[0];
        if (active) account = await buildAccountSnapshot(active);
      }
      return {
        hasVault,
        unlocked,
        wallets,
        activeId,
        account,
        network,
        approvedOrigins: origins,
        syncing: syncingNow,
        syncMessage: syncStatusMessage,
        pendingApproval: approvalQueue[0]?.request ?? null,
      };
    }

    case "CREATE_OR_IMPORT": {
      const res = await vault.createOrImportWallet({
        name: String(payload.name ?? "Earth Wallet"),
        password: String(payload.password ?? ""),
        mnemonic: typeof payload.mnemonic === "string" && payload.mnemonic.trim() ? payload.mnemonic : undefined,
        strength: payload.strength === 256 ? 256 : 128,
      });
      // Kick off initial public balance load
      const network = await getNetwork();
      const { keys } = await vault.getActiveKeys();
      try {
        const pub = await fetchPublicBalances(network.lcdUrl, keys.address);
        const s = await loadSyncState(res.meta.id);
        s.publicBalances = pub;
        await saveSyncState(res.meta.id, s);
      } catch {
        // non-fatal
      }
      return { meta: res.meta, mnemonic: res.mnemonic };
    }

    case "UNLOCK": {
      const meta = await vault.unlock(String(payload.password ?? ""));
      const snap = await buildAccountSnapshot(meta);
      void broadcastProviderEvent("accountsChanged", snap);
      return snap;
    }

    case "LOCK": {
      vault.lock();
      void broadcastProviderEvent("accountsChanged", null);
      return { locked: true };
    }

    case "SWITCH_WALLET": {
      const meta = await vault.switchActive(String(payload.id));
      const snap = await buildAccountSnapshot(meta);
      void broadcastProviderEvent("accountsChanged", snap);
      return snap;
    }

    case "EXPORT_MNEMONIC": {
      const mnemonic = await vault.exportMnemonic(String(payload.password ?? ""));
      return { mnemonic };
    }

    case "SYNC": {
      await runSync();
      const { meta } = await vault.getActiveKeys();
      return buildAccountSnapshot(meta);
    }

    case "EXECUTE_ACTION": {
      const method = String(payload.method);
      const params = (payload.params as Record<string, unknown>) ?? {};
      return executeWalletAction(method, params);
    }

    case "SET_NETWORK": {
      await setNetwork(payload as unknown as NetworkSettings);
      return { ok: true };
    }

    case "REVOKE_ORIGIN": {
      await revokeOrigin(String(payload.origin));
      return { ok: true };
    }

    case "RESOLVE_APPROVAL": {
      const id = String(payload.id);
      const approve = Boolean(payload.approve);
      const idx = approvalQueue.findIndex((a) => a.request.id === id);
      if (idx === -1) throw new Error("Approval request expired");
      const [item] = approvalQueue.splice(idx, 1);

      if (!approve) {
        item.reject(new Error("User rejected request"));
        if (item.windowId != null) chrome.windows.remove(item.windowId).catch(() => {});
        return { rejected: true };
      }

      try {
        let result: unknown;
        if (item.request.method === "connect") {
          await approveOrigin(item.request.origin);
          const { meta } = await vault.getActiveKeys();
          result = await buildAccountSnapshot(meta);
        } else {
          result = await executeWalletAction(item.request.method, item.request.params);
        }
        item.resolve(result);
        if (item.windowId != null) chrome.windows.remove(item.windowId).catch(() => {});
        return { ok: true, result };
      } catch (err) {
        item.reject(err instanceof Error ? err : new Error(String(err)));
        throw err;
      }
    }

    default:
      throw new Error(`Unknown popup action: ${msg.action}`);
  }
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "DAPP_REQUEST") {
    handleDappRequest(message)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) =>
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }),
      );
    return true;
  }

  if (message?.type === "POPUP_REQUEST") {
    handlePopupRequest(message)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) =>
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }),
      );
    return true;
  }

  return false;
});
