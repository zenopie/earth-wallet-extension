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
  verifyPaymentDisclosureOnChain,
  voteHumanChamberProposal,
} from "../chain/tx";
import { hexToBytes } from "../crypto/fr";
import type { CircuitKind } from "../prover/localProver";
import { VaultManager, WalletMeta } from "../wallet/vault";
import {
  type ConnectScope,
  SCOPE_RANK,
  parseConnectScope,
  summarizeDappRequest,
  validateAddLiquidityParams,
  validateBindHandleParams,
  validateClaimAnmlParams,
  validateDappWriteParams,
  validateExecuteContractParams,
  validateExecuteContractPrivateParams,
  validateRemoveLiquidityParams,
  validateSendParams,
  validateSetCaretakerParams,
  validateShieldParams,
  validateSwapParams,
  validateVoteProposalParams,
} from "./validation";

export type { ConnectScope };

const STORAGE_NETWORK_KEY = "earth_network_v1";
const STORAGE_ORIGIN_SCOPES_KEY = "earth_origin_scopes_v1";
const SYNC_KEY_PREFIX = "earth_sync_v3_";

const ALLOWED_DAPP_WRITE_METHODS = new Set([
  "send",
  "shield",
  "swap",
  "addLiquidity",
  "removeLiquidity",
  "claimAnml",
  "setCaretaker",
  "voteProposal",
  "bindHandle",
  "executeContract",
  "executeContractPrivate",
]);

/** Maps live tab IDs to their browser-authenticated origin (populated via DAPP_REQUEST sender). */
const tabOrigins = new Map<number, string>();

chrome.tabs.onRemoved.addListener((tabId) => {
  tabOrigins.delete(tabId);
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url !== undefined || changeInfo.status === "loading") {
    tabOrigins.delete(tabId);
  }
});

const vault = new VaultManager();

export interface PendingApproval {
  id: string;
  origin: string;
  siteTitle: string;
  method: string;
  params: Record<string, unknown>;
  summaryTitle: string;
  summaryRows: Array<{ label: string; value: string }>;
  payloadPreview?: string;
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

async function getOriginScopes(): Promise<Record<string, ConnectScope>> {
  const res = await chrome.storage.local.get(STORAGE_ORIGIN_SCOPES_KEY);
  return (res[STORAGE_ORIGIN_SCOPES_KEY] as Record<string, ConnectScope> | undefined) ?? {};
}

async function getApprovedOrigins(): Promise<string[]> {
  return Object.keys(await getOriginScopes());
}

async function approveOrigin(origin: string, scope: ConnectScope = "identity"): Promise<void> {
  const scopes = await getOriginScopes();
  const prev = scopes[origin];
  const next: ConnectScope =
    prev && SCOPE_RANK[prev] > SCOPE_RANK[scope] ? prev : scope;
  scopes[origin] = next;
  await chrome.storage.local.set({
    [STORAGE_ORIGIN_SCOPES_KEY]: scopes,
  });
}

async function revokeOrigin(origin: string): Promise<void> {
  const scopes = await getOriginScopes();
  delete scopes[origin];
  await chrome.storage.local.set({
    [STORAGE_ORIGIN_SCOPES_KEY]: scopes,
  });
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

async function broadcastApprovedTabs(
  event: string,
  payloadForScope: (scope: ConnectScope) => Promise<unknown>,
): Promise<void> {
  const scopes = await getOriginScopes();
  const cache = new Map<ConnectScope, unknown>();
  for (const [tabId, origin] of tabOrigins.entries()) {
    const granted = scopes[origin];
    if (!granted) continue;
    let payload: unknown;
    if (cache.has(granted)) {
      payload = cache.get(granted);
    } else {
      payload = await payloadForScope(granted);
      cache.set(granted, payload);
    }
    chrome.tabs
      .sendMessage(tabId, {
        type: "EARTH_PROVIDER_EVENT",
        event,
        expectedOrigin: origin,
        payload,
      })
      .catch(() => {
        tabOrigins.delete(tabId);
      });
  }
}

async function buildAccountSnapshot(
  meta: WalletMeta,
  scope?: ConnectScope,
  includePrivatePopupFields = false,
  includeViewingKeys = true,
) {
  const state = await loadSyncState(meta.id);
  const network = await getNetwork();
  const shieldedBalances = computeShieldedBalances(state.notes);
  const shieldedErthUerth = shieldedBalances[UERTH] ?? "0";
  const shieldedAnmlUanml = shieldedBalances[UANML] ?? "0";
  const base = {
    chainId: EARTH_CHAIN_ID,
    id: meta.id,
    name: meta.name,
    account: meta.account ?? 0,
    address: meta.address,
    shieldedAddress: meta.shieldedAddress,
    handle: state.handle,
    isRegistered: state.identityRegistered,
    registered: state.identityRegistered,
    publicBalances: state.publicBalances,
    shieldedBalances,
    shieldedErthUerth,
    shieldedAnmlUanml,
    noteCount: state.notes.filter((n) => !n.spent && BigInt(n.value) > 0n).length,
    verifiedHeight: state.verifiedHeight,
    lastSyncedAt: state.lastSyncedAt,
    network,
    ...(includePrivatePopupFields ? { activity: state.activity } : {}),
    ...(scope ? { scope } : {}),
  };

  if (includeViewingKeys && (scope === "ivk" || scope === "fvk")) {
    const { keys } = await vault.getActiveKeys();
    if (scope === "ivk") {
      return {
        ...base,
        incomingViewingKey: keys.incomingViewingKey,
        ivk: keys.incomingViewingKey,
      };
    }
    return {
      ...base,
      fullViewingKey: keys.fullViewingKey,
      fvk: keys.fullViewingKey,
      incomingViewingKey: keys.incomingViewingKey,
      ivk: keys.incomingViewingKey,
      outgoingViewingKey: keys.outgoingViewingKey,
      ovk: keys.outgoingViewingKey,
    };
  }
  return base;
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
    const snap = await buildAccountSnapshot(meta, undefined, false, false);
    void broadcastApprovedTabs("balancesChanged", async () => ({
      publicBalances: snap.publicBalances,
      shieldedBalances: snap.shieldedBalances,
      shieldedErthUerth: snap.shieldedErthUerth,
      shieldedAnmlUanml: snap.shieldedAnmlUanml,
      handle: snap.handle,
    }));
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
      const normalized = validateSendParams(params);
      if (normalized.isShielded) {
        await ensureSynced();
        res = await sendShieldedOrUnshield({
          keys,
          state,
          network,
          prove: offscreenProve,
          recipient: normalized.recipient,
          denom: normalized.denom,
          amount: normalized.amount,
          memo: normalized.memo,
        });
        activity = {
          kind: normalized.isUnshield ? "unshield" : "send",
          summary: normalized.isUnshield
            ? `Unshield to ${normalized.recipient.slice(0, 12)}…`
            : `Private send to ${normalized.recipient.slice(0, 12)}…`,
          amountText: `-${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`,
          txHash: res.txHash,
          paymentDisclosure: res.paymentDisclosure,
        };
      } else {
        res = await sendPublicTokens({
          keys,
          network,
          toAddress: normalized.recipient,
          denom: normalized.denom,
          amount: normalized.amount.toString(),
          memo: normalized.memo,
        });
        activity = {
          kind: "send",
          summary: `Send to ${normalized.recipient.slice(0, 12)}…`,
          amountText: `-${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`,
          txHash: res.txHash,
        };
      }
      break;
    }

    case "shield": {
      const normalized = validateShieldParams(params);
      res = await shieldPublicTokens({
        keys,
        network,
        denom: normalized.denom,
        amount: normalized.amount.toString(),
        recipientShieldedAddress: normalized.recipient,
        memo: normalized.memo,
      });
      const isExternal = Boolean(
        normalized.recipient && normalized.recipient !== keys.shieldedAddress,
      );
      activity = {
        kind: "shield",
        summary: isExternal
          ? `Shielded to ${normalized.recipient!.slice(0, 12)}…`
          : "Shielded to private pool",
        amountText: `${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`,
        txHash: res.txHash,
      };
      break;
    }

    case "swap": {
      const normalized = validateSwapParams(params);
      if (normalized.isPublicBuyAnml) {
        res = await buyAnmlPublic({
          keys,
          network,
          denomIn: normalized.denomIn,
          amountIn: normalized.amountIn.toString(),
          minAmountOut: normalized.minAmountOut.toString(),
        });
      } else {
        await ensureSynced();
        res = await swapShielded({
          keys,
          state,
          network,
          prove: offscreenProve,
          denomIn: normalized.denomIn,
          amountIn: normalized.amountIn,
          denomOut: normalized.denomOut,
          minAmountOut: normalized.minAmountOut,
        });
      }
      activity = {
        kind: "swap",
        summary: `Swap ${denomSymbol(normalized.denomIn)} → ${denomSymbol(normalized.denomOut)}`,
        amountText: `${formatMicro(normalized.amountIn.toString())} ${denomSymbol(normalized.denomIn)}`,
        txHash: res.txHash,
      };
      break;
    }

    case "addLiquidity": {
      const normalized = validateAddLiquidityParams(params);
      res = await addLiquidityPublic({
        keys,
        network,
        poolId: normalized.poolId,
        amountA: normalized.amountA.toString(),
        amountB: normalized.amountB.toString(),
        denomA: normalized.denomA,
        denomB: normalized.denomB,
        minShares: normalized.minShares.toString(),
      });
      activity = {
        kind: "swap",
        summary: `Add Liquidity Pool #${normalized.poolId}`,
        amountText: `${formatMicro(normalized.amountA.toString())} ${denomSymbol(normalized.denomA)}`,
        txHash: res.txHash,
      };
      break;
    }

    case "removeLiquidity": {
      const normalized = validateRemoveLiquidityParams(params);
      res = await removeLiquidityPublic({
        keys,
        network,
        poolId: normalized.poolId,
        shares: normalized.shares.toString(),
        tokenDenom: normalized.tokenDenom,
      });
      activity = {
        kind: "swap",
        summary: `Remove Liquidity Pool #${normalized.poolId}`,
        amountText: `${formatMicro(normalized.shares.toString())} LP`,
        txHash: res.txHash,
      };
      break;
    }

    case "claimAnml": {
      const normalized = validateClaimAnmlParams(params);
      await ensureSynced();
      res = await claimAnmlDaysPrivate({
        keys,
        state,
        network,
        prove: offscreenProve,
        days: normalized.days,
      });
      activity = {
        kind: "claim",
        summary: `Claimed ${normalized.days}d ANML`,
        amountText: `+${normalized.days} ANML`,
        txHash: res.txHash,
      };
      break;
    }

    case "setCaretaker": {
      const normalized = validateSetCaretakerParams(params);
      await ensureSynced();
      res = await setCaretakerAllocation({
        keys,
        state,
        network,
        prove: offscreenProve,
        percentages: normalized.percentages,
      });
      activity = {
        kind: "vote",
        summary: "Updated Caretaker split",
        amountText: `${normalized.percentages.length} option${normalized.percentages.length === 1 ? "" : "s"}`,
        txHash: res.txHash,
      };
      break;
    }

    case "voteProposal": {
      const normalized = validateVoteProposalParams(params);
      await ensureSynced();
      res = await voteHumanChamberProposal({
        keys,
        state,
        network,
        prove: offscreenProve,
        proposalId: normalized.proposalId,
        option: normalized.option,
        round: normalized.round,
      });
      activity = {
        kind: "vote",
        summary: `Voted ${normalized.option === 1 ? "YES" : "NO"} on Prop #${normalized.proposalId}`,
        amountText: "Human chamber",
        txHash: res.txHash,
      };
      break;
    }

    case "bindHandle": {
      const normalized = validateBindHandleParams(params);
      await ensureSynced();
      res = await bindHandlePrivate({
        keys,
        state,
        network,
        prove: offscreenProve,
        handle: normalized.handle,
      });
      activity = {
        kind: "vote",
        summary: normalized.handle ? `Bound handle @${normalized.handle}` : "Released handle",
        amountText: normalized.handle ? `@${normalized.handle}` : "Released",
        txHash: res.txHash,
      };
      break;
    }

    case "executeContractPrivate": {
      const normalized = validateExecuteContractPrivateParams(params);
      await ensureSynced();
      res = await executeContractPrivate({
        keys,
        state,
        network,
        prove: offscreenProve,
        contract: normalized.contract,
        msgJson: normalized.msgJson,
        depositDenom: normalized.amount > 0n ? normalized.denom : undefined,
        depositAmount: normalized.amount > 0n ? normalized.amount : undefined,
        wasmGasLimit: normalized.wasmGasLimit,
        membershipProofs: normalized.membershipProofs,
      });
      activity = {
        kind: "contract",
        summary: `Shielded ${normalized.contractMethod} (${normalized.contract.slice(0, 12)}…)`,
        amountText:
          normalized.amount > 0n
            ? `${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`
            : "Shielded",
        txHash: res.txHash,
      };
      break;
    }

    case "executeContract": {
      const normalized = validateExecuteContractParams(params);
      if (normalized.privateDeposit) {
        await ensureSynced();
        res = await executeContractPrivate({
          keys,
          state,
          network,
          prove: offscreenProve,
          contract: normalized.contract,
          msgJson: normalized.msgJson,
          depositDenom: normalized.privateDeposit.denom,
          depositAmount: normalized.privateDeposit.amount,
          wasmGasLimit: normalized.wasmGasLimit,
        });
        activity = {
          kind: "contract",
          summary: `Shielded ${normalized.contractMethod} (${normalized.contract.slice(0, 12)}…)`,
          amountText: `${formatMicro(normalized.privateDeposit.amount.toString())} ${denomSymbol(normalized.privateDeposit.denom)}`,
          txHash: res.txHash,
        };
      } else {
        res = await executeContractPublic({
          keys,
          network,
          contract: normalized.contract,
          msgJson: normalized.msgJson,
          funds: normalized.funds.length > 0 ? normalized.funds : undefined,
          gasLimit: Number(normalized.wasmGasLimit),
        });
        activity = {
          kind: "contract",
          summary: `Contract ${normalized.contractMethod} (${normalized.contract.slice(0, 12)}…)`,
          amountText: normalized.funds[0]
            ? `${formatMicro(normalized.funds[0].amount)} ${denomSymbol(normalized.funds[0].denom)}`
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

async function enqueueApproval(
  origin: string,
  siteTitle: string,
  method: string,
  params: Record<string, unknown>,
): Promise<unknown> {
  let activeShieldedAddress: string | undefined;
  try {
    const { wallets, activeId } = await vault.getMetadata();
    const active = wallets.find((w) => w.id === activeId) ?? wallets[0];
    activeShieldedAddress = active?.shieldedAddress;
  } catch {
    // non-fatal: defaults to treating external recipients safely
  }
  const summary = summarizeDappRequest(method, params, { activeShieldedAddress });
  const request: PendingApproval = {
    id: crypto.randomUUID(),
    origin,
    siteTitle,
    method,
    params,
    summaryTitle: summary.title,
    summaryRows: summary.rows,
    payloadPreview: summary.payloadPreview,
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
  const scopes = await getOriginScopes();
  const grantedScope = scopes[origin];
  const isApproved = Boolean(grantedScope);

  if (method === "getAccount") {
    if (!isApproved || !vault.isUnlocked()) return null;
    const { meta } = await vault.getActiveKeys();
    return buildAccountSnapshot(meta, grantedScope);
  }

  if (method === "disconnect") {
    await revokeOrigin(origin);
    return { disconnected: true };
  }

  if (method === "verifyPaymentDisclosure") {
    const disclosure = String(params.disclosure ?? "").trim();
    if (!disclosure) throw new Error("Missing payment disclosure (erthpay1...)");
    const network = await getNetwork();
    return verifyPaymentDisclosureOnChain(disclosure, network);
  }

  if (method === "connect") {
    const requestedScope = parseConnectScope(params.scope);
    if (
      isApproved &&
      grantedScope &&
      SCOPE_RANK[grantedScope] >= SCOPE_RANK[requestedScope] &&
      vault.isUnlocked()
    ) {
      const { meta } = await vault.getActiveKeys();
      return buildAccountSnapshot(meta, grantedScope);
    }
    return enqueueApproval(origin, title, "connect", { ...params, scope: requestedScope });
  }

  if (!isApproved) {
    throw new Error("Site not connected. Call window.earth.connect() first.");
  }

  if (method === "getViewingKeys") {
    if (!vault.isUnlocked()) throw new Error("Earth Wallet is locked");
    const { keys } = await vault.getActiveKeys();
    if (grantedScope === "fvk") {
      return {
        scope: "fvk",
        fullViewingKey: keys.fullViewingKey,
        fvk: keys.fullViewingKey,
        incomingViewingKey: keys.incomingViewingKey,
        ivk: keys.incomingViewingKey,
        outgoingViewingKey: keys.outgoingViewingKey,
        ovk: keys.outgoingViewingKey,
      };
    }
    if (grantedScope === "ivk") {
      return {
        scope: "ivk",
        incomingViewingKey: keys.incomingViewingKey,
        ivk: keys.incomingViewingKey,
      };
    }
    throw new Error(
      'Viewing keys not granted for this site. Reconnect with window.earth.connect({ scope: "ivk" | "fvk" }).',
    );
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
    return buildAccountSnapshot(meta, grantedScope);
  }

  if (method === "sync") {
    if (!vault.isUnlocked()) throw new Error("Earth Wallet is locked");
    await runSync();
    const { meta } = await vault.getActiveKeys();
    return buildAccountSnapshot(meta, grantedScope);
  }

  if (!ALLOWED_DAPP_WRITE_METHODS.has(method)) {
    throw new Error(`Unsupported Earth Wallet method: ${method}`);
  }

  // Validate dApp write inputs before opening an approval popup
  validateDappWriteParams(method, params);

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
      const originScopes = await getOriginScopes();
      let account = null;
      if (unlocked && activeId) {
        const active = wallets.find((w) => w.id === activeId) ?? wallets[0];
        if (active) account = await buildAccountSnapshot(active, undefined, true);
      }
      return {
        hasVault,
        unlocked,
        wallets,
        activeId,
        account,
        network,
        approvedOrigins: origins,
        originScopes,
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
      const snap = await buildAccountSnapshot(meta, undefined, true);
      // Never include viewing keys in unsolicited broadcasts
      void broadcastApprovedTabs("accountsChanged", (sc) =>
        buildAccountSnapshot(meta, sc, false, false),
      );
      return snap;
    }

    case "LOCK": {
      vault.lock();
      void broadcastApprovedTabs("accountsChanged", async () => null);
      return { locked: true };
    }

    case "SWITCH_WALLET": {
      const meta = await vault.switchActive(String(payload.id));
      const snap = await buildAccountSnapshot(meta, undefined, true);
      // Never include viewing keys in unsolicited broadcasts
      void broadcastApprovedTabs("accountsChanged", (sc) =>
        buildAccountSnapshot(meta, sc, false, false),
      );
      return snap;
    }

    case "EXPORT_MNEMONIC": {
      const mnemonic = await vault.exportMnemonic(String(payload.password ?? ""));
      return { mnemonic };
    }

    case "GET_VIEWING_KEYS": {
      const { keys } = await vault.getActiveKeys();
      return {
        fullViewingKey: keys.fullViewingKey,
        incomingViewingKey: keys.incomingViewingKey,
        outgoingViewingKey: keys.outgoingViewingKey,
      };
    }

    case "VERIFY_PAYMENT_DISCLOSURE": {
      const disclosure = String(payload.disclosure ?? "").trim();
      if (!disclosure) throw new Error("Paste an erthpay1… payment disclosure");
      const network = await getNetwork();
      return verifyPaymentDisclosureOnChain(disclosure, network);
    }

    case "SYNC": {
      await runSync();
      const { meta } = await vault.getActiveKeys();
      return buildAccountSnapshot(meta, undefined, true);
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
          const scope = parseConnectScope(item.request.params.scope);
          await approveOrigin(item.request.origin, scope);
          const { meta } = await vault.getActiveKeys();
          result = await buildAccountSnapshot(meta, scope);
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

function resolveSenderOrigin(sender: chrome.runtime.MessageSender): string | null {
  if (sender.origin && sender.origin !== "null") return sender.origin;
  if (sender.url) {
    try {
      const parsed = new URL(sender.url);
      if (parsed.origin && parsed.origin !== "null") return parsed.origin;
    } catch {
      return null;
    }
  }
  return null;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "DAPP_REQUEST") {
    const senderOrigin = resolveSenderOrigin(sender);
    if (!senderOrigin || sender.tab?.id == null) {
      sendResponse({ ok: false, error: "Invalid dApp request origin" });
      return false;
    }
    tabOrigins.set(sender.tab.id, senderOrigin);
    handleDappRequest({
      origin: senderOrigin,
      title: typeof message.title === "string" ? message.title : senderOrigin,
      method: String(message.method ?? ""),
      params: (message.params as Record<string, unknown> | undefined) ?? {},
    })
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) =>
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }),
      );
    return true;
  }

  if (message?.type === "POPUP_REQUEST") {
    const popupPrefix = chrome.runtime.getURL("popup.html");
    if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(popupPrefix)) {
      sendResponse({ ok: false, error: "Unauthorized popup request" });
      return false;
    }
    handlePopupRequest(message)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) =>
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }),
      );
    return true;
  }

  return false;
});
