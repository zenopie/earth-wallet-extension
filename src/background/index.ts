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
import { base64 } from "@scure/base";
import { hexToBytes } from "../crypto/fr";
import { isValidTransparentAddress } from "../crypto/keys";
import { MAX_NOTE_VALUE } from "../crypto/notes";
import type { CircuitKind } from "../prover/localProver";
import { VaultManager, WalletMeta } from "../wallet/vault";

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

export type ConnectScope = "identity" | "ivk" | "fvk";

const SCOPE_RANK: Record<ConnectScope, number> = {
  identity: 1,
  ivk: 2,
  fvk: 3,
};

function parseConnectScope(raw: unknown): ConnectScope {
  if (raw === "fvk" || raw === "ivk" || raw === "identity") return raw;
  if (raw === undefined || raw === null || raw === "") return "identity";
  throw new Error(`Invalid connect scope "${String(raw)}" (expected "identity", "ivk", or "fvk")`);
}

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
          paymentDisclosure: res.paymentDisclosure,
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

const MAX_PRIVATE_WASM_GAS_LIMIT = 10_000_000n;
const MAX_CONTRACT_MSG_BYTES = 64 * 1024;
const VALID_DENOM_RE = /^[a-zA-Z][a-zA-Z0-9/:._-]{2,127}$/;

interface NormalizedExecuteContractPrivateParams {
  contract: string;
  msgJson: string;
  contractMethod: string;
  payloadPreview: string;
  denom: string;
  amount: bigint;
  wasmGasLimit: bigint;
  membershipProofs?: Array<{
    appScopeB64: string;
    signalB64: string;
    maxActivation?: bigint;
    maxPredecessor?: bigint;
  }>;
}

function parseNonNegativeBigIntParam(raw: unknown, fieldName: string, defaultValue = 0n): bigint {
  if (raw === undefined || raw === null || raw === "") return defaultValue;
  if (typeof raw === "bigint") {
    if (raw < 0n) throw new Error(`${fieldName} must be non-negative`);
    return raw;
  }
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error(`${fieldName} must be a non-negative integer`);
    }
    return BigInt(raw);
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new Error(`${fieldName} must be a non-negative integer`);
    }
    return BigInt(trimmed);
  }
  throw new Error(`Invalid ${fieldName}`);
}

function parseContractMsg(rawMsg: unknown): {
  msgJson: string;
  contractMethod: string;
  payloadPreview: string;
} {
  let parsed: unknown;
  let msgJson: string;
  if (typeof rawMsg === "string") {
    msgJson = rawMsg.trim();
    if (!msgJson) throw new Error("Missing contract msg");
    try {
      parsed = JSON.parse(msgJson);
    } catch {
      throw new Error("Contract msg must be valid JSON");
    }
  } else if (rawMsg && typeof rawMsg === "object" && !Array.isArray(rawMsg)) {
    parsed = rawMsg;
    msgJson = JSON.stringify(rawMsg);
  } else {
    throw new Error("Contract msg must be a JSON object");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Contract msg must be a JSON object");
  }
  const keys = Object.keys(parsed as Record<string, unknown>);
  if (keys.length === 0) {
    throw new Error("Contract msg object cannot be empty");
  }
  if (new TextEncoder().encode(msgJson).length > MAX_CONTRACT_MSG_BYTES) {
    throw new Error("Contract msg exceeds 64 KB limit");
  }
  const pretty = JSON.stringify(parsed, null, 2);
  const payloadPreview = pretty.length > 600 ? `${pretty.slice(0, 600)}…` : pretty;
  return { msgJson, contractMethod: keys[0], payloadPreview };
}

function validateExecuteContractPrivateParams(
  params: Record<string, unknown>,
): NormalizedExecuteContractPrivateParams {
  const contract = typeof params.contract === "string" ? params.contract.trim() : "";
  if (!contract || !isValidTransparentAddress(contract)) {
    throw new Error("Invalid contract address (expected lowercase earth1… Bech32 address)");
  }
  const { msgJson, contractMethod, payloadPreview } = parseContractMsg(params.msg);
  const amount = parseNonNegativeBigIntParam(params.amount, "amount", 0n);
  if (amount > MAX_NOTE_VALUE) {
    throw new Error("Deposit amount exceeds maximum note value");
  }
  const denom = typeof params.denom === "string" && params.denom.trim() ? params.denom.trim() : UANML;
  if (amount > 0n) {
    if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/")) {
      throw new Error(`Invalid deposit denom "${denom}"`);
    }
  }
  const rawGas = params.wasmGasLimit ?? params.wasm_gas_limit;
  const wasmGasLimit = parseNonNegativeBigIntParam(rawGas, "wasmGasLimit", 1_500_000n);
  if (wasmGasLimit < 1n || wasmGasLimit > MAX_PRIVATE_WASM_GAS_LIMIT) {
    throw new Error(`wasmGasLimit must be between 1 and ${MAX_PRIVATE_WASM_GAS_LIMIT.toString()}`);
  }

  const rawProofs = params.membershipProofs ?? params.membership_proofs;
  let membershipProofs: NormalizedExecuteContractPrivateParams["membershipProofs"];
  if (rawProofs !== undefined && rawProofs !== null) {
    if (!Array.isArray(rawProofs)) {
      throw new Error("membershipProofs must be an array");
    }
    if (rawProofs.length > 16) {
      throw new Error("Too many membershipProofs (max 16)");
    }
    membershipProofs = rawProofs.map((entry, idx) => {
      if (!entry || typeof entry !== "object") {
        throw new Error(`Invalid membershipProofs[${idx}]`);
      }
      const item = entry as Record<string, unknown>;
      const appScopeB64 = String(item.appScopeB64 ?? item.app_scope_b64 ?? "").trim();
      const signalB64 = String(item.signalB64 ?? item.signal_b64 ?? "").trim();
      if (!appScopeB64) throw new Error(`membershipProofs[${idx}] missing appScopeB64`);
      let scopeBytes: Uint8Array;
      let signalBytes: Uint8Array;
      try {
        scopeBytes = base64.decode(appScopeB64);
        signalBytes = signalB64 ? base64.decode(signalB64) : new Uint8Array(0);
      } catch {
        throw new Error(`membershipProofs[${idx}] contains invalid base64`);
      }
      if (scopeBytes.length < 1 || scopeBytes.length > 256) {
        throw new Error(`membershipProofs[${idx}] appScope must be 1..256 bytes`);
      }
      if (signalBytes.length > 4096) {
        throw new Error(`membershipProofs[${idx}] signal exceeds 4096 bytes`);
      }
      const maxActivation = parseNonNegativeBigIntParam(
        item.maxActivation ?? item.max_activation,
        `membershipProofs[${idx}].maxActivation`,
        0n,
      );
      const maxPredecessor = parseNonNegativeBigIntParam(
        item.maxPredecessor ?? item.max_predecessor,
        `membershipProofs[${idx}].maxPredecessor`,
        0n,
      );
      return { appScopeB64, signalB64, maxActivation, maxPredecessor };
    });
  }

  return {
    contract,
    msgJson,
    contractMethod,
    payloadPreview,
    denom,
    amount,
    wasmGasLimit,
    membershipProofs,
  };
}

function validateDappWriteParams(method: string, params: Record<string, unknown>): void {
  if (method === "executeContractPrivate") {
    validateExecuteContractPrivateParams(params);
  } else if (method === "executeContract") {
    const contract = typeof params.contract === "string" ? params.contract.trim() : "";
    if (!contract || !isValidTransparentAddress(contract)) {
      throw new Error("Invalid contract address (expected lowercase earth1… Bech32 address)");
    }
    parseContractMsg(params.msg);
    if (params.privateDeposit) {
      const dep = params.privateDeposit as { denom?: unknown; amount?: unknown };
      const amt = parseNonNegativeBigIntParam(dep.amount, "privateDeposit.amount", 0n);
      if (amt <= 0n || amt > MAX_NOTE_VALUE) {
        throw new Error("Invalid privateDeposit.amount");
      }
      const denom = typeof dep.denom === "string" ? dep.denom.trim() : "";
      if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/")) {
        throw new Error(`Invalid privateDeposit.denom "${denom}"`);
      }
    }
    if (params.wasmGasLimit !== undefined && params.wasmGasLimit !== null) {
      const g = parseNonNegativeBigIntParam(params.wasmGasLimit, "wasmGasLimit", 500_000n);
      if (g < 1n || g > MAX_PRIVATE_WASM_GAS_LIMIT) {
        throw new Error(`wasmGasLimit must be between 1 and ${MAX_PRIVATE_WASM_GAS_LIMIT.toString()}`);
      }
    }
  }
}

function summarizeDappRequest(
  method: string,
  params: Record<string, unknown>,
): {
  title: string;
  rows: Array<{ label: string; value: string }>;
  payloadPreview?: string;
  isPrivate: boolean;
} {
  switch (method) {
    case "connect": {
      const scope = parseConnectScope(params.scope);
      const permText =
        scope === "fvk"
          ? "Full Viewing Key (erthfvk1… — incoming, outgoing & spent notes; no spend authority)"
          : scope === "ivk"
            ? "Incoming Viewing Key (erthivk1… — incoming notes only; no spend or nullifier access)"
            : "View addresses, balances & request signed transactions";
      return {
        title:
          scope === "fvk"
            ? "Share Full Viewing Key"
            : scope === "ivk"
              ? "Share Incoming Viewing Key"
              : "Connect Earth Wallet",
        rows: [
          { label: "Scope", value: scope.toUpperCase() },
          { label: "Permissions", value: permText },
          { label: "Chain", value: EARTH_CHAIN_ID },
        ],
        isPrivate: true,
      };
    }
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
    case "executeContractPrivate": {
      const normalized = validateExecuteContractPrivateParams(params);
      const proofs = normalized.membershipProofs?.length ?? 0;
      return {
        title: "Private Contract Call",
        rows: [
          { label: "Method", value: normalized.contractMethod },
          { label: "Contract", value: normalized.contract },
          {
            label: "Shielded Deposit",
            value:
              normalized.amount > 0n
                ? `${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`
                : "None (gas only)",
          },
          { label: "Wasm Gas Limit", value: normalized.wasmGasLimit.toLocaleString() },
          ...(proofs > 0
            ? [{ label: "Identity Proof", value: `${proofs} Anonymous ZK Proof${proofs === 1 ? "" : "s"}` }]
            : []),
          { label: "Privacy", value: "Anonymous (Zero-Knowledge)" },
        ],
        payloadPreview: normalized.payloadPreview,
        isPrivate: true,
      };
    }
    case "executeContract": {
      const priv = Boolean(params.privateDeposit);
      const dep = params.privateDeposit as { denom: string; amount: string } | undefined;
      const parsed = parseContractMsg(params.msg);
      return {
        title: priv ? "Private Contract Call" : "Contract Call",
        rows: [
          { label: "Method", value: parsed.contractMethod },
          { label: "Contract", value: String(params.contract ?? "").trim() },
          ...(dep
            ? [{ label: "Deposit", value: `${formatMicro(dep.amount)} ${denomSymbol(dep.denom)}` }]
            : []),
        ],
        payloadPreview: parsed.payloadPreview,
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
