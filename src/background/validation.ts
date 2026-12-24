// Pure dApp request validation & human-readable approval summaries.
// Kept free of Chrome extension globals so it can be unit-tested directly in Vitest.

import { base64 } from "@scure/base";
import { EARTH_CHAIN_ID, UANML, UERTH, denomSymbol, formatMicro } from "../chain/config";
import { isValidShieldedAddress, isValidTransparentAddress } from "../crypto/keys";
import { MAX_NOTE_VALUE } from "../crypto/notes";

export type ConnectScope = "identity" | "ivk" | "fvk";

export const SCOPE_RANK: Record<ConnectScope, number> = {
  identity: 1,
  ivk: 2,
  fvk: 3,
};

export const MAX_PRIVATE_WASM_GAS_LIMIT = 10_000_000n;
export const MAX_CONTRACT_MSG_BYTES = 64 * 1024;
export const VALID_DENOM_RE = /^[a-zA-Z][a-zA-Z0-9/:._-]{2,127}$/;

export function parseConnectScope(raw: unknown): ConnectScope {
  if (raw === "fvk" || raw === "ivk" || raw === "identity") return raw;
  if (raw === undefined || raw === null || raw === "") return "identity";
  throw new Error(
    `Invalid connect scope "${String(raw)}" (expected "identity", "ivk", or "fvk")`,
  );
}

export function parseNonNegativeBigIntParam(
  raw: unknown,
  fieldName: string,
  defaultValue = 0n,
): bigint {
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

/**
 * Parses an optional non-negative integer bound, preserving explicit `0` / `0n`
 * while returning `undefined` when omitted or null.
 */
export function parseOptionalNonNegativeBigIntParam(
  raw: unknown,
  fieldName: string,
): bigint | undefined {
  if (raw === undefined || raw === null || raw === "") return undefined;
  return parseNonNegativeBigIntParam(raw, fieldName, 0n);
}

export function parseContractMsg(rawMsg: unknown): {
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

export interface NormalizedShieldParams {
  denom: string;
  amount: bigint;
  recipient?: string;
  memo: string;
}

export function validateShieldParams(params: Record<string, unknown>): NormalizedShieldParams {
  const denom =
    typeof params.denom === "string" && params.denom.trim() ? params.denom.trim() : UERTH;
  if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/") || denom === UANML) {
    throw new Error(`Invalid shield denom "${denom}"`);
  }
  const amount = parseNonNegativeBigIntParam(params.amount, "amount", 0n);
  if (amount <= 0n || amount > MAX_NOTE_VALUE) {
    throw new Error("Shield amount must be positive and within note value bounds");
  }
  let recipient: string | undefined;
  if (params.recipient !== undefined && params.recipient !== null && params.recipient !== "") {
    if (typeof params.recipient !== "string") {
      throw new Error("Invalid shield recipient address");
    }
    const trimmed = params.recipient.trim();
    if (trimmed) {
      if (!isValidShieldedAddress(trimmed)) {
        throw new Error("Invalid shield recipient (expected valid erthz1… shielded address)");
      }
      recipient = trimmed;
    }
  }
  const memo = typeof params.memo === "string" ? params.memo : "";
  if (new TextEncoder().encode(memo).length > 64) {
    throw new Error("Memo exceeds 64 bytes");
  }
  return { denom, amount, recipient, memo };
}

export interface NormalizedExecuteContractPrivateParams {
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

export function validateExecuteContractPrivateParams(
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
  const denom =
    typeof params.denom === "string" && params.denom.trim() ? params.denom.trim() : UANML;
  if (amount > 0n) {
    if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/")) {
      throw new Error(`Invalid deposit denom "${denom}"`);
    }
  }
  const rawGas = params.wasmGasLimit ?? params.wasm_gas_limit;
  const wasmGasLimit = parseNonNegativeBigIntParam(rawGas, "wasmGasLimit", 1_500_000n);
  if (wasmGasLimit < 1n || wasmGasLimit > MAX_PRIVATE_WASM_GAS_LIMIT) {
    throw new Error(
      `wasmGasLimit must be between 1 and ${MAX_PRIVATE_WASM_GAS_LIMIT.toString()}`,
    );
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
      const maxActivation = parseOptionalNonNegativeBigIntParam(
        item.maxActivation ?? item.max_activation,
        `membershipProofs[${idx}].maxActivation`,
      );
      const maxPredecessor = parseOptionalNonNegativeBigIntParam(
        item.maxPredecessor ?? item.max_predecessor,
        `membershipProofs[${idx}].maxPredecessor`,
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

export interface NormalizedExecuteContractParams {
  contract: string;
  msgJson: string;
  contractMethod: string;
  payloadPreview: string;
  funds: Array<{ denom: string; amount: string }>;
  privateDeposit?: { denom: string; amount: bigint };
  wasmGasLimit: bigint;
}

export function validateExecuteContractParams(
  params: Record<string, unknown>,
): NormalizedExecuteContractParams {
  const contract = typeof params.contract === "string" ? params.contract.trim() : "";
  if (!contract || !isValidTransparentAddress(contract)) {
    throw new Error("Invalid contract address (expected lowercase earth1… Bech32 address)");
  }
  const { msgJson, contractMethod, payloadPreview } = parseContractMsg(params.msg);

  let privateDeposit: { denom: string; amount: bigint } | undefined;
  if (params.privateDeposit !== undefined && params.privateDeposit !== null) {
    if (typeof params.privateDeposit !== "object" || Array.isArray(params.privateDeposit)) {
      throw new Error("Invalid privateDeposit");
    }
    const dep = params.privateDeposit as { denom?: unknown; amount?: unknown };
    const amt = parseNonNegativeBigIntParam(dep.amount, "privateDeposit.amount", 0n);
    if (amt <= 0n || amt > MAX_NOTE_VALUE) {
      throw new Error("Invalid privateDeposit.amount");
    }
    const denom = typeof dep.denom === "string" ? dep.denom.trim() : "";
    if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/")) {
      throw new Error(`Invalid privateDeposit.denom "${denom}"`);
    }
    privateDeposit = { denom, amount: amt };
  }

  const funds: Array<{ denom: string; amount: string }> = [];
  if (params.funds !== undefined && params.funds !== null) {
    if (!Array.isArray(params.funds)) {
      throw new Error("funds must be an array of { denom, amount }");
    }
    if (params.funds.length > 20) {
      throw new Error("Too many attached fund coins (max 20)");
    }
    for (let i = 0; i < params.funds.length; i++) {
      const entry = params.funds[i];
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new Error(`Invalid funds[${i}]`);
      }
      const coin = entry as { denom?: unknown; amount?: unknown };
      const denom = typeof coin.denom === "string" ? coin.denom.trim() : "";
      if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/")) {
        throw new Error(`Invalid funds[${i}].denom "${denom}"`);
      }
      const amt = parseNonNegativeBigIntParam(coin.amount, `funds[${i}].amount`, 0n);
      if (amt <= 0n) {
        throw new Error(`funds[${i}].amount must be positive`);
      }
      funds.push({ denom, amount: amt.toString() });
    }
  }

  if (privateDeposit && funds.length > 0) {
    throw new Error("Cannot combine privateDeposit with public funds");
  }

  const wasmGasLimit = parseNonNegativeBigIntParam(params.wasmGasLimit, "wasmGasLimit", 500_000n);
  if (wasmGasLimit < 1n || wasmGasLimit > MAX_PRIVATE_WASM_GAS_LIMIT) {
    throw new Error(
      `wasmGasLimit must be between 1 and ${MAX_PRIVATE_WASM_GAS_LIMIT.toString()}`,
    );
  }

  return {
    contract,
    msgJson,
    contractMethod,
    payloadPreview,
    funds,
    privateDeposit,
    wasmGasLimit,
  };
}

export function validateDappWriteParams(method: string, params: Record<string, unknown>): void {
  if (method === "shield") {
    validateShieldParams(params);
  } else if (method === "executeContractPrivate") {
    validateExecuteContractPrivateParams(params);
  } else if (method === "executeContract") {
    validateExecuteContractParams(params);
  }
}

export interface DappRequestSummary {
  title: string;
  rows: Array<{ label: string; value: string }>;
  payloadPreview?: string;
  isPrivate: boolean;
}

export function summarizeDappRequest(
  method: string,
  params: Record<string, unknown>,
  context?: { activeShieldedAddress?: string },
): DappRequestSummary {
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
    case "shield": {
      const normalized = validateShieldParams(params);
      const isExternal = Boolean(
        normalized.recipient && normalized.recipient !== context?.activeShieldedAddress,
      );
      return {
        title: isExternal ? "Shield to External Address" : "Shield Tokens",
        rows: [
          ...(isExternal
            ? [
                {
                  label: "Warning",
                  value: "External recipient — funds will leave your wallet",
                },
                { label: "Recipient", value: normalized.recipient! },
              ]
            : [{ label: "Destination", value: "Your shielded pool" }]),
          {
            label: "Amount",
            value: `${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`,
          },
        ],
        isPrivate: true,
      };
    }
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
            ? [
                {
                  label: "Identity Proof",
                  value: `${proofs} Anonymous ZK Proof${proofs === 1 ? "" : "s"}`,
                },
              ]
            : []),
          { label: "Privacy", value: "Anonymous (Zero-Knowledge)" },
        ],
        payloadPreview: normalized.payloadPreview,
        isPrivate: true,
      };
    }
    case "executeContract": {
      const normalized = validateExecuteContractParams(params);
      const priv = Boolean(normalized.privateDeposit);
      const fundRows = normalized.funds.map((coin, idx) => ({
        label:
          normalized.funds.length === 1
            ? "Attached Public Funds"
            : `Attached Public Funds #${idx + 1}`,
        value: `${formatMicro(coin.amount)} ${denomSymbol(coin.denom)}`,
      }));
      return {
        title: priv ? "Private Contract Call" : "Contract Call",
        rows: [
          { label: "Method", value: normalized.contractMethod },
          { label: "Contract", value: normalized.contract },
          ...(normalized.privateDeposit
            ? [
                {
                  label: "Shielded Deposit",
                  value: `${formatMicro(normalized.privateDeposit.amount.toString())} ${denomSymbol(normalized.privateDeposit.denom)}`,
                },
              ]
            : []),
          ...fundRows,
        ],
        payloadPreview: normalized.payloadPreview,
        isPrivate: priv,
      };
    }
    default:
      return { title: method, rows: [], isPrivate: false };
  }
}
