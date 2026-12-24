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
export const VALID_HANDLE_RE = /^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$/;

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

function assertValidDenom(denom: string, fieldName: string, rejectShieldedOnly = false): void {
  if (!VALID_DENOM_RE.test(denom) || denom.startsWith("derth/")) {
    throw new Error(`Invalid ${fieldName} "${denom}"`);
  }
  if (rejectShieldedOnly && denom === UANML) {
    throw new Error(`${fieldName} "${denom}" is shielded-only and cannot be used in public actions`);
  }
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

export interface NormalizedSendParams {
  recipient: string;
  denom: string;
  amount: bigint;
  mode: "shielded" | "public";
  isShielded: boolean;
  isUnshield: boolean;
  memo: string;
}

export function validateSendParams(params: Record<string, unknown>): NormalizedSendParams {
  const recipient = typeof params.recipient === "string" ? params.recipient.trim() : "";
  const isShieldedAddr = isValidShieldedAddress(recipient);
  const isTransparentAddr = !isShieldedAddr && isValidTransparentAddress(recipient);
  if (!isShieldedAddr && !isTransparentAddr) {
    throw new Error("Invalid recipient address (expected valid erthz1… or earth1… address)");
  }

  let mode: "shielded" | "public";
  if (params.mode === undefined || params.mode === null || params.mode === "") {
    mode = isShieldedAddr ? "shielded" : "public";
  } else if (params.mode === "shielded" || params.mode === "public") {
    mode = params.mode;
  } else {
    throw new Error(`Invalid send mode "${String(params.mode)}" (expected "shielded" or "public")`);
  }
  if (isShieldedAddr && mode === "public") {
    throw new Error("Cannot send publicly to a shielded erthz1… address");
  }
  const isShielded = mode === "shielded" || isShieldedAddr;
  const isUnshield = isShielded && isTransparentAddr;

  const denom =
    typeof params.denom === "string" && params.denom.trim() ? params.denom.trim() : UERTH;
  assertValidDenom(denom, "denom", !isShielded);
  if (isUnshield && (denom === UANML || denom.startsWith("dexlp/"))) {
    throw new Error(`Denom "${denom}" cannot be unshielded to a public address`);
  }

  const amount = parseNonNegativeBigIntParam(params.amount, "amount", 0n);
  if (amount <= 0n || amount > MAX_NOTE_VALUE) {
    throw new Error("Send amount must be positive and within note value bounds");
  }

  const memo = typeof params.memo === "string" ? params.memo : "";
  if (isShielded && !isUnshield && new TextEncoder().encode(memo).length > 64) {
    throw new Error("Shielded memo exceeds 64 bytes");
  }
  if (new TextEncoder().encode(memo).length > 256) {
    throw new Error("Memo exceeds 256 bytes");
  }

  return { recipient, denom, amount, mode, isShielded, isUnshield, memo };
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
  assertValidDenom(denom, "denom", true);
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

export interface NormalizedSwapParams {
  denomIn: string;
  amountIn: bigint;
  denomOut: string;
  minAmountOut: bigint;
  mode: "shielded" | "public";
  isPublicBuyAnml: boolean;
}

export function validateSwapParams(params: Record<string, unknown>): NormalizedSwapParams {
  const denomIn =
    typeof params.denomIn === "string" && params.denomIn.trim() ? params.denomIn.trim() : UERTH;
  const denomOut =
    typeof params.denomOut === "string" && params.denomOut.trim() ? params.denomOut.trim() : UANML;
  assertValidDenom(denomIn, "denomIn", false);
  assertValidDenom(denomOut, "denomOut", false);
  if (denomIn === denomOut) {
    throw new Error("denomIn and denomOut must differ");
  }

  let mode: "shielded" | "public";
  if (params.mode === undefined || params.mode === null || params.mode === "") {
    mode = "shielded";
  } else if (params.mode === "shielded" || params.mode === "public") {
    mode = params.mode;
  } else {
    throw new Error(`Invalid swap mode "${String(params.mode)}" (expected "shielded" or "public")`);
  }

  const isPublicBuyAnml = mode === "public" && denomOut === UANML;
  if (isPublicBuyAnml && denomIn === UANML) {
    throw new Error("Public buyAnml cannot use shielded-only uanml as denomIn");
  }

  const amountIn = parseNonNegativeBigIntParam(params.amountIn, "amountIn", 0n);
  if (amountIn <= 0n || amountIn > MAX_NOTE_VALUE) {
    throw new Error("Swap amountIn must be positive and within note value bounds");
  }
  const minAmountOut = parseNonNegativeBigIntParam(params.minAmountOut, "minAmountOut", 1n);
  if (minAmountOut > MAX_NOTE_VALUE) {
    throw new Error("Swap minAmountOut exceeds maximum note value");
  }

  return { denomIn, amountIn, denomOut, minAmountOut, mode, isPublicBuyAnml };
}

export interface NormalizedAddLiquidityParams {
  poolId: number;
  amountA: bigint;
  amountB: bigint;
  denomA: string;
  denomB?: string;
  minShares: bigint;
}

export function validateAddLiquidityParams(
  params: Record<string, unknown>,
): NormalizedAddLiquidityParams {
  const poolIdBig = parseNonNegativeBigIntParam(params.poolId, "poolId", 0n);
  if (poolIdBig < 1n || poolIdBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("poolId must be a positive integer");
  }
  const amountA = parseNonNegativeBigIntParam(params.amountA, "amountA", 0n);
  const amountB = parseNonNegativeBigIntParam(params.amountB, "amountB", 0n);
  if (amountA <= 0n || amountB <= 0n) {
    throw new Error("addLiquidity amountA and amountB must both be positive");
  }
  const minShares = parseNonNegativeBigIntParam(params.minShares, "minShares", 1n);
  if (minShares < 1n) {
    throw new Error("minShares must be at least 1");
  }
  const denomA =
    typeof params.denomA === "string" && params.denomA.trim() ? params.denomA.trim() : UERTH;
  assertValidDenom(denomA, "denomA", true);

  let denomB: string | undefined;
  if (params.denomB !== undefined && params.denomB !== null && params.denomB !== "") {
    if (typeof params.denomB !== "string") throw new Error("Invalid denomB");
    const trimmed = params.denomB.trim();
    if (trimmed) {
      assertValidDenom(trimmed, "denomB", true);
      if (trimmed === denomA) {
        throw new Error("denomA and denomB must differ");
      }
      denomB = trimmed;
    }
  }

  return {
    poolId: Number(poolIdBig),
    amountA,
    amountB,
    denomA,
    denomB,
    minShares,
  };
}

export interface NormalizedRemoveLiquidityParams {
  poolId: number;
  shares: bigint;
  tokenDenom?: string;
}

export function validateRemoveLiquidityParams(
  params: Record<string, unknown>,
): NormalizedRemoveLiquidityParams {
  const poolIdBig = parseNonNegativeBigIntParam(params.poolId, "poolId", 0n);
  if (poolIdBig < 1n || poolIdBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("poolId must be a positive integer");
  }
  const shares = parseNonNegativeBigIntParam(params.shares, "shares", 0n);
  if (shares <= 0n) {
    throw new Error("shares must be positive");
  }
  let tokenDenom: string | undefined;
  if (params.tokenDenom !== undefined && params.tokenDenom !== null && params.tokenDenom !== "") {
    if (typeof params.tokenDenom !== "string") throw new Error("Invalid tokenDenom");
    const trimmed = params.tokenDenom.trim();
    if (trimmed) {
      assertValidDenom(trimmed, "tokenDenom", false);
      tokenDenom = trimmed;
    }
  }
  return { poolId: Number(poolIdBig), shares, tokenDenom };
}

export interface NormalizedClaimAnmlParams {
  days: number;
}

export function validateClaimAnmlParams(params: Record<string, unknown>): NormalizedClaimAnmlParams {
  const daysBig = parseNonNegativeBigIntParam(params.days, "days", 1n);
  if (daysBig < 1n || daysBig > 7n) {
    throw new Error("claimAnml days must be an integer between 1 and 7");
  }
  return { days: Number(daysBig) };
}

export interface NormalizedSetCaretakerParams {
  percentages: Array<{ optionId: number; percent: number }>;
}

export function validateSetCaretakerParams(
  params: Record<string, unknown>,
): NormalizedSetCaretakerParams {
  if (!Array.isArray(params.percentages)) {
    throw new Error("percentages must be an array");
  }
  if (params.percentages.length > 20) {
    throw new Error("Too many Caretaker allocation entries (max 20)");
  }
  const seen = new Set<number>();
  let total = 0;
  const percentages = params.percentages.map((entry, idx) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(`Invalid percentages[${idx}]`);
    }
    const item = entry as { optionId?: unknown; percent?: unknown };
    const optIdBig = parseNonNegativeBigIntParam(item.optionId, `percentages[${idx}].optionId`, 0n);
    if (optIdBig < 1n || optIdBig > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error(`percentages[${idx}].optionId must be a positive integer`);
    }
    const optionId = Number(optIdBig);
    if (seen.has(optionId)) {
      throw new Error(`Duplicate Caretaker optionId ${optionId}`);
    }
    seen.add(optionId);
    const pctBig = parseNonNegativeBigIntParam(item.percent, `percentages[${idx}].percent`, 0n);
    if (pctBig < 1n || pctBig > 100n) {
      throw new Error(`percentages[${idx}].percent must be between 1 and 100`);
    }
    const percent = Number(pctBig);
    total += percent;
    return { optionId, percent };
  });
  if (percentages.length > 0 && total !== 100) {
    throw new Error(`Caretaker percentages must sum to 100 (got ${total})`);
  }
  return { percentages };
}

export interface NormalizedVoteProposalParams {
  proposalId: bigint;
  option: 1 | 2;
  round: bigint;
}

export function validateVoteProposalParams(
  params: Record<string, unknown>,
): NormalizedVoteProposalParams {
  const proposalId = parseNonNegativeBigIntParam(params.proposalId, "proposalId", 0n);
  if (proposalId < 1n) {
    throw new Error("proposalId must be a positive integer");
  }
  const optionBig = parseNonNegativeBigIntParam(params.option, "option", 0n);
  if (optionBig !== 1n && optionBig !== 2n) {
    throw new Error("voteProposal option must be 1 (YES) or 2 (NO)");
  }
  const round = parseNonNegativeBigIntParam(params.round, "round", 0n);
  return { proposalId, option: optionBig === 1n ? 1 : 2, round };
}

export interface NormalizedBindHandleParams {
  handle: string;
}

export function validateBindHandleParams(
  params: Record<string, unknown>,
): NormalizedBindHandleParams {
  if (params.handle !== undefined && params.handle !== null && typeof params.handle !== "string") {
    throw new Error("handle must be a string");
  }
  const cleanHandle = String(params.handle ?? "")
    .trim()
    .toLowerCase()
    .replace(/^@/, "");
  if (cleanHandle !== "" && !VALID_HANDLE_RE.test(cleanHandle)) {
    throw new Error(
      `Invalid handle "${cleanHandle}" (expected 3–32 chars of a-z, 0-9, and -, no leading/trailing dash)`,
    );
  }
  return { handle: cleanHandle };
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
    assertValidDenom(denom, "denom", false);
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
    assertValidDenom(denom, "privateDeposit.denom", false);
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
      assertValidDenom(denom, `funds[${i}].denom`, false);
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
  switch (method) {
    case "send":
      validateSendParams(params);
      return;
    case "shield":
      validateShieldParams(params);
      return;
    case "swap":
      validateSwapParams(params);
      return;
    case "addLiquidity":
      validateAddLiquidityParams(params);
      return;
    case "removeLiquidity":
      validateRemoveLiquidityParams(params);
      return;
    case "claimAnml":
      validateClaimAnmlParams(params);
      return;
    case "setCaretaker":
      validateSetCaretakerParams(params);
      return;
    case "voteProposal":
      validateVoteProposalParams(params);
      return;
    case "bindHandle":
      validateBindHandleParams(params);
      return;
    case "executeContractPrivate":
      validateExecuteContractPrivateParams(params);
      return;
    case "executeContract":
      validateExecuteContractParams(params);
      return;
    default:
      throw new Error(`Unsupported Earth Wallet method: ${method}`);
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
      const normalized = validateSendParams(params);
      const title = normalized.isUnshield
        ? "Unshield to Public Address"
        : normalized.isShielded
          ? "Private Transfer"
          : "Public Transfer";
      return {
        title,
        rows: [
          { label: "Recipient", value: normalized.recipient },
          {
            label: "Amount",
            value: `${formatMicro(normalized.amount.toString())} ${denomSymbol(normalized.denom)}`,
          },
          {
            label: "Privacy",
            value: normalized.isUnshield
              ? "Shielded → Public Unshield"
              : normalized.isShielded
                ? "Zero-Knowledge Shielded"
                : "Public",
          },
        ],
        isPrivate: normalized.isShielded,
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
      const normalized = validateSwapParams(params);
      const isShieldedSwap = !normalized.isPublicBuyAnml;
      return {
        title: isShieldedSwap ? "Shielded Swap" : "Public Swap (Buy ANML)",
        rows: [
          {
            label: "Pay",
            value: `${formatMicro(normalized.amountIn.toString())} ${denomSymbol(normalized.denomIn)}`,
          },
          {
            label: "Receive (min)",
            value: `${formatMicro(normalized.minAmountOut.toString())} ${denomSymbol(normalized.denomOut)}`,
          },
          {
            label: "Proof",
            value: isShieldedSwap ? "Local UltraHonk ZK" : "Public secp256k1",
          },
        ],
        isPrivate: isShieldedSwap,
      };
    }
    case "addLiquidity": {
      const normalized = validateAddLiquidityParams(params);
      const tokenALabel = denomSymbol(normalized.denomA);
      const tokenBLabel = normalized.denomB ? denomSymbol(normalized.denomB) : "Pool Token";
      return {
        title: `Add Liquidity (Pool #${normalized.poolId})`,
        rows: [
          {
            label: tokenALabel,
            value: `${formatMicro(normalized.amountA.toString())} ${tokenALabel}`,
          },
          {
            label: tokenBLabel,
            value: `${formatMicro(normalized.amountB.toString())}${normalized.denomB ? ` ${tokenBLabel}` : ""}`,
          },
          { label: "Min LP Shares", value: formatMicro(normalized.minShares.toString()) },
        ],
        isPrivate: false,
      };
    }
    case "removeLiquidity": {
      const normalized = validateRemoveLiquidityParams(params);
      return {
        title: `Remove Liquidity (Pool #${normalized.poolId})`,
        rows: [
          {
            label: "LP Shares",
            value: `${formatMicro(normalized.shares.toString())} LP #${normalized.poolId}`,
          },
        ],
        isPrivate: false,
      };
    }
    case "claimAnml": {
      const normalized = validateClaimAnmlParams(params);
      return {
        title: "Claim Shielded ANML",
        rows: [
          { label: "Days", value: `${normalized.days} day(s)` },
          { label: "Proof", value: "Anonymous PoP Claim ZK" },
        ],
        isPrivate: true,
      };
    }
    case "setCaretaker": {
      const normalized = validateSetCaretakerParams(params);
      return {
        title:
          normalized.percentages.length === 0
            ? "Clear Caretaker Allocation"
            : "Set Caretaker Allocation",
        rows:
          normalized.percentages.length === 0
            ? [{ label: "Allocation", value: "Clear all options" }]
            : normalized.percentages.map((p) => ({
                label: `Option #${p.optionId}`,
                value: `${p.percent}%`,
              })),
        isPrivate: true,
      };
    }
    case "voteProposal": {
      const normalized = validateVoteProposalParams(params);
      return {
        title: `Vote Proposal #${normalized.proposalId.toString()}`,
        rows: [
          { label: "Choice", value: normalized.option === 1 ? "YES" : "NO" },
          { label: "Chamber", value: "Human Assembly (Anonymous)" },
        ],
        isPrivate: true,
      };
    }
    case "bindHandle": {
      const normalized = validateBindHandleParams(params);
      return {
        title: normalized.handle ? `Claim @${normalized.handle}` : "Release Handle",
        rows: [
          { label: "Handle", value: normalized.handle ? `@${normalized.handle}` : "(release)" },
        ],
        isPrivate: true,
      };
    }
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
