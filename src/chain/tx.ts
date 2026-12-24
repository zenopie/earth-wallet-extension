// Earth Network (earth-3) transparent (SIGN_MODE_DIRECT) and shielded private transaction builder + broadcaster.
// Implements PRIVACY_FORMATS.md §§10–12 and MsgExecuteContractPrivate.

import { secp256k1 } from "@noble/curves/secp256k1";
import { x25519 } from "@noble/curves/ed25519";
import { sha256 } from "@noble/hashes/sha256";
import { base64 } from "@scure/base";
import { EARTH_CHAIN_ID, MIN_GAS_PRICE_UERTH, NetworkSettings, UANML, UERTH } from "./config";
import {
  ProtoAction,
  ProtoBundle,
  ProtoStakeProof,
  ProtoWeightedVoteOption,
  encodeAuthInfo,
  encodeCosmosBankSend,
  encodeMsgAddLiquidity,
  encodeMsgAddLiquidityShielded,
  encodeMsgBindHandle,
  encodeMsgBuyAnml,
  encodeMsgClaimAnmlDays,
  encodeMsgExecuteContractPrivate,
  encodeMsgNoteSwap,
  encodeMsgRemoveLiquidity,
  encodeMsgRemoveLiquidityShielded,
  encodeMsgSetCaretaker,
  encodeMsgShield,
  encodeMsgStakeVote,
  encodeMsgVoteProposal,
  encodeShieldedMsgSend,
  encodeSignDoc,
  encodeSignerInfoDirect,
  encodeStakeProof,
  encodeTxBody,
  encodeTxRaw,
  encodeWasmExecuteContract,
} from "./proto";
import { OwnedPoolNote, SyncedWalletState, fetchKnownDenoms, fetchLatestBlock } from "./sync";
import {
  concatBytes,
  frFromBytesStrict,
  frFromHexStrict,
  frToBytes,
  frToHex,
  hexToBytes,
  randomBytes,
  randomFr,
  u32ToBytesBE,
  u64ToBytesBE,
} from "../crypto/fr";
import {
  GrumpkinPoint,
  bindingKey,
  isInfinity,
  pointToBytes,
  randomizeAK,
  randomizeASK,
  signBinding,
  signSpendAuth,
  valueCommit,
} from "../crypto/grumpkin";
import {
  DecodedShieldedAddress,
  EarthWalletKeys,
  decodePaymentDisclosure,
  decodeShieldedAddress,
  decodeTransparentAddress,
  deriveIdSecretGeneration,
  encodePaymentDisclosure,
} from "../crypto/keys";
import { PoseidonMerkleTree } from "../crypto/merkle";
import {
  TAG_BUNDLE,
  appScopeField,
  appSignalField,
  assetId,
  bytesField,
  countryField,
  dummyOutCiphertext,
  encryptOutCiphertext,
  encryptV1NoteWithEsk,
  encryptV2BlindNote,
  noteCm,
  noteNf,
  notePc,
  scopeField,
  scopeNullifier,
  signalField,
  utf8Field,
  verifyPaymentDisclosure,
} from "../crypto/notes";
import { poseidon2Hash } from "../crypto/poseidon2";
import type { CircuitKind } from "../prover/localProver";

export type ProveFn = (kind: CircuitKind, inputs: Record<string, unknown>) => Promise<Uint8Array>;

export interface BroadcastResult {
  txHash: string;
  code: number;
  rawLog: string;
  height?: number;
  /** Per-transaction `erthpay1...` payment disclosure for outgoing shielded transfers. */
  paymentDisclosure?: string;
}

async function fetchAccountInfo(
  lcdUrl: string,
  address: string,
): Promise<{ accountNumber: bigint; sequence: bigint }> {
  const res = await fetch(`${lcdUrl}/cosmos/auth/v1beta1/accounts/${address}`);
  if (!res.ok) {
    throw new Error(`Account lookup failed (HTTP ${res.status}). Fund ${address} with ERTH first.`);
  }
  const data = (await res.json()) as {
    account?: {
      account_number?: string;
      sequence?: string;
      base_account?: { account_number?: string; sequence?: string };
    };
  };
  const acc = data.account?.base_account ?? data.account;
  if (!acc) throw new Error("Account not found on chain");
  return {
    accountNumber: BigInt(acc.account_number ?? "0"),
    sequence: BigInt(acc.sequence ?? "0"),
  };
}

export async function broadcastTxRaw(
  lcdUrl: string,
  txRawBytes: Uint8Array,
): Promise<BroadcastResult> {
  const res = await fetch(`${lcdUrl}/cosmos/tx/v1beta1/txs`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      tx_bytes: base64.encode(txRawBytes),
      mode: "BROADCAST_MODE_SYNC",
    }),
  });
  const data = (await res.json()) as {
    tx_response?: { txhash?: string; code?: number; raw_log?: string; height?: string };
    message?: string;
  };
  if (!res.ok && !data.tx_response) {
    throw new Error(data.message ?? `Broadcast failed (HTTP ${res.status})`);
  }
  const tr = data.tx_response;
  if (!tr) throw new Error("Empty tx_response from node");
  if ((tr.code ?? 0) !== 0) {
    throw new Error(tr.raw_log || `Transaction rejected (code ${tr.code})`);
  }
  return {
    txHash: tr.txhash ?? "",
    code: tr.code ?? 0,
    rawLog: tr.raw_log ?? "",
    height: tr.height ? Number(tr.height) : undefined,
  };
}

// MARK: - Transparent SIGN_MODE_DIRECT Transactions

export async function signAndBroadcastTransparent(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  messages: Array<{ typeUrl: string; value: Uint8Array }>;
  gasLimit?: number;
  feeUerth?: string;
  memo?: string;
}): Promise<BroadcastResult> {
  const gasLimit = params.gasLimit ?? 300_000;
  const feeUerth = params.feeUerth ?? String(Math.max(2500, Math.ceil(gasLimit * 0.01)));
  const { accountNumber, sequence } = await fetchAccountInfo(
    params.network.lcdUrl,
    params.keys.address,
  );

  const bodyBytes = encodeTxBody({
    messages: params.messages,
    memo: params.memo ?? "",
  });
  const authInfoBytes = encodeAuthInfo({
    signerInfos: [encodeSignerInfoDirect(params.keys.pubKey, sequence)],
    fee: { amount: [{ denom: UERTH, amount: feeUerth }], gasLimit },
  });
  const signDocBytes = encodeSignDoc({
    bodyBytes,
    authInfoBytes,
    chainId: EARTH_CHAIN_ID,
    accountNumber,
  });
  const hash = sha256(signDocBytes);
  const sig = secp256k1.sign(hash, params.keys.privKey, { lowS: true });
  const txRaw = encodeTxRaw({
    bodyBytes,
    authInfoBytes,
    signatures: [sig.toCompactRawBytes()],
  });
  return broadcastTxRaw(params.network.lcdUrl, txRaw);
}

export async function sendPublicTokens(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  toAddress: string;
  denom: string;
  amount: string;
  memo?: string;
}): Promise<BroadcastResult> {
  return signAndBroadcastTransparent({
    keys: params.keys,
    network: params.network,
    messages: [
      {
        typeUrl: "/cosmos.bank.v1beta1.MsgSend",
        value: encodeCosmosBankSend({
          fromAddress: params.keys.address,
          toAddress: params.toAddress,
          amount: [{ denom: params.denom, amount: params.amount }],
        }),
      },
    ],
    gasLimit: 200_000,
    memo: params.memo,
  });
}

export async function shieldPublicTokens(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  denom: string;
  amount: string;
  recipientShieldedAddress?: string;
  memo?: string;
}): Promise<BroadcastResult> {
  const target = params.recipientShieldedAddress
    ? decodeShieldedAddress(params.recipientShieldedAddress)
    : { ownerPk: params.keys.ownerPk, ekPub: params.keys.ekPub };
  const rho = randomFr();
  const rcm = randomFr();
  const pc = notePc(target.ownerPk, rho, rcm);
  const ct = encryptV2BlindNote({
    ekPub: target.ekPub,
    rho,
    rcm,
    memo: params.memo ?? "",
  });
  return signAndBroadcastTransparent({
    keys: params.keys,
    network: params.network,
    messages: [
      {
        typeUrl: "/earth.shielded.v1.MsgShield",
        value: encodeMsgShield({
          sender: params.keys.address,
          denom: params.denom,
          amount: params.amount,
          pc: frToBytes(pc),
          ciphertext: ct,
        }),
      },
    ],
    gasLimit: 350_000,
  });
}

export async function buyAnmlPublic(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  denomIn: string;
  amountIn: string;
  minAmountOut: string;
}): Promise<BroadcastResult> {
  const rho = randomFr();
  const rcm = randomFr();
  const pc = notePc(params.keys.ownerPk, rho, rcm);
  const ct = encryptV2BlindNote({ ekPub: params.keys.ekPub, rho, rcm });
  return signAndBroadcastTransparent({
    keys: params.keys,
    network: params.network,
    messages: [
      {
        typeUrl: "/earth.dex.v1.MsgBuyAnml",
        value: encodeMsgBuyAnml({
          creator: params.keys.address,
          tokenIn: { denom: params.denomIn, amount: params.amountIn },
          minAmountOut: params.minAmountOut,
          pc: frToBytes(pc),
          ciphertext: ct,
        }),
      },
    ],
    gasLimit: 400_000,
  });
}

async function fetchPoolTokenDenom(lcdUrl: string, poolId: number): Promise<string> {
  const res = await fetch(`${lcdUrl}/earth/dex/v1/pool/${poolId}`);
  if (!res.ok) {
    throw new Error(`Failed to fetch DEX pool #${poolId} (HTTP ${res.status})`);
  }
  const data = (await res.json()) as {
    pool?: { reserve_token?: { denom?: string }; token_denom?: string };
  };
  const denom = data.pool?.reserve_token?.denom ?? data.pool?.token_denom ?? "";
  if (!denom) {
    throw new Error(`Pool #${poolId} has no reserve token denom`);
  }
  return denom;
}

export async function addLiquidityPublic(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  poolId: number;
  amountA: string;
  amountB: string;
  denomA?: string;
  denomB?: string;
  minShares: string;
}): Promise<BroadcastResult> {
  const denomA = params.denomA || UERTH;
  const denomB = params.denomB || (await fetchPoolTokenDenom(params.network.lcdUrl, params.poolId));
  return signAndBroadcastTransparent({
    keys: params.keys,
    network: params.network,
    messages: [
      {
        typeUrl: "/earth.dex.v1.MsgAddLiquidity",
        value: encodeMsgAddLiquidity({
          creator: params.keys.address,
          poolId: params.poolId,
          amountA: { denom: denomA, amount: params.amountA },
          amountB: { denom: denomB, amount: params.amountB },
          minShares: params.minShares,
        }),
      },
    ],
    gasLimit: 400_000,
  });
}

export async function removeLiquidityPublic(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  poolId: number;
  shares: string;
  tokenDenom?: string;
}): Promise<BroadcastResult> {
  const tokenDenom =
    params.tokenDenom || (await fetchPoolTokenDenom(params.network.lcdUrl, params.poolId));
  const isShieldedOnlyToken = tokenDenom === UANML;
  let pcBytes: Uint8Array | undefined;
  let ctBytes: Uint8Array | undefined;
  if (isShieldedOnlyToken) {
    const rho = randomFr();
    const rcm = randomFr();
    const pc = notePc(params.keys.ownerPk, rho, rcm);
    pcBytes = frToBytes(pc);
    ctBytes = encryptV2BlindNote({ ekPub: params.keys.ekPub, rho, rcm });
  }
  return signAndBroadcastTransparent({
    keys: params.keys,
    network: params.network,
    messages: [
      {
        typeUrl: "/earth.dex.v1.MsgRemoveLiquidity",
        value: encodeMsgRemoveLiquidity({
          creator: params.keys.address,
          poolId: params.poolId,
          shares: { denom: `dexlp/${params.poolId}`, amount: params.shares },
          pc: pcBytes,
          ciphertext: ctBytes,
        }),
      },
    ],
    gasLimit: 450_000,
  });
}

export async function executeContractPublic(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  contract: string;
  msgJson: string;
  funds?: Array<{ denom: string; amount: string }>;
  gasLimit?: number;
}): Promise<BroadcastResult> {
  return signAndBroadcastTransparent({
    keys: params.keys,
    network: params.network,
    messages: [
      {
        typeUrl: "/cosmwasm.wasm.v1.MsgExecuteContract",
        value: encodeWasmExecuteContract({
          sender: params.keys.address,
          contract: params.contract,
          msgJson: params.msgJson,
          funds: params.funds,
        }),
      },
    ],
    gasLimit: params.gasLimit ?? 500_000,
  });
}

// MARK: - Shielded Bundle Planning & Private Transaction Engine

interface PlannedSpend {
  isDummy: boolean;
  denom: string;
  asset: bigint;
  value: bigint;
  rho: bigint;
  rcm: bigint;
  position: number;
  path: bigint[];
  nf: bigint;
}

interface PlannedOutput {
  isDummy: boolean;
  isPayment: boolean;
  denom: string;
  asset: bigint;
  value: bigint;
  pc: bigint;
  cm: bigint;
  ciphertext: Uint8Array;
  recipient?: DecodedShieldedAddress;
  esk?: Uint8Array;
}

interface PlannedBundle {
  anchor: bigint;
  actions: Array<{
    spend: PlannedSpend;
    output: PlannedOutput;
    rcv: bigint;
    cv: GrumpkinPoint;
    alpha: bigint;
    rk: GrumpkinPoint;
    outCiphertext: Uint8Array;
  }>;
  balances: Array<{ denom: string; amount: bigint }>;
  digest: bigint;
}

function selectNotes(available: OwnedPoolNote[], denom: string, needed: bigint): OwnedPoolNote[] {
  const pool = available
    .filter((n) => !n.spent && n.denom === denom && BigInt(n.value) > 0n)
    .sort((a, b) => (BigInt(a.value) < BigInt(b.value) ? -1 : 1));
  const single = pool.find((n) => BigInt(n.value) >= needed);
  if (single) return [single];

  // Largest-first
  const desc = [...pool].reverse();
  const chosen: OwnedPoolNote[] = [];
  let sum = 0n;
  for (const n of desc) {
    chosen.push(n);
    sum += BigInt(n.value);
    if (sum >= needed) break;
  }
  if (sum < needed) {
    throw new Error(`Insufficient shielded ${denom} balance (need ${needed}, have ${sum})`);
  }
  return chosen;
}

/**
 * earth-3 Bundle.Digest():
 * H(TAG_BUNDLE, N, [anchor, nf, cm, cv.x, cv.y, rk.x, rk.y, Bytes(ct), Bytes(out_ct)]..., M, [AssetID(denom), amount]...).
 */
export function computeProtoBundleDigest(bundle: ProtoBundle): bigint {
  const fields: bigint[] = [TAG_BUNDLE, BigInt(bundle.actions.length)];
  for (const a of bundle.actions) {
    if (a.cv.length !== 64) throw new Error("cv must be 64 bytes");
    if (a.rk.length !== 64) throw new Error("rk must be 64 bytes");
    fields.push(
      frFromBytesStrict(a.anchor),
      frFromBytesStrict(a.nullifier),
      frFromBytesStrict(a.commitment),
      frFromBytesStrict(a.cv.subarray(0, 32)),
      frFromBytesStrict(a.cv.subarray(32, 64)),
      frFromBytesStrict(a.rk.subarray(0, 32)),
      frFromBytesStrict(a.rk.subarray(32, 64)),
      bytesField(a.ciphertext),
      bytesField(a.outCiphertext),
    );
  }
  fields.push(BigInt(bundle.balances.length));
  for (const b of bundle.balances) {
    fields.push(assetId(b.denom), b.amount);
  }
  return poseidon2Hash(fields);
}

/**
 * earth-3 StakeFields (22 fields): appends rk_x, rk_y after pending_exposed.
 */
export function computeStakeFields(p: ProtoStakeProof): bigint[] {
  const fieldOrZero = (b?: Uint8Array) => (!b || b.length === 0 ? 0n : frFromBytesStrict(b));
  const rkX = p.rk.length === 64 ? fieldOrZero(p.rk.subarray(0, 32)) : 0n;
  const rkY = p.rk.length === 64 ? fieldOrZero(p.rk.subarray(32, 64)) : 0n;
  return [
    fieldOrZero(p.anchor),
    fieldOrZero(p.nullifiers[0]),
    fieldOrZero(p.nullifiers[1]),
    fieldOrZero(p.commitment),
    bytesField(p.ciphertext),
    fieldOrZero(p.creditNullifier),
    fieldOrZero(p.creditCommitment),
    bytesField(p.creditCiphertext),
    p.clearBefore,
    fieldOrZero(p.debtRoot),
    fieldOrZero(p.groundworksTags[0]),
    fieldOrZero(p.groundworksTags[1]),
    fieldOrZero(p.creditGroundworksTag),
    fieldOrZero(p.voteTag),
    p.voteWeight,
    fieldOrZero(p.creditVoteTag),
    p.creditVoteWeight,
    fieldOrZero(p.pendingKey),
    p.pendingTime,
    p.pendingExposed,
    rkX,
    rkY,
  ];
}

function encodeVoteOptionsBytes(options: ProtoWeightedVoteOption[]): Uint8Array {
  const utf8 = new TextEncoder();
  const parts: Uint8Array[] = [];
  for (const o of options) {
    const wBytes = utf8.encode(o.weight);
    parts.push(u64ToBytesBE(o.option), u32ToBytesBE(wBytes.length), wBytes);
  }
  return concatBytes(...parts);
}

/**
 * earth-3 MsgStakeVote.SighashFields: inserts rk_x, rk_y after debt_root and before vintage.
 */
export function computeStakeVoteSighashFields(params: {
  proposalId: bigint;
  validator: string;
  options: ProtoWeightedVoteOption[];
  weight: bigint;
  voteNullifiers: Uint8Array[];
  debtRoot: Uint8Array;
  rk: Uint8Array;
  vintage?: number;
}): bigint[] {
  if (params.voteNullifiers.length !== 2) {
    throw new Error("MsgStakeVote requires exactly 2 vote nullifiers");
  }
  if (params.rk.length !== 64) {
    throw new Error("MsgStakeVote rk must be 64 bytes");
  }
  const fields: bigint[] = [
    params.proposalId,
    utf8Field(params.validator),
    bytesField(encodeVoteOptionsBytes(params.options)),
    params.weight,
    frFromBytesStrict(params.voteNullifiers[0]),
    frFromBytesStrict(params.voteNullifiers[1]),
    frFromBytesStrict(params.debtRoot),
    frFromBytesStrict(params.rk.subarray(0, 32)),
    frFromBytesStrict(params.rk.subarray(32, 64)),
  ];
  if (params.vintage && params.vintage !== 0) {
    fields.push(BigInt(params.vintage));
  }
  return fields;
}

function computeBundleDigest(bundle: PlannedBundle): bigint {
  const fields: bigint[] = [TAG_BUNDLE, BigInt(bundle.actions.length)];
  for (const a of bundle.actions) {
    fields.push(
      bundle.anchor,
      a.spend.nf,
      a.output.cm,
      a.cv.x,
      a.cv.y,
      a.rk.x,
      a.rk.y,
      bytesField(a.output.ciphertext),
      bytesField(a.outCiphertext),
    );
  }
  fields.push(BigInt(bundle.balances.length));
  for (const b of bundle.balances) {
    fields.push(assetId(b.denom), b.amount);
  }
  return poseidon2Hash(fields);
}

function randomNonZeroAlpha(ask: bigint, ak: GrumpkinPoint): { alpha: bigint; rk: GrumpkinPoint } {
  while (true) {
    const alpha = randomFr();
    const rsk = randomizeASK(ask, alpha);
    if (rsk === 0n) continue;
    const rk = randomizeAK(ak, alpha);
    if (!isInfinity(rk)) return { alpha, rk };
  }
}

function planBundle(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  releases: Record<string, bigint>;
  payments?: Array<{
    recipientShieldedAddress: string;
    denom: string;
    value: bigint;
    memo?: string;
  }>;
}): PlannedBundle {
  const tree = PoseidonMerkleTree.fromSerializedLeaves(params.state.noteTreeLeaves);
  const anchor = tree.root();
  const erthAsset = assetId(UERTH);

  // Sum needed per denom = public release + payment outputs
  const neededByDenom = new Map<string, bigint>();
  for (const [d, v] of Object.entries(params.releases)) {
    if (v > 0n) neededByDenom.set(d, (neededByDenom.get(d) ?? 0n) + v);
  }
  for (const p of params.payments ?? []) {
    if (p.value > 0n) neededByDenom.set(p.denom, (neededByDenom.get(p.denom) ?? 0n) + p.value);
  }

  const spends: PlannedSpend[] = [];
  const outputs: PlannedOutput[] = [];

  for (const p of params.payments ?? []) {
    const dest = decodeShieldedAddress(p.recipientShieldedAddress);
    const rho = randomFr();
    const rcm = randomFr();
    const asset = assetId(p.denom);
    const pc = notePc(dest.ownerPk, rho, rcm);
    const cm = noteCm(asset, p.value, pc);
    const { ciphertext: ct, esk } = encryptV1NoteWithEsk({
      ekPub: dest.ekPub,
      assetId: asset,
      value: p.value,
      rho,
      rcm,
      cm,
      memo: p.memo ?? "",
    });
    outputs.push({
      isDummy: false,
      isPayment: true,
      denom: p.denom,
      asset,
      value: p.value,
      pc,
      cm,
      ciphertext: ct,
      recipient: dest,
      esk,
    });
  }

  for (const [denom, needed] of neededByDenom.entries()) {
    const selected = selectNotes(params.state.notes, denom, needed);
    let inSum = 0n;
    const asset = assetId(denom);
    for (const n of selected) {
      const val = BigInt(n.value);
      inSum += val;
      const rho = frFromHexStrict(n.rhoHex);
      const rcm = frFromHexStrict(n.rcmHex);
      const nf = noteNf(params.keys.nk, rho, n.position);
      spends.push({
        isDummy: false,
        denom,
        asset,
        value: val,
        rho,
        rcm,
        position: n.position,
        path: tree.path(n.position).siblings,
        nf,
      });
    }
    const change = inSum - needed;
    if (change > 0n) {
      const rho = randomFr();
      const rcm = randomFr();
      const pc = notePc(params.keys.ownerPk, rho, rcm);
      const cm = noteCm(asset, change, pc);
      const { ciphertext: ct, esk } = encryptV1NoteWithEsk({
        ekPub: params.keys.ekPub,
        assetId: asset,
        value: change,
        rho,
        rcm,
        cm,
      });
      outputs.push({
        isDummy: false,
        isPayment: false,
        denom,
        asset,
        value: change,
        pc,
        cm,
        ciphertext: ct,
        recipient: { ownerPk: params.keys.ownerPk, ekPub: params.keys.ekPub },
        esk,
      });
    }
  }

  const actionCount = Math.max(spends.length, outputs.length, 2);
  if (actionCount > 16) {
    throw new Error(`Too many actions (${actionCount} > 16). Merge small notes first.`);
  }

  while (spends.length < actionCount) {
    const rho = randomFr();
    const rcm = randomFr();
    spends.push({
      isDummy: true,
      denom: UERTH,
      asset: erthAsset,
      value: 0n,
      rho,
      rcm,
      position: 0,
      path: new Array(32).fill(0n),
      nf: noteNf(params.keys.nk, rho, 0),
    });
  }

  while (outputs.length < actionCount) {
    const rho = randomFr();
    const rcm = randomFr();
    const dummyPk = randomFr();
    const dummyEkPub = x25519.getPublicKey(randomBytes(32));
    const pc = notePc(dummyPk, rho, rcm);
    const cm = noteCm(erthAsset, 0n, pc);
    const { ciphertext: ct } = encryptV1NoteWithEsk({
      ekPub: dummyEkPub,
      assetId: erthAsset,
      value: 0n,
      rho,
      rcm,
      cm,
    });
    outputs.push({
      isDummy: true,
      isPayment: false,
      denom: UERTH,
      asset: erthAsset,
      value: 0n,
      pc,
      cm,
      ciphertext: ct,
    });
  }

  const actions = spends.map((spend, i) => {
    const output = outputs[i];
    const rcv = randomFr();
    const cv = valueCommit(spend.asset, spend.value, output.asset, output.value, rcv);
    const { alpha, rk } = randomNonZeroAlpha(params.keys.ask, params.keys.ak);
    const outCiphertext =
      !output.isDummy && output.recipient && output.esk
        ? encryptOutCiphertext({
            ovk: params.keys.ovk,
            recipientEkPub: output.recipient.ekPub,
            esk: output.esk,
            cm: output.cm,
            cv: pointToBytes(cv),
            epk: output.ciphertext.subarray(0, 32),
          })
        : dummyOutCiphertext();
    return { spend, output, rcv, cv, alpha, rk, outCiphertext };
  });

  const balances = Object.entries(params.releases)
    .filter(([, amt]) => amt > 0n)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([denom, amount]) => ({ denom, amount }));

  const planned: PlannedBundle = { anchor, actions, balances, digest: 0n };
  planned.digest = computeBundleDigest(planned);
  return planned;
}

function fieldHex(x: bigint): string {
  return "0x" + frToHex(x);
}

async function proveBundle(
  bundle: PlannedBundle,
  keys: EarthWalletKeys,
  sighash: bigint,
  prove: ProveFn,
): Promise<ProtoBundle> {
  const protoActions: ProtoAction[] = [];
  const rcvs: bigint[] = [];

  for (const a of bundle.actions) {
    const inputs = {
      ak_x: fieldHex(keys.ak.x),
      ak_y: fieldHex(keys.ak.y),
      alpha: fieldHex(a.alpha),
      nk: fieldHex(keys.nk),
      s_asset: fieldHex(a.spend.asset),
      s_value: a.spend.value.toString(),
      s_rho: fieldHex(a.spend.rho),
      s_rcm: fieldHex(a.spend.rcm),
      s_pos: a.spend.position,
      s_path: a.spend.path.map(fieldHex),
      o_asset: fieldHex(a.output.asset),
      o_value: a.output.value.toString(),
      o_pc: fieldHex(a.output.pc),
      rcv: fieldHex(a.rcv),
      anchor: fieldHex(bundle.anchor),
      nf: fieldHex(a.spend.nf),
      cm_out: fieldHex(a.output.cm),
      cv_x: fieldHex(a.cv.x),
      cv_y: fieldHex(a.cv.y),
      rk_x: fieldHex(a.rk.x),
      rk_y: fieldHex(a.rk.y),
      sighash: fieldHex(sighash),
    };
    const proof = await prove("action", inputs);
    const rsk = randomizeASK(keys.ask, a.alpha);
    const spendAuthSig = signSpendAuth(rsk, sighash, randomBytes(32));
    rcvs.push(a.rcv);
    protoActions.push({
      anchor: frToBytes(bundle.anchor),
      nullifier: frToBytes(a.spend.nf),
      commitment: frToBytes(a.output.cm),
      cv: pointToBytes(a.cv),
      ciphertext: a.output.ciphertext,
      proof,
      rk: pointToBytes(a.rk),
      spendAuthSig,
      outCiphertext: a.outCiphertext,
    });
  }

  const bsk = bindingKey(rcvs);
  const bindingSig = signBinding(bsk, sighash, randomBytes(32));
  return { actions: protoActions, balances: bundle.balances, bindingSig };
}

function computeTxSighash(params: {
  typeUrl: string;
  bundleDigests: bigint[];
  memo: string;
  timeoutHeight: bigint;
  gasLimit: bigint;
  msgFields: bigint[];
}): bigint {
  return signalField(params.typeUrl, EARTH_CHAIN_ID, [
    BigInt(params.bundleDigests.length),
    ...params.bundleDigests,
    utf8Field(params.memo),
    params.timeoutHeight,
    params.gasLimit,
    ...params.msgFields,
  ]);
}

async function broadcastUnsignedPrivateTx(params: {
  network: NetworkSettings;
  typeUrl: string;
  msgBytes: Uint8Array;
  feeUerth: bigint;
  gasLimit: bigint;
  timeoutHeight: bigint;
  memo?: string;
}): Promise<BroadcastResult> {
  const bodyBytes = encodeTxBody({
    messages: [{ typeUrl: params.typeUrl, value: params.msgBytes }],
    memo: params.memo ?? "",
    timeoutHeight: params.timeoutHeight,
  });
  const authInfoBytes = encodeAuthInfo({
    signerInfos: [],
    fee: { amount: [{ denom: UERTH, amount: params.feeUerth.toString() }], gasLimit: params.gasLimit },
  });
  const txRaw = encodeTxRaw({ bodyBytes, authInfoBytes, signatures: [] });
  return broadcastTxRaw(params.network.lcdUrl, txRaw);
}

// MARK: - High-level Private Actions

export const DEFAULT_BUNDLE_GAS = 100_000n;
export const DEFAULT_ACTION_GAS = 2_300_000n; // ProofVerificationGas (2M) + 2 * NoteGas (150k)
export const BASE_PRIVATE_WASM_GAS = 100_000n;
export const DEFAULT_MEMBERSHIP_PROOF_GAS = 2_000_000n;
export const DEFAULT_NOTE_GAS = 150_000n;
export const MIN_PRIVATE_FEE_UERTH = 10_000n;
const CLOCK_MARGIN_SECONDS = 60n;

export function computePrivateGasAndFee(params: {
  actionCount: number;
  extraActionGas?: bigint;
  msgBytesLen?: number;
  minGasPriceUerth?: number;
  minFeeUerth?: bigint;
}): { gasLimit: bigint; feeUerth: bigint } {
  const actions = BigInt(Math.max(1, params.actionCount));
  const bundleGas = DEFAULT_BUNDLE_GAS + actions * DEFAULT_ACTION_GAS;
  const estimatedTxBytes = actions * 16_000n + BigInt(Math.max(0, params.msgBytesLen ?? 0)) + 2_000n;
  const txSizeGas = estimatedTxBytes * 10n;
  const usedGas = bundleGas + (params.extraActionGas ?? 0n) + txSizeGas;
  // ~10% + 250k headroom: safely above actual gas consumed and well below 2x PrivateGasCeiling.
  const gasLimit = usedGas + usedGas / 10n + 250_000n;
  const pricePpm = BigInt(Math.round((params.minGasPriceUerth ?? MIN_GAS_PRICE_UERTH) * 1_000_000));
  const requiredFee = (gasLimit * pricePpm + 999_999n) / 1_000_000n;
  const minFee = params.minFeeUerth ?? MIN_PRIVATE_FEE_UERTH;
  const feeUerth = requiredFee > minFee ? requiredFee : minFee;
  return { gasLimit, feeUerth };
}

export function computePrivateWasmGasAndFee(params: {
  actionCount: number;
  wasmGasLimit: bigint;
  msgBytesLen?: number;
  minGasPriceUerth?: number;
  minFeeUerth?: bigint;
}): { gasLimit: bigint; feeUerth: bigint } {
  return computePrivateGasAndFee({
    actionCount: params.actionCount,
    extraActionGas: BASE_PRIVATE_WASM_GAS + params.wasmGasLimit,
    msgBytesLen: params.msgBytesLen,
    minGasPriceUerth: params.minGasPriceUerth,
    minFeeUerth: params.minFeeUerth,
  });
}

function planBundleWithDynamicFee(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  baseReleases?: Record<string, bigint>;
  payments?: Array<{
    recipientShieldedAddress: string;
    denom: string;
    value: bigint;
    memo?: string;
  }>;
  extraActionGas?: bigint;
  msgBytesLen?: number;
  minFeeUerth?: bigint;
}): { planned: PlannedBundle; gasLimit: bigint; fee: bigint } {
  let actionCount = 2;
  let gasLimit = 0n;
  let fee = 0n;
  let planned: PlannedBundle | null = null;
  for (let pass = 0; pass < 4; pass++) {
    const est = computePrivateGasAndFee({
      actionCount,
      extraActionGas: params.extraActionGas,
      msgBytesLen: params.msgBytesLen,
      minFeeUerth: params.minFeeUerth,
    });
    gasLimit = est.gasLimit;
    fee = est.feeUerth;
    const releases: Record<string, bigint> = { ...(params.baseReleases ?? {}) };
    releases[UERTH] = (releases[UERTH] ?? 0n) + fee;
    planned = planBundle({
      keys: params.keys,
      state: params.state,
      releases,
      payments: params.payments,
    });
    if (planned.actions.length === actionCount) break;
    actionCount = planned.actions.length;
  }
  return { planned: planned!, gasLimit, fee };
}

function u64Hex(v: bigint | number): string {
  const b = typeof v === "bigint" ? v : BigInt(Math.max(0, Math.trunc(v)));
  return "0x" + b.toString(16);
}

interface LeaseBoundsResponse {
  blockTime: bigint;
  activationMarginSeconds: bigint;
  handleLeaseSeconds: bigint;
  handleClaimBound: bigint;
  caretakerLeaseSeconds: bigint;
  caretakerCastBound: bigint;
  claimEarliestDay: bigint;
}

async function fetchLeaseBounds(lcdUrl: string): Promise<LeaseBoundsResponse> {
  const res = await fetch(`${lcdUrl}/earth/personhood/v1/lease_bounds`);
  if (!res.ok) {
    throw new Error(`Failed to query lease bounds (HTTP ${res.status})`);
  }
  const j = (await res.json()) as Record<string, string | number | undefined>;
  const i64 = (k: string): bigint => {
    const v = j[k];
    if (v === undefined || v === null || v === "") return 0n;
    return BigInt(String(v));
  };
  return {
    blockTime: i64("block_time"),
    activationMarginSeconds: i64("activation_margin_seconds"),
    handleLeaseSeconds: i64("handle_lease_seconds"),
    handleClaimBound: i64("handle_claim_bound"),
    caretakerLeaseSeconds: i64("caretaker_lease_seconds"),
    caretakerCastBound: i64("caretaker_cast_bound"),
    claimEarliestDay: i64("claim_earliest_day"),
  };
}

function computePredecessorBound(chainBound: bigint): bigint {
  if (chainBound <= 0n) return 0n;
  const raw = chainBound - CLOCK_MARGIN_SECONDS;
  if (raw <= 0n) return 0n;
  const floored = (raw / 3600n) * 3600n;
  return floored < chainBound ? floored : chainBound - 1n;
}

interface BallotInputsResponse {
  scope: bigint;
  excludedDsc: bigint;
  excludedCountry: bigint;
  maxActivation: bigint;
  round: bigint;
  maxPredecessor: bigint;
}

async function fetchBallotInputs(lcdUrl: string, proposalId: bigint): Promise<BallotInputsResponse | null> {
  try {
    const res = await fetch(`${lcdUrl}/earth/assembly/v1/ballot_inputs?proposal_id=${proposalId}`);
    if (!res.ok) return null;
    const j = (await res.json()) as Record<string, string | number | undefined>;
    const parseB64Field = (k: string): bigint => {
      const s = typeof j[k] === "string" ? j[k] : "";
      if (!s) return 0n;
      const bytes = base64.decode(s);
      return bytes.length === 0 ? 0n : frFromBytesStrict(bytes);
    };
    const parseU64 = (k: string, fallback: bigint): bigint => {
      const v = j[k];
      if (v === undefined || v === null || v === "") return fallback;
      return BigInt(String(v));
    };
    return {
      scope: parseB64Field("scope"),
      excludedDsc: parseB64Field("excluded_dsc"),
      excludedCountry: parseB64Field("excluded_country"),
      maxActivation: parseU64("max_activation", NO_BOUND),
      round: parseU64("round", 0n),
      maxPredecessor: parseU64("max_predecessor", 0n),
    };
  } catch {
    return null;
  }
}

export function buildSetCaretakerSighashFields(params: {
  percentages: ReadonlyArray<{ optionId: number; percent: number }>;
  root: bigint;
  nullifier: bigint;
  maxPredecessor: bigint;
}): bigint[] {
  const fields: bigint[] = [];
  for (const e of params.percentages) {
    fields.push(BigInt(e.optionId), BigInt(e.percent));
  }
  fields.push(params.root, params.nullifier, params.maxPredecessor);
  return fields;
}

export function buildBindHandleSighashFields(params: {
  handle: string;
  ownerPk: bigint;
  ekPub: Uint8Array;
  root: bigint;
  nullifier: bigint;
  maxPredecessor: bigint;
}): bigint[] {
  return [
    utf8Field(params.handle),
    params.handle ? params.ownerPk : 0n,
    params.handle ? bytesField(params.ekPub) : bytesField(new Uint8Array(0)),
    params.root,
    params.nullifier,
    params.maxPredecessor,
  ];
}

export function buildVoteProposalSighashFields(params: {
  proposalId: bigint;
  option: number;
  root: bigint;
  nullifier: bigint;
}): bigint[] {
  return [params.proposalId, BigInt(params.option), params.root, params.nullifier];
}

export function buildClaimAnmlDaysSighashFields(params: {
  firstDay: bigint;
  day: bigint;
  pc: bigint;
  ciphertext: Uint8Array;
  root: bigint;
  nullifiers: readonly bigint[];
}): bigint[] {
  return [
    params.firstDay,
    params.day,
    params.pc,
    bytesField(params.ciphertext),
    params.root,
    BigInt(params.nullifiers.length),
    ...params.nullifiers,
  ];
}

export async function sendShieldedOrUnshield(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  recipient: string; // erthz1... (shielded) or earth1... (unshield)
  denom: string;
  amount: bigint;
  memo?: string;
}): Promise<BroadcastResult> {
  const latest = await fetchLatestBlock(params.network.lcdUrl);
  const timeoutHeight = BigInt(latest.height + 50);
  const isUnshield = params.recipient.startsWith("earth1");
  const memo = isUnshield ? (params.memo ?? "") : "";

  const baseReleases: Record<string, bigint> = {};
  if (isUnshield) {
    baseReleases[params.denom] = params.amount;
  }

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    baseReleases,
    payments: isUnshield
      ? []
      : [
          {
            recipientShieldedAddress: params.recipient,
            denom: params.denom,
            value: params.amount,
            memo: params.memo,
          },
        ],
  });

  const typeUrl = "/earth.shielded.v1.MsgSend";
  const receiverField = isUnshield
    ? bytesField(decodeTransparentAddress(params.recipient))
    : bytesField(new Uint8Array(0));
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo,
    timeoutHeight,
    gasLimit,
    msgFields: [receiverField, fee],
  });

  const bundle = await proveBundle(planned, params.keys, sighash, params.prove);
  const msgBytes = encodeShieldedMsgSend({
    bundle,
    receiver: isUnshield ? params.recipient : "",
    fee,
  });

  const res = await broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
    memo,
  });

  if (!isUnshield && res.txHash && /^[0-9a-fA-F]{64}$/.test(res.txHash)) {
    const payIdx = planned.actions.findIndex((a) => a.output.isPayment && a.output.recipient && a.output.esk);
    if (payIdx !== -1) {
      const out = planned.actions[payIdx].output;
      res.paymentDisclosure = encodePaymentDisclosure({
        txHash: hexToBytes(res.txHash),
        actionIndex: payIdx,
        recipient: out.recipient!,
        esk: out.esk!,
      });
    }
  }

  return res;
}

export async function swapShielded(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  denomIn: string;
  amountIn: bigint;
  denomOut: string;
  minAmountOut: bigint;
}): Promise<BroadcastResult> {
  const latest = await fetchLatestBlock(params.network.lcdUrl);
  const timeoutHeight = BigInt(latest.height + 50);

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    baseReleases: { [params.denomIn]: params.amountIn },
    extraActionGas: 300_000n + DEFAULT_NOTE_GAS,
  });

  const rho = randomFr();
  const rcm = randomFr();
  const outPc = notePc(params.keys.ownerPk, rho, rcm);
  const outCt = encryptV2BlindNote({ ekPub: params.keys.ekPub, rho, rcm });

  const typeUrl = "/earth.dex.v1.MsgNoteSwap";
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo: "",
    timeoutHeight,
    gasLimit,
    msgFields: [
      utf8Field(params.denomIn),
      params.amountIn,
      utf8Field(params.denomOut),
      params.minAmountOut,
      outPc,
      bytesField(outCt),
    ],
  });

  const bundle = await proveBundle(planned, params.keys, sighash, params.prove);
  const msgBytes = encodeMsgNoteSwap({
    bundle,
    denomOut: params.denomOut,
    minAmountOut: params.minAmountOut,
    pc: frToBytes(outPc),
    ciphertext: outCt,
    denomIn: params.denomIn,
    amountIn: params.amountIn,
  });

  return broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
  });
}

export interface AppMembershipProofRequest {
  appScopeB64: string;
  signalB64: string;
  maxActivation?: number | string | bigint;
  maxPredecessor?: number | string | bigint;
}

export const NO_BOUND = (1n << 63n) - 1n;

/**
 * Resolves an optional `maxActivation` / `maxPredecessor` bound:
 * - `undefined` / `null` / `""` → `NO_BOUND` (unbounded)
 * - explicit `0` / `"0"` / `0n` → `0n` (strict bound preserved, matching chain `*int64`)
 */
export function resolveOptionalBound(raw: number | string | bigint | null | undefined): bigint {
  if (raw === undefined || raw === null || raw === "") return NO_BOUND;
  const v = BigInt(raw);
  if (v < 0n) throw new Error("Membership bound must be non-negative");
  return v;
}

export async function executeContractPrivate(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  contract: string;
  msgJson: string;
  depositDenom?: string;
  depositAmount?: bigint;
  wasmGasLimit?: bigint;
  membershipProofs?: AppMembershipProofRequest[];
}): Promise<BroadcastResult> {
  let resolvedMsgJson = params.msgJson;
  if (params.membershipProofs && params.membershipProofs.length > 0) {
    if (params.membershipProofs.length > 16) {
      throw new Error("Too many membership proof requests");
    }
    for (let i = 0; i < params.membershipProofs.length; i++) {
      const req = params.membershipProofs[i];
      const appScopeBytes = base64.decode(req.appScopeB64);
      const signalBytes = base64.decode(req.signalB64);
      const scope = appScopeField(params.contract, appScopeBytes);
      const signal = appSignalField(EARTH_CHAIN_ID, params.contract, signalBytes);
      const maxActivation = resolveOptionalBound(req.maxActivation);
      const maxPredecessor = resolveOptionalBound(req.maxPredecessor);
      const proved = await provePersonhoodMembership({
        keys: params.keys,
        state: params.state,
        prove: params.prove,
        scope,
        signal,
        maxActivation,
        maxPredecessor,
      });
      resolvedMsgJson = resolvedMsgJson
        .replaceAll(`{{PROOF_${i}_ROOT}}`, base64.encode(frToBytes(proved.root)))
        .replaceAll(`{{PROOF_${i}_NULLIFIER}}`, base64.encode(frToBytes(proved.nullifier)))
        .replaceAll(`{{PROOF_${i}_PROOF}}`, base64.encode(proved.proof));
    }
    if (new TextEncoder().encode(resolvedMsgJson).length > 64 * 1024) {
      throw new Error("Resolved private contract payload exceeds 64 KB");
    }
    JSON.parse(resolvedMsgJson);
  }
  const resolvedMsgBytes = new TextEncoder().encode(resolvedMsgJson);
  if (resolvedMsgBytes.length > 64 * 1024) {
    throw new Error("Resolved private contract payload exceeds 64 KB");
  }
  const latest = await fetchLatestBlock(params.network.lcdUrl);
  const timeoutHeight = BigInt(latest.height + 50);
  const wasmGasLimit = params.wasmGasLimit ?? 1_500_000n;

  const hasDeposit = Boolean(params.depositDenom && params.depositAmount && params.depositAmount > 0n);
  const baseReleases: Record<string, bigint> = {};
  if (hasDeposit && params.depositDenom && params.depositAmount) {
    baseReleases[params.depositDenom] = params.depositAmount;
  }

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    baseReleases,
    extraActionGas: BASE_PRIVATE_WASM_GAS + wasmGasLimit + (hasDeposit ? DEFAULT_NOTE_GAS : 0n),
    msgBytesLen: resolvedMsgBytes.length,
  });

  let refundPc = 0n;
  let refundCt: Uint8Array = new Uint8Array(0);
  if (hasDeposit) {
    const rho = randomFr();
    const rcm = randomFr();
    refundPc = notePc(params.keys.ownerPk, rho, rcm);
    refundCt = encryptV2BlindNote({ ekPub: params.keys.ekPub, rho, rcm });
  }

  const refundPcBytes = hasDeposit ? frToBytes(refundPc) : new Uint8Array(0);
  const typeUrl = "/earth.shielded.v1.MsgExecuteContractPrivate";
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo: "",
    timeoutHeight,
    gasLimit,
    msgFields: [
      bytesField(decodeTransparentAddress(params.contract)),
      utf8Field(resolvedMsgJson),
      wasmGasLimit,
      fee,
      bytesField(refundPcBytes),
      bytesField(refundCt),
    ],
  });

  const bundle = await proveBundle(planned, params.keys, sighash, params.prove);
  const msgBytes = encodeMsgExecuteContractPrivate({
    bundle,
    contract: params.contract,
    msgJson: resolvedMsgJson,
    wasmGasLimit,
    fee,
    refundPc: hasDeposit ? refundPcBytes : undefined,
    refundCiphertext: hasDeposit ? refundCt : undefined,
  });

  return broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
  });
}

async function provePersonhoodMembership(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  prove: ProveFn;
  scope: bigint;
  signal: bigint;
  excludedDsc?: bigint;
  excludedCountry?: bigint;
  maxActivation?: bigint;
  maxPredecessor?: bigint;
}): Promise<{ proof: Uint8Array; root: bigint; nullifier: bigint }> {
  if (!params.state.identityRegistered || params.state.identityIndex === null || !params.state.identityDscKeyHex) {
    throw new Error("Passport identity not registered on this wallet. Register via Earth Wallet mobile app first, then import the same recovery phrase here.");
  }
  const idTree = PoseidonMerkleTree.fromSerializedLeaves(params.state.identityTreeLeaves);
  const root = idTree.root();
  const idSec = deriveIdSecretGeneration(params.keys.idChildKey, params.state.identityGeneration);
  const dscKey = frFromHexStrict(params.state.identityDscKeyHex);
  const country = countryField(params.state.identityCountry);
  const activatedAt = BigInt(params.state.identityActivatedAt ?? 0);
  const predecessorAt = BigInt(params.state.identityPredecessorAt ?? 0);
  const maxAct = params.maxActivation ?? NO_BOUND;
  const maxPred = params.maxPredecessor ?? NO_BOUND;
  if (activatedAt > maxAct) {
    throw new Error("Identity was activated too recently for this action.");
  }
  if (predecessorAt > maxPred) {
    throw new Error("Identity replaced another too recently for this action.");
  }
  const nf = scopeNullifier(idSec, params.scope);
  const { siblings } = idTree.path(params.state.identityIndex);

  const proof = await params.prove("membership", {
    id_secret: fieldHex(idSec),
    dsc_key: fieldHex(dscKey),
    country: fieldHex(country),
    activated_at: u64Hex(activatedAt),
    predecessor_at: u64Hex(predecessorAt),
    leaf_index: params.state.identityIndex,
    siblings: siblings.map(fieldHex),
    root: fieldHex(root),
    scope: fieldHex(params.scope),
    nullifier: fieldHex(nf),
    signal: fieldHex(params.signal),
    excluded_dsc: fieldHex(params.excludedDsc ?? 0n),
    excluded_country: fieldHex(params.excludedCountry ?? 0n),
    max_activation: u64Hex(maxAct),
    max_predecessor: u64Hex(maxPred),
  });
  return { proof, root, nullifier: nf };
}

function requireRegisteredIdentityContext(
  keys: EarthWalletKeys,
  state: SyncedWalletState,
): { idTree: PoseidonMerkleTree; root: bigint; idSec: bigint } {
  if (!state.identityRegistered || state.identityIndex === null || !state.identityDscKeyHex) {
    throw new Error(
      "Passport identity not registered on this wallet. Register via Earth Wallet mobile app first, then import the same recovery phrase here.",
    );
  }
  const idTree = PoseidonMerkleTree.fromSerializedLeaves(state.identityTreeLeaves);
  const root = idTree.root();
  const idSec = deriveIdSecretGeneration(keys.idChildKey, state.identityGeneration);
  return { idTree, root, idSec };
}

export async function setCaretakerAllocation(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  percentages: Array<{ optionId: number; percent: number }>;
}): Promise<BroadcastResult> {
  const { root, idSec } = requireRegisteredIdentityContext(params.keys, params.state);
  const [latest, leaseBounds] = await Promise.all([
    fetchLatestBlock(params.network.lcdUrl),
    params.percentages.length > 0 ? fetchLeaseBounds(params.network.lcdUrl) : Promise.resolve(null),
  ]);
  const timeoutHeight = BigInt(latest.height + 50);
  const sorted = [...params.percentages].sort((a, b) => a.optionId - b.optionId);

  const predecessorAt = BigInt(params.state.identityPredecessorAt ?? 0);
  let maxPredecessor = NO_BOUND;
  if (sorted.length > 0 && leaseBounds) {
    const bound = computePredecessorBound(leaseBounds.caretakerCastBound);
    maxPredecessor = predecessorAt <= bound ? bound : NO_BOUND;
  }

  const scope = scopeField("caretaker");
  const nf = scopeNullifier(idSec, scope);

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    extraActionGas: DEFAULT_MEMBERSHIP_PROOF_GAS + DEFAULT_NOTE_GAS * 4n,
    msgBytesLen: 15_000,
  });

  const typeUrl = "/earth.personhood.v1.MsgSetCaretaker";
  const msgFields = buildSetCaretakerSighashFields({
    percentages: sorted,
    root,
    nullifier: nf,
    maxPredecessor,
  });
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo: "",
    timeoutHeight,
    gasLimit,
    msgFields,
  });

  const [bundle, membership] = await Promise.all([
    proveBundle(planned, params.keys, sighash, params.prove),
    provePersonhoodMembership({
      keys: params.keys,
      state: params.state,
      prove: params.prove,
      scope,
      signal: sighash,
      maxActivation: NO_BOUND,
      maxPredecessor,
    }),
  ]);

  const msgBytes = encodeMsgSetCaretaker({
    fee: bundle,
    membership: {
      proof: membership.proof,
      root: frToBytes(membership.root),
      nullifier: frToBytes(membership.nullifier),
    },
    percentages: sorted,
    maxPredecessor,
  });

  return broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
  });
}

export async function voteHumanChamberProposal(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  proposalId: bigint;
  option: 1 | 2; // 1 = YES, 2 = NO
  round?: bigint;
}): Promise<BroadcastResult> {
  const { root, idSec } = requireRegisteredIdentityContext(params.keys, params.state);
  const [latest, ballot] = await Promise.all([
    fetchLatestBlock(params.network.lcdUrl),
    fetchBallotInputs(params.network.lcdUrl, params.proposalId),
  ]);
  const timeoutHeight = BigInt(latest.height + 50);

  const round = ballot ? ballot.round : (params.round ?? 0n);
  const scope = scopeField("proposal", params.proposalId, round);
  if (ballot && ballot.scope !== 0n && ballot.scope !== scope) {
    throw new Error("Node ballot scope does not match proposal scope");
  }
  const nf = scopeNullifier(idSec, scope);

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    extraActionGas: DEFAULT_MEMBERSHIP_PROOF_GAS + DEFAULT_NOTE_GAS * 2n,
    msgBytesLen: 15_000,
  });

  const typeUrl = "/earth.assembly.v1.MsgVoteProposal";
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo: "",
    timeoutHeight,
    gasLimit,
    msgFields: buildVoteProposalSighashFields({
      proposalId: params.proposalId,
      option: params.option,
      root,
      nullifier: nf,
    }),
  });

  const [bundle, membership] = await Promise.all([
    proveBundle(planned, params.keys, sighash, params.prove),
    provePersonhoodMembership({
      keys: params.keys,
      state: params.state,
      prove: params.prove,
      scope,
      signal: sighash,
      excludedDsc: ballot?.excludedDsc ?? 0n,
      excludedCountry: ballot?.excludedCountry ?? 0n,
      maxActivation: ballot?.maxActivation ?? NO_BOUND,
      maxPredecessor: ballot?.maxPredecessor ?? NO_BOUND,
    }),
  ]);

  const msgBytes = encodeMsgVoteProposal({
    fee: bundle,
    membership: {
      proof: membership.proof,
      root: frToBytes(membership.root),
      nullifier: frToBytes(membership.nullifier),
    },
    proposalId: params.proposalId,
    option: params.option,
  });

  return broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
  });
}

export async function bindHandlePrivate(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  handle: string;
}): Promise<BroadcastResult> {
  const { root, idSec } = requireRegisteredIdentityContext(params.keys, params.state);
  const cleanHandle = params.handle.trim().toLowerCase().replace(/^@/, "");
  const [latest, leaseBounds] = await Promise.all([
    fetchLatestBlock(params.network.lcdUrl),
    cleanHandle ? fetchLeaseBounds(params.network.lcdUrl) : Promise.resolve(null),
  ]);
  const timeoutHeight = BigInt(latest.height + 50);

  const predecessorAt = BigInt(params.state.identityPredecessorAt ?? 0);
  let maxPredecessor = NO_BOUND;
  if (cleanHandle && leaseBounds) {
    const bound = computePredecessorBound(leaseBounds.handleClaimBound);
    maxPredecessor = predecessorAt <= bound ? bound : NO_BOUND;
  }

  const scope = scopeField("handle");
  const nf = scopeNullifier(idSec, scope);

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    extraActionGas: DEFAULT_MEMBERSHIP_PROOF_GAS + DEFAULT_NOTE_GAS * 9n,
    msgBytesLen: 15_000,
  });

  const typeUrl = "/earth.personhood.v1.MsgBindHandle";
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo: "",
    timeoutHeight,
    gasLimit,
    msgFields: buildBindHandleSighashFields({
      handle: cleanHandle,
      ownerPk: params.keys.ownerPk,
      ekPub: params.keys.ekPub,
      root,
      nullifier: nf,
      maxPredecessor,
    }),
  });

  const [bundle, membership] = await Promise.all([
    proveBundle(planned, params.keys, sighash, params.prove),
    provePersonhoodMembership({
      keys: params.keys,
      state: params.state,
      prove: params.prove,
      scope,
      signal: sighash,
      maxActivation: NO_BOUND,
      maxPredecessor,
    }),
  ]);

  const msgBytes = encodeMsgBindHandle({
    fee: bundle,
    membership: {
      proof: membership.proof,
      root: frToBytes(membership.root),
      nullifier: frToBytes(membership.nullifier),
    },
    handle: cleanHandle,
    address: cleanHandle ? params.keys.shieldedAddress : "",
    maxPredecessor,
  });

  return broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
  });
}

export async function claimAnmlDaysPrivate(params: {
  keys: EarthWalletKeys;
  state: SyncedWalletState;
  network: NetworkSettings;
  prove: ProveFn;
  days?: number;
}): Promise<BroadcastResult> {
  if (!params.state.identityRegistered || params.state.identityIndex === null || !params.state.identityDscKeyHex) {
    throw new Error("Register your passport in Earth Wallet mobile first, then import the same recovery phrase to claim ANML here.");
  }
  const [latest, leaseBounds] = await Promise.all([
    fetchLatestBlock(params.network.lcdUrl),
    fetchLeaseBounds(params.network.lcdUrl).catch(() => null),
  ]);
  const timeoutHeight = BigInt(latest.height + 50);
  const today = BigInt(Math.floor(latest.timeUnix / 86400));
  let numDays = BigInt(Math.max(1, Math.min(7, params.days ?? 1)));
  let firstDay = today - numDays + 1n;
  if (leaseBounds && leaseBounds.claimEarliestDay > 0n && firstDay < leaseBounds.claimEarliestDay) {
    firstDay = leaseBounds.claimEarliestDay;
    if (firstDay > today) {
      throw new Error(
        `No claimable ANML days available yet (earliest claimable day is ${leaseBounds.claimEarliestDay}, today is ${today}).`,
      );
    }
    numDays = today - firstDay + 1n;
  }
  if (firstDay <= 1n) {
    throw new Error(`Invalid claim day range (${firstDay}..${today})`);
  }
  const maxActivation = (firstDay - 1n) * 86400n - 1n;
  const activatedAt = BigInt(params.state.identityActivatedAt ?? 0);
  const predecessorAt = BigInt(params.state.identityPredecessorAt ?? 0);
  if (activatedAt > maxActivation) {
    throw new Error("Identity was activated too recently to claim ANML for this day range.");
  }

  const { planned, gasLimit, fee } = planBundleWithDynamicFee({
    keys: params.keys,
    state: params.state,
    extraActionGas: DEFAULT_MEMBERSHIP_PROOF_GAS + DEFAULT_NOTE_GAS * (1n + numDays),
    msgBytesLen: 15_500,
  });

  const rho = randomFr();
  const rcm = randomFr();
  const outPc = notePc(params.keys.ownerPk, rho, rcm);
  const outCt = encryptV2BlindNote({ ekPub: params.keys.ekPub, rho, rcm });

  const idTree = PoseidonMerkleTree.fromSerializedLeaves(params.state.identityTreeLeaves);
  const root = idTree.root();
  const idSec = deriveIdSecretGeneration(params.keys.idChildKey, params.state.identityGeneration);
  const dscKey = frFromHexStrict(params.state.identityDscKeyHex);
  const country = countryField(params.state.identityCountry);
  const { siblings } = idTree.path(params.state.identityIndex);

  const scopes: bigint[] = [];
  const nfs: bigint[] = [];
  for (let i = 0; i < 7; i++) {
    const d = firstDay + BigInt(i);
    const sc = d <= today ? scopeField("claim", d) : 0n;
    const nf = d <= today ? scopeNullifier(idSec, sc) : 0n;
    scopes.push(sc);
    nfs.push(nf);
  }
  const activeNfBigInts = nfs.slice(0, Number(numDays));

  const typeUrl = "/earth.personhood.v1.MsgClaimAnmlDays";
  const sighash = computeTxSighash({
    typeUrl,
    bundleDigests: [planned.digest],
    memo: "",
    timeoutHeight,
    gasLimit,
    msgFields: buildClaimAnmlDaysSighashFields({
      firstDay,
      day: today,
      pc: outPc,
      ciphertext: outCt,
      root,
      nullifiers: activeNfBigInts,
    }),
  });

  const [bundle, claimProof] = await Promise.all([
    proveBundle(planned, params.keys, sighash, params.prove),
    params.prove("claim", {
      id_secret: fieldHex(idSec),
      dsc_key: fieldHex(dscKey),
      country: fieldHex(country),
      activated_at: u64Hex(activatedAt),
      predecessor_at: u64Hex(predecessorAt),
      leaf_index: params.state.identityIndex,
      siblings: siblings.map(fieldHex),
      root: fieldHex(root),
      scopes: scopes.map(fieldHex),
      nullifiers: nfs.map(fieldHex),
      signal: fieldHex(sighash),
      max_activation: u64Hex(maxActivation),
    }),
  ]);

  const activeNfs = activeNfBigInts.map(frToBytes);
  const msgBytes = encodeMsgClaimAnmlDays({
    fee: bundle,
    claim: { proof: claimProof, root: frToBytes(root), nullifiers: activeNfs },
    firstDay,
    day: today,
    pc: frToBytes(outPc),
    ciphertext: outCt,
  });

  return broadcastUnsignedPrivateTx({
    network: params.network,
    typeUrl,
    msgBytes,
    feeUerth: fee,
    gasLimit,
    timeoutHeight,
  });
}

// MARK: - Per-Transaction Payment Disclosure On-Chain Verification (`erthpay1...`)

export interface VerifiedPaymentDisclosure {
  txHash: string;
  actionIndex: number;
  recipientAddress: string;
  denom: string;
  assetIdHex: string;
  value: string;
  memoText: string;
}

/**
 * Decodes an `erthpay1...` payment disclosure, fetches the transaction from LCD,
 * extracts the target action's `(commitment, ciphertext)`, and cryptographically
 * verifies the payment without requiring any viewing key.
 */
export async function verifyPaymentDisclosureOnChain(
  disclosureStr: string,
  network: NetworkSettings,
): Promise<VerifiedPaymentDisclosure> {
  const decoded = decodePaymentDisclosure(disclosureStr);
  const txHashHex = Array.from(decoded.txHash, (b) => b.toString(16).padStart(2, "0")).join("");
  const [txRes, knownDenoms] = await Promise.all([
    fetch(`${network.lcdUrl}/cosmos/tx/v1beta1/txs/${txHashHex}`),
    fetchKnownDenoms(network.lcdUrl),
  ]);
  if (!txRes.ok) {
    throw new Error(`Transaction ${txHashHex.slice(0, 12)}… not found on chain (HTTP ${txRes.status})`);
  }
  const data = (await txRes.json()) as {
    tx_response?: { code?: number; txhash?: string; raw_log?: string };
    tx?: {
      body?: {
        messages?: Array<{
          bundle?: { actions?: Array<{ commitment?: string; ciphertext?: string }> };
          fee?: { actions?: Array<{ commitment?: string; ciphertext?: string }> };
        }>;
      };
    };
  };
  if (!data.tx_response || data.tx_response.code !== 0) {
    throw new Error(
      `Transaction ${txHashHex.slice(0, 12)}… failed on chain (code ${data.tx_response?.code ?? "unknown"})`,
    );
  }
  if (data.tx_response.txhash && data.tx_response.txhash.toLowerCase() !== txHashHex.toLowerCase()) {
    throw new Error("On-chain transaction hash mismatch");
  }
  const msgs = data.tx?.body?.messages ?? [];
  const allActions: Array<{ commitment?: string; ciphertext?: string }> = [];
  for (const m of msgs) {
    if (Array.isArray(m.bundle?.actions)) allActions.push(...m.bundle.actions);
    if (Array.isArray(m.fee?.actions)) allActions.push(...m.fee.actions);
  }
  const action = allActions[decoded.actionIndex];
  if (!action?.commitment || !action?.ciphertext) {
    throw new Error(`Action #${decoded.actionIndex} not found in transaction`);
  }
  const cmBytes = base64.decode(action.commitment);
  const ctBytes = base64.decode(action.ciphertext);
  const cm = frFromBytesStrict(cmBytes);
  const verified = verifyPaymentDisclosure(decoded, ctBytes, cm);
  if (!verified) {
    throw new Error("Payment disclosure failed cryptographic verification against on-chain action");
  }
  const assetIdHex = frToHex(verified.assetId);
  const denom = knownDenoms.get(assetIdHex) ?? `asset/${assetIdHex.slice(0, 10)}`;
  return {
    txHash: txHashHex,
    actionIndex: decoded.actionIndex,
    recipientAddress: decoded.recipientAddress,
    denom,
    assetIdHex,
    value: verified.value.toString(),
    memoText: verified.memoText,
  };
}

// Re-export helpers for shielded LP & staking actions
export {
  encodeMsgAddLiquidityShielded,
  encodeMsgRemoveLiquidityShielded,
  encodeMsgStakeVote,
  encodeStakeProof,
};
