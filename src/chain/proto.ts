// Canonical Protobuf wire encoder for Earth Network (earth-3) transparent and private transactions.
// Guarantees canonical encoding per PRIVACY_FORMATS.md §11: ascending field order,
// minimal varints, omitted zero/empty defaults.

import { concatBytes } from "../crypto/fr";

const utf8 = new TextEncoder();

export function encodeVarint(value: bigint | number): Uint8Array {
  let v = typeof value === "bigint" ? value : BigInt(value);
  if (v < 0n) throw new Error("Negative varint unsupported");
  const out: number[] = [];
  while (v >= 0x80n) {
    out.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  out.push(Number(v));
  return new Uint8Array(out);
}

function fieldTag(fieldNumber: number, wireType: 0 | 2): Uint8Array {
  return encodeVarint((fieldNumber << 3) | wireType);
}

export function pbVarint(fieldNumber: number, value: bigint | number): Uint8Array {
  const v = typeof value === "bigint" ? value : BigInt(value);
  if (v === 0n) return new Uint8Array(0);
  return concatBytes(fieldTag(fieldNumber, 0), encodeVarint(v));
}

export function pbBool(fieldNumber: number, value: boolean): Uint8Array {
  return value ? concatBytes(fieldTag(fieldNumber, 0), new Uint8Array([1])) : new Uint8Array(0);
}

export function pbBytes(fieldNumber: number, bytes: Uint8Array | undefined): Uint8Array {
  if (!bytes || bytes.length === 0) return new Uint8Array(0);
  return concatBytes(fieldTag(fieldNumber, 2), encodeVarint(bytes.length), bytes);
}

export function pbString(fieldNumber: number, value: string | undefined): Uint8Array {
  if (!value) return new Uint8Array(0);
  return pbBytes(fieldNumber, utf8.encode(value));
}

export function pbMsg(fieldNumber: number, encoded: Uint8Array | undefined): Uint8Array {
  if (!encoded || encoded.length === 0) return new Uint8Array(0);
  return concatBytes(fieldTag(fieldNumber, 2), encodeVarint(encoded.length), encoded);
}

export function pbAny(typeUrl: string, value: Uint8Array): Uint8Array {
  return concatBytes(pbString(1, typeUrl), pbBytes(2, value));
}

export function pbCoin(denom: string, amount: string): Uint8Array {
  return concatBytes(pbString(1, denom), pbString(2, amount));
}

// MARK: - Cosmos Tx Envelope

export function encodeTxBody(params: {
  messages: Array<{ typeUrl: string; value: Uint8Array }>;
  memo?: string;
  timeoutHeight?: number | bigint;
}): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const m of params.messages) {
    parts.push(pbMsg(1, pbAny(m.typeUrl, m.value)));
  }
  if (params.memo) parts.push(pbString(2, params.memo));
  if (params.timeoutHeight) parts.push(pbVarint(3, params.timeoutHeight));
  return concatBytes(...parts);
}

export function encodeFee(params: {
  amount: Array<{ denom: string; amount: string }>;
  gasLimit: number | bigint;
}): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const c of params.amount) {
    parts.push(pbMsg(1, pbCoin(c.denom, c.amount)));
  }
  parts.push(pbVarint(2, params.gasLimit));
  return concatBytes(...parts);
}

export function encodeSecp256k1PubKeyAny(compressedPubKey: Uint8Array): Uint8Array {
  return pbAny("/cosmos.crypto.secp256k1.PubKey", pbBytes(1, compressedPubKey));
}

export function encodeSignerInfoDirect(pubKey: Uint8Array, sequence: number | bigint): Uint8Array {
  // ModeInfo { single: Single { mode: SIGN_MODE_DIRECT (1) } }
  const modeInfo = pbMsg(1, pbVarint(1, 1));
  return concatBytes(
    pbMsg(1, encodeSecp256k1PubKeyAny(pubKey)),
    pbMsg(2, modeInfo),
    pbVarint(3, sequence),
  );
}

export function encodeAuthInfo(params: {
  signerInfos?: Uint8Array[];
  fee: { amount: Array<{ denom: string; amount: string }>; gasLimit: number | bigint };
}): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const s of params.signerInfos ?? []) {
    parts.push(pbMsg(1, s));
  }
  parts.push(pbMsg(2, encodeFee(params.fee)));
  return concatBytes(...parts);
}

export function encodeSignDoc(params: {
  bodyBytes: Uint8Array;
  authInfoBytes: Uint8Array;
  chainId: string;
  accountNumber: number | bigint;
}): Uint8Array {
  return concatBytes(
    pbBytes(1, params.bodyBytes),
    pbBytes(2, params.authInfoBytes),
    pbString(3, params.chainId),
    pbVarint(4, params.accountNumber),
  );
}

export function encodeTxRaw(params: {
  bodyBytes: Uint8Array;
  authInfoBytes: Uint8Array;
  signatures?: Uint8Array[];
}): Uint8Array {
  const parts: Uint8Array[] = [pbBytes(1, params.bodyBytes), pbBytes(2, params.authInfoBytes)];
  for (const sig of params.signatures ?? []) {
    parts.push(pbBytes(3, sig));
  }
  return concatBytes(...parts);
}

// MARK: - Transparent Messages

export function encodeCosmosBankSend(params: {
  fromAddress: string;
  toAddress: string;
  amount: Array<{ denom: string; amount: string }>;
}): Uint8Array {
  const parts = [pbString(1, params.fromAddress), pbString(2, params.toAddress)];
  for (const c of params.amount) parts.push(pbMsg(3, pbCoin(c.denom, c.amount)));
  return concatBytes(...parts);
}

export function encodeMsgShield(params: {
  sender: string;
  denom: string;
  amount: string;
  pc: Uint8Array;
  ciphertext: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pbString(1, params.sender),
    pbMsg(2, pbCoin(params.denom, params.amount)),
    pbBytes(3, params.pc),
    pbBytes(4, params.ciphertext),
  );
}

export function encodeMsgAddLiquidity(params: {
  creator: string;
  poolId: number | bigint;
  amountA: { denom: string; amount: string };
  amountB: { denom: string; amount: string };
  minShares: string;
}): Uint8Array {
  return concatBytes(
    pbString(1, params.creator),
    pbVarint(2, params.poolId),
    pbMsg(3, pbCoin(params.amountA.denom, params.amountA.amount)),
    pbMsg(4, pbCoin(params.amountB.denom, params.amountB.amount)),
    pbString(5, params.minShares),
  );
}

export function encodeMsgRemoveLiquidity(params: {
  creator: string;
  poolId: number | bigint;
  shares: { denom: string; amount: string };
  pc?: Uint8Array;
  ciphertext?: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pbString(1, params.creator),
    pbVarint(2, params.poolId),
    pbMsg(3, pbCoin(params.shares.denom, params.shares.amount)),
    pbBytes(4, params.pc),
    pbBytes(5, params.ciphertext),
  );
}

export function encodeMsgBuyAnml(params: {
  creator: string;
  tokenIn: { denom: string; amount: string };
  minAmountOut: string;
  pc: Uint8Array;
  ciphertext: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pbString(1, params.creator),
    pbMsg(2, pbCoin(params.tokenIn.denom, params.tokenIn.amount)),
    pbString(3, params.minAmountOut),
    pbBytes(4, params.pc),
    pbBytes(5, params.ciphertext),
  );
}

export function encodeWasmExecuteContract(params: {
  sender: string;
  contract: string;
  msgJson: string;
  funds?: Array<{ denom: string; amount: string }>;
}): Uint8Array {
  const parts = [
    pbString(1, params.sender),
    pbString(2, params.contract),
    pbBytes(3, utf8.encode(params.msgJson)),
  ];
  for (const f of params.funds ?? []) parts.push(pbMsg(5, pbCoin(f.denom, f.amount)));
  return concatBytes(...parts);
}

// MARK: - Shielded Bundle & Private Messages (earth-3, PRIVACY_FORMATS.md §12)

export interface ProtoAction {
  anchor: Uint8Array;
  nullifier: Uint8Array;
  commitment: Uint8Array;
  cv: Uint8Array;
  ciphertext: Uint8Array;
  proof: Uint8Array;
  rk: Uint8Array;
  spendAuthSig: Uint8Array;
  outCiphertext: Uint8Array;
}

export interface ProtoBundle {
  actions: ProtoAction[];
  balances: Array<{ denom: string; amount: bigint }>;
  bindingSig: Uint8Array;
}

export function encodeAction(a: ProtoAction): Uint8Array {
  return concatBytes(
    pbBytes(1, a.anchor),
    pbBytes(2, a.nullifier),
    pbBytes(3, a.commitment),
    pbBytes(4, a.cv),
    pbBytes(5, a.ciphertext),
    pbBytes(6, a.proof),
    pbBytes(7, a.rk),
    pbBytes(8, a.spendAuthSig),
    pbBytes(9, a.outCiphertext),
  );
}

export interface ProtoStakeProof {
  proof: Uint8Array;
  anchor: Uint8Array;
  nullifiers: Uint8Array[];
  commitment: Uint8Array;
  ciphertext: Uint8Array;
  creditNullifier: Uint8Array;
  creditCommitment: Uint8Array;
  creditCiphertext: Uint8Array;
  clearBefore: bigint;
  debtRoot: Uint8Array;
  groundworksTags: Uint8Array[];
  creditGroundworksTag: Uint8Array;
  voteTag: Uint8Array;
  voteWeight: bigint;
  creditVoteTag: Uint8Array;
  creditVoteWeight: bigint;
  pendingKey: Uint8Array;
  pendingTime: bigint;
  pendingExposed: bigint;
  rk: Uint8Array;
  spendAuthSig: Uint8Array;
}

export function encodeStakeProof(p: ProtoStakeProof): Uint8Array {
  const parts: Uint8Array[] = [pbBytes(1, p.proof), pbBytes(2, p.anchor)];
  for (const nf of p.nullifiers) parts.push(pbBytes(3, nf));
  parts.push(
    pbBytes(9, p.commitment),
    pbBytes(10, p.ciphertext),
    pbBytes(11, p.creditNullifier),
    pbBytes(12, p.creditCommitment),
    pbBytes(13, p.creditCiphertext),
    pbVarint(14, p.clearBefore),
    pbBytes(15, p.debtRoot),
  );
  for (const tag of p.groundworksTags) parts.push(pbBytes(16, tag));
  parts.push(
    pbBytes(17, p.creditGroundworksTag),
    pbBytes(18, p.voteTag),
    pbVarint(19, p.voteWeight),
    pbBytes(20, p.creditVoteTag),
    pbVarint(21, p.creditVoteWeight),
    pbBytes(22, p.pendingKey),
    pbVarint(23, p.pendingTime),
    pbVarint(24, p.pendingExposed),
    pbBytes(25, p.rk),
    pbBytes(26, p.spendAuthSig),
  );
  return concatBytes(...parts);
}

export interface ProtoWeightedVoteOption {
  option: number;
  weight: string;
}

export function encodeWeightedVoteOption(o: ProtoWeightedVoteOption): Uint8Array {
  return concatBytes(pbVarint(1, o.option), pbString(2, o.weight));
}

export interface ProtoMsgStakeVote {
  bundle: ProtoBundle;
  proposalId: bigint;
  validator: string;
  options: ProtoWeightedVoteOption[];
  weight: bigint;
  proof: Uint8Array;
  voteNullifiers: Uint8Array[];
  debtRoot: Uint8Array;
  vintage?: number;
  rk: Uint8Array;
  spendAuthSig: Uint8Array;
}

export function encodeMsgStakeVote(v: ProtoMsgStakeVote): Uint8Array {
  const parts: Uint8Array[] = [
    pbMsg(1, encodeBundle(v.bundle)),
    pbVarint(2, v.proposalId),
    pbString(3, v.validator),
  ];
  for (const opt of v.options) parts.push(pbMsg(4, encodeWeightedVoteOption(opt)));
  parts.push(pbVarint(5, v.weight), pbBytes(8, v.proof));
  for (const vnf of v.voteNullifiers) parts.push(pbBytes(10, vnf));
  parts.push(
    pbBytes(11, v.debtRoot),
    pbVarint(12, v.vintage ?? 0),
    pbBytes(13, v.rk),
    pbBytes(14, v.spendAuthSig),
  );
  return concatBytes(...parts);
}

export function encodeBundle(b: ProtoBundle): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const a of b.actions) parts.push(pbMsg(1, encodeAction(a)));
  for (const bal of b.balances) {
    parts.push(pbMsg(2, concatBytes(pbString(1, bal.denom), pbVarint(2, bal.amount))));
  }
  parts.push(pbBytes(3, b.bindingSig));
  return concatBytes(...parts);
}

export interface ProtoMembership {
  proof: Uint8Array;
  root: Uint8Array;
  nullifier: Uint8Array;
}

export function encodeMembership(m: ProtoMembership): Uint8Array {
  return concatBytes(pbBytes(1, m.proof), pbBytes(2, m.root), pbBytes(3, m.nullifier));
}

export interface ProtoClaimProof {
  proof: Uint8Array;
  root: Uint8Array;
  nullifiers: Uint8Array[];
}

export function encodeClaimProof(c: ProtoClaimProof): Uint8Array {
  const parts = [pbBytes(1, c.proof), pbBytes(2, c.root)];
  for (const nf of c.nullifiers) parts.push(pbBytes(3, nf));
  return concatBytes(...parts);
}

export function encodeShieldedMsgSend(params: {
  bundle: ProtoBundle;
  receiver?: string;
  fee: bigint;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.bundle)),
    pbString(2, params.receiver),
    pbVarint(3, params.fee),
  );
}

export function encodeMsgNoteSwap(params: {
  bundle: ProtoBundle;
  denomOut: string;
  minAmountOut: bigint;
  pc: Uint8Array;
  ciphertext: Uint8Array;
  denomIn: string;
  amountIn: bigint;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.bundle)),
    pbString(2, params.denomOut),
    pbVarint(3, params.minAmountOut),
    pbBytes(4, params.pc),
    pbBytes(5, params.ciphertext),
    pbString(8, params.denomIn),
    pbVarint(9, params.amountIn),
  );
}

export function encodeMsgAddLiquidityShielded(params: {
  bundle: ProtoBundle;
  poolId: bigint;
  minShares: string;
  refundPc: Uint8Array;
  refundCiphertext: Uint8Array;
  sharePc: Uint8Array;
  shareCiphertext: Uint8Array;
  erthAmount: bigint;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.bundle)),
    pbVarint(3, params.poolId),
    pbString(5, params.minShares),
    pbBytes(6, params.refundPc),
    pbBytes(7, params.refundCiphertext),
    pbBytes(9, params.sharePc),
    pbBytes(10, params.shareCiphertext),
    pbVarint(11, params.erthAmount),
  );
}

export function encodeMsgRemoveLiquidityShielded(params: {
  bundle: ProtoBundle;
  poolId: bigint;
  erthPc: Uint8Array;
  erthCiphertext: Uint8Array;
  tokenPc: Uint8Array;
  tokenCiphertext: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.bundle)),
    pbVarint(2, params.poolId),
    pbBytes(4, params.erthPc),
    pbBytes(5, params.erthCiphertext),
    pbBytes(6, params.tokenPc),
    pbBytes(7, params.tokenCiphertext),
  );
}

export function encodeMsgClaimAnmlDays(params: {
  fee: ProtoBundle;
  claim: ProtoClaimProof;
  firstDay: bigint;
  day: bigint;
  pc: Uint8Array;
  ciphertext: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.fee)),
    pbMsg(2, encodeClaimProof(params.claim)),
    pbVarint(3, params.firstDay),
    pbVarint(4, params.day),
    pbBytes(5, params.pc),
    pbBytes(6, params.ciphertext),
  );
}

export function encodeMsgSetCaretaker(params: {
  fee: ProtoBundle;
  membership: ProtoMembership;
  percentages: Array<{ optionId: number; percent: number }>;
  maxPredecessor?: bigint;
}): Uint8Array {
  const parts = [pbMsg(1, encodeBundle(params.fee)), pbMsg(2, encodeMembership(params.membership))];
  for (const p of params.percentages) {
    parts.push(pbMsg(3, concatBytes(pbVarint(1, p.optionId), pbVarint(2, p.percent))));
  }
  if (params.maxPredecessor) parts.push(pbVarint(5, params.maxPredecessor));
  return concatBytes(...parts);
}

export function encodeMsgBindHandle(params: {
  fee: ProtoBundle;
  membership: ProtoMembership;
  handle: string;
  address: string;
  maxPredecessor?: bigint;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.fee)),
    pbMsg(2, encodeMembership(params.membership)),
    pbString(3, params.handle),
    pbString(4, params.address),
    pbVarint(6, params.maxPredecessor ?? 0n),
  );
}

export function encodeMsgVoteProposal(params: {
  fee: ProtoBundle;
  membership: ProtoMembership;
  proposalId: bigint;
  option: number;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.fee)),
    pbMsg(2, encodeMembership(params.membership)),
    pbVarint(3, params.proposalId),
    pbVarint(4, params.option),
  );
}

/** MsgExecuteContractPrivate */
export function encodeMsgExecuteContractPrivate(params: {
  bundle: ProtoBundle;
  contract: string;
  msgJson: string;
  wasmGasLimit: bigint;
  fee: bigint;
  refundPc?: Uint8Array;
  refundCiphertext?: Uint8Array;
}): Uint8Array {
  return concatBytes(
    pbMsg(1, encodeBundle(params.bundle)),
    pbString(2, params.contract),
    pbBytes(3, utf8.encode(params.msgJson)),
    pbVarint(4, params.wasmGasLimit),
    pbVarint(5, params.fee),
    pbBytes(6, params.refundPc),
    pbBytes(7, params.refundCiphertext),
  );
}
