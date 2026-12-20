// Earth pool notes, stake notes, domain hashes, and note ciphertexts (v1, v2 blind, stake v2).
// Matches PRIVACY_FORMATS.md §§1, 4, 5, 6, 7.

import { chacha20poly1305 } from "@noble/ciphers/chacha";
import { x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import {
  bytesToBigIntBE,
  concatBytes,
  frFromBytesStrict,
  frTag,
  frToBytes,
  randomBytes,
  u64ToBytesBE,
} from "./fr";
import { poseidon2Hash } from "./poseidon2";

export const TAG_LEAF = frTag("earth.leaf");
export const TAG_SN = frTag("earth.sn");
export const TAG_PC = frTag("earth.pc");
export const TAG_CM = frTag("earth.cm");
export const TAG_NF = frTag("earth.nf");
export const TAG_ASSET = frTag("earth.asset");
export const TAG_BYTES = frTag("earth.bytes");
export const TAG_SCOPE = frTag("earth.scope");
export const TAG_SIGNAL = frTag("earth.signal");
export const TAG_STAKE = frTag("earth.stake");
export const TAG_SPC = frTag("earth.spc");
export const TAG_SNF = frTag("earth.snf");
export const TAG_GW = frTag("earth.gw");
export const TAG_SLABEL = frTag("earth.slabel");
export const TAG_BUNDLE = frTag("earth.bundle");
export const TAG_RECTAG = frTag("earth.rectag");
export const TAG_STATETAG = frTag("earth.statetag");

const SALT_V1 = new TextEncoder().encode("earth.note.v1");
const SALT_V2 = new TextEncoder().encode("earth.note.v2");
const SALT_STAKE_V2 = new TextEncoder().encode("earth.stake.v2");
const ZERO_NONCE = new Uint8Array(12);

export const MAX_NOTE_VALUE = (1n << 63n) - 1n;
export const V1_CIPHERTEXT_BYTES = 217;
export const V2_CIPHERTEXT_BYTES = 177;
export const STAKE_V2_CIPHERTEXT_BYTES = 201;

export function bytesField(bytes: Uint8Array): bigint {
  const fields: bigint[] = [TAG_BYTES, BigInt(bytes.length)];
  for (let i = 0; i < bytes.length; i += 31) {
    fields.push(bytesToBigIntBE(bytes.subarray(i, Math.min(i + 31, bytes.length))));
  }
  return poseidon2Hash(fields);
}

export function utf8Field(text: string): bigint {
  return bytesField(new TextEncoder().encode(text));
}

const assetIdCache = new Map<string, bigint>();
export function assetId(denom: string): bigint {
  let id = assetIdCache.get(denom);
  if (id === undefined) {
    const bytes = new TextEncoder().encode(denom);
    const fields: bigint[] = [TAG_ASSET, BigInt(bytes.length)];
    for (let i = 0; i < bytes.length; i += 31) {
      fields.push(bytesToBigIntBE(bytes.subarray(i, Math.min(i + 31, bytes.length))));
    }
    id = poseidon2Hash(fields);
    assetIdCache.set(denom, id);
  }
  return id;
}

export function scopeField(kind: string, ...args: bigint[]): bigint {
  return poseidon2Hash([TAG_SCOPE, utf8Field(kind), ...args]);
}

export function signalField(typeUrl: string, chainId: string, fields: readonly bigint[]): bigint {
  return poseidon2Hash([TAG_SIGNAL, utf8Field(typeUrl), utf8Field(chainId), ...fields]);
}

export function scopeNullifier(idSecret: bigint, scope: bigint): bigint {
  return poseidon2Hash([TAG_SN, idSecret, scope]);
}

export function notePc(ownerPk: bigint, rho: bigint, rcm: bigint): bigint {
  return poseidon2Hash([TAG_PC, ownerPk, rho, rcm]);
}

export function noteCm(asset: bigint, value: bigint, pc: bigint): bigint {
  return poseidon2Hash([TAG_CM, asset, value, pc]);
}

export function noteNf(nk: bigint, rho: bigint, position: number): bigint {
  return poseidon2Hash([TAG_NF, nk, rho, BigInt(position)]);
}

export function stakeSpc(ownerPk: bigint, rho: bigint, rcm: bigint): bigint {
  return poseidon2Hash([TAG_SPC, ownerPk, rho, rcm]);
}

export function stakeLabel(moveKey: bigint, moveTime: bigint, exposed: bigint): bigint {
  if (moveKey === 0n && moveTime === 0n && exposed === 0n) return 0n;
  return poseidon2Hash([TAG_SLABEL, moveKey, moveTime, exposed]);
}

export function stakeCm(asset: bigint, amount: bigint, spc: bigint, label = 0n): bigint {
  return poseidon2Hash([TAG_STAKE, asset, amount, spc, label]);
}

export function stakeNf(nk: bigint, rho: bigint, position: number): bigint {
  return poseidon2Hash([TAG_SNF, nk, rho, BigInt(position)]);
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) acc |= bytes[i];
  return acc === 0;
}

function padMemo64(memo: Uint8Array | string = ""): Uint8Array {
  const raw = typeof memo === "string" ? new TextEncoder().encode(memo) : memo;
  if (raw.length > 64) throw new Error("Memo exceeds 64 bytes");
  const out = new Uint8Array(64);
  out.set(raw, 0);
  return out;
}

function trimTrailingZeros(bytes: Uint8Array): Uint8Array {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end--;
  return bytes.slice(0, end);
}

// MARK: - v1 Note Ciphertext (217 bytes)

export interface DecryptedV1Note {
  assetId: bigint;
  value: bigint;
  rho: bigint;
  rcm: bigint;
  memoBytes: Uint8Array;
  memoText: string;
}

export function encryptV1Note(params: {
  ekPub: Uint8Array;
  assetId: bigint;
  value: bigint;
  rho: bigint;
  rcm: bigint;
  cm: bigint;
  memo?: Uint8Array | string;
  esk?: Uint8Array;
}): Uint8Array {
  const esk = params.esk ?? randomBytes(32);
  const epk = x25519.getPublicKey(esk);
  const shared = x25519.getSharedSecret(esk, params.ekPub);
  if (isAllZero(shared)) throw new Error("Low-order recipient public key");
  const key = hkdf(sha256, shared, SALT_V1, concatBytes(epk, frToBytes(params.cm)), 32);
  const pt = concatBytes(
    new Uint8Array([0x01]),
    frToBytes(params.assetId),
    u64ToBytesBE(params.value),
    frToBytes(params.rho),
    frToBytes(params.rcm),
    padMemo64(params.memo),
  );
  const sealed = chacha20poly1305(key, ZERO_NONCE).encrypt(pt);
  return concatBytes(epk, sealed);
}

export function decryptV1Note(
  ct: Uint8Array,
  cm: bigint,
  ek: Uint8Array,
  ownerPk: bigint,
): DecryptedV1Note | null {
  if (ct.length !== V1_CIPHERTEXT_BYTES) return null;
  const epk = ct.subarray(0, 32);
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(ek, epk);
  } catch {
    return null;
  }
  if (isAllZero(shared)) return null;
  const key = hkdf(sha256, shared, SALT_V1, concatBytes(epk, frToBytes(cm)), 32);
  let pt: Uint8Array;
  try {
    pt = chacha20poly1305(key, ZERO_NONCE).decrypt(ct.subarray(32));
  } catch {
    return null;
  }
  if (pt.length !== 169 || pt[0] !== 0x01) return null;
  try {
    const asset = frFromBytesStrict(pt.subarray(1, 33));
    const value = bytesToBigIntBE(pt.subarray(33, 41));
    if (value > MAX_NOTE_VALUE) return null;
    const rho = frFromBytesStrict(pt.subarray(41, 73));
    const rcm = frFromBytesStrict(pt.subarray(73, 105));
    const pc = notePc(ownerPk, rho, rcm);
    if (noteCm(asset, value, pc) !== cm) return null;
    const memoBytes = pt.slice(105, 169);
    const memoText = new TextDecoder().decode(trimTrailingZeros(memoBytes));
    return { assetId: asset, value, rho, rcm, memoBytes, memoText };
  } catch {
    return null;
  }
}

// MARK: - v2 Blind Note Ciphertext (177 bytes)

export interface DecryptedV2BlindNote {
  rho: bigint;
  rcm: bigint;
  memoBytes: Uint8Array;
  memoText: string;
}

export function encryptV2BlindNote(params: {
  ekPub: Uint8Array;
  rho: bigint;
  rcm: bigint;
  memo?: Uint8Array | string;
  esk?: Uint8Array;
}): Uint8Array {
  const esk = params.esk ?? randomBytes(32);
  const epk = x25519.getPublicKey(esk);
  const shared = x25519.getSharedSecret(esk, params.ekPub);
  if (isAllZero(shared)) throw new Error("Low-order recipient public key");
  const key = hkdf(sha256, shared, SALT_V2, epk, 32);
  const pt = concatBytes(
    new Uint8Array([0x02]),
    frToBytes(params.rho),
    frToBytes(params.rcm),
    padMemo64(params.memo),
  );
  const sealed = chacha20poly1305(key, ZERO_NONCE).encrypt(pt);
  return concatBytes(epk, sealed);
}

export function decryptV2BlindNote(
  ct: Uint8Array,
  cm: bigint,
  denom: string,
  value: bigint,
  ek: Uint8Array,
  ownerPk: bigint,
): DecryptedV2BlindNote | null {
  if (ct.length !== V2_CIPHERTEXT_BYTES || value > MAX_NOTE_VALUE) return null;
  const epk = ct.subarray(0, 32);
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(ek, epk);
  } catch {
    return null;
  }
  if (isAllZero(shared)) return null;
  const key = hkdf(sha256, shared, SALT_V2, epk, 32);
  let pt: Uint8Array;
  try {
    pt = chacha20poly1305(key, ZERO_NONCE).decrypt(ct.subarray(32));
  } catch {
    return null;
  }
  if (pt.length !== 129 || pt[0] !== 0x02) return null;
  try {
    const rho = frFromBytesStrict(pt.subarray(1, 33));
    const rcm = frFromBytesStrict(pt.subarray(33, 65));
    const pc = notePc(ownerPk, rho, rcm);
    if (noteCm(assetId(denom), value, pc) !== cm) return null;
    const memoBytes = pt.slice(65, 129);
    const memoText = new TextDecoder().decode(trimTrailingZeros(memoBytes));
    return { rho, rcm, memoBytes, memoText };
  } catch {
    return null;
  }
}

// MARK: - Wallet Stake Note v2 Ciphertext (201 bytes)

export interface DecryptedStakeNote {
  assetId: bigint;
  amount: bigint;
  rho: bigint;
  rcm: bigint;
  moveKey: bigint;
  moveTime: bigint;
  exposed: bigint;
}

export function encryptStakeNoteV2(params: {
  ekPub: Uint8Array;
  assetId: bigint;
  amount: bigint;
  rho: bigint;
  rcm: bigint;
  cm: bigint;
  moveKey?: bigint;
  moveTime?: bigint;
  exposed?: bigint;
  esk?: Uint8Array;
}): Uint8Array {
  const esk = params.esk ?? randomBytes(32);
  const epk = x25519.getPublicKey(esk);
  const shared = x25519.getSharedSecret(esk, params.ekPub);
  if (isAllZero(shared)) throw new Error("Low-order recipient public key");
  const key = hkdf(sha256, shared, SALT_STAKE_V2, concatBytes(epk, frToBytes(params.cm)), 32);
  const pt = concatBytes(
    new Uint8Array([0x04]),
    frToBytes(params.assetId),
    u64ToBytesBE(params.amount),
    frToBytes(params.rho),
    frToBytes(params.rcm),
    frToBytes(params.moveKey ?? 0n),
    u64ToBytesBE(params.moveTime ?? 0n),
    u64ToBytesBE(params.exposed ?? 0n),
  );
  const sealed = chacha20poly1305(key, ZERO_NONCE).encrypt(pt);
  return concatBytes(epk, sealed);
}

export function decryptStakeNoteV2(
  ct: Uint8Array,
  cm: bigint,
  ek: Uint8Array,
  ownerPk: bigint,
): DecryptedStakeNote | null {
  if (ct.length !== STAKE_V2_CIPHERTEXT_BYTES) return null;
  const epk = ct.subarray(0, 32);
  let shared: Uint8Array;
  try {
    shared = x25519.getSharedSecret(ek, epk);
  } catch {
    return null;
  }
  if (isAllZero(shared)) return null;
  const key = hkdf(sha256, shared, SALT_STAKE_V2, concatBytes(epk, frToBytes(cm)), 32);
  let pt: Uint8Array;
  try {
    pt = chacha20poly1305(key, ZERO_NONCE).decrypt(ct.subarray(32));
  } catch {
    return null;
  }
  if (pt.length !== 153 || pt[0] !== 0x04) return null;
  try {
    const asset = frFromBytesStrict(pt.subarray(1, 33));
    const amount = bytesToBigIntBE(pt.subarray(33, 41));
    if (amount > MAX_NOTE_VALUE) return null;
    const rho = frFromBytesStrict(pt.subarray(41, 73));
    const rcm = frFromBytesStrict(pt.subarray(73, 105));
    const moveKey = frFromBytesStrict(pt.subarray(105, 137));
    const moveTime = bytesToBigIntBE(pt.subarray(137, 145));
    const exposed = bytesToBigIntBE(pt.subarray(145, 153));
    const isUnlabelled = moveKey === 0n && moveTime === 0n && exposed === 0n;
    if (!isUnlabelled && (moveKey === 0n || moveTime === 0n || exposed === 0n || exposed > amount)) {
      return null;
    }
    const label = stakeLabel(moveKey, moveTime, exposed);
    const spc = stakeSpc(ownerPk, rho, rcm);
    if (stakeCm(asset, amount, spc, label) !== cm) return null;
    return { assetId: asset, amount, rho, rcm, moveKey, moveTime, exposed };
  } catch {
    return null;
  }
}

// MARK: - Memo State Record Parsing (PRIVACY_FORMATS.md §6)

export interface HandleStateRecord {
  type: "handle";
  generation: number;
  kind: 1 | 2 | 3;
  handle: string;
}

export interface RegistrationMemoRecord {
  type: "registration";
  generation: number;
  country: string;
  builtAt: number;
  dscKey: bigint;
}

export type ParsedMemoRecord = HandleStateRecord | RegistrationMemoRecord;

function eqBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function parseMemoRecord(
  memo: Uint8Array,
  nk: bigint,
  maxGeneration = 8,
): ParsedMemoRecord | null {
  if (memo.length !== 64) return null;

  // Registration record v2: "ER" || 0x02 || country(2) || built_at(8) || dsc_key(32) || tag(16) || zero(3)
  if (memo[0] === 0x45 && memo[1] === 0x52 && memo[2] === 0x02) {
    if (memo[61] !== 0 || memo[62] !== 0 || memo[63] !== 0) return null;
    try {
      const builtAt = Number(bytesToBigIntBE(memo.subarray(5, 13)));
      const dscKey = frFromBytesStrict(memo.subarray(13, 45));
      const tag = memo.subarray(45, 61);
      for (let g = 0; g <= maxGeneration; g++) {
        const expected = frToBytes(
          g === 0
            ? poseidon2Hash([TAG_RECTAG, nk, dscKey, BigInt(builtAt)])
            : poseidon2Hash([TAG_RECTAG, nk, dscKey, BigInt(builtAt), BigInt(g)]),
        ).subarray(0, 16);
        if (eqBytes(tag, expected)) {
          const c0 = memo[3];
          const c1 = memo[4];
          const country = c0 === 0 && c1 === 0 ? "" : String.fromCharCode(c0, c1);
          return { type: "registration", generation: g, country, builtAt, dscKey };
        }
      }
    } catch {
      return null;
    }
  }

  // Handle state record v1: "EH" || 0x01 || kind(1) || handle(32) || zero(12) || tag(16)
  if (memo[0] === 0x45 && memo[1] === 0x48 && memo[2] === 0x01) {
    const kind = memo[3];
    if (kind !== 1 && kind !== 2 && kind !== 3) return null;
    const tag = memo.subarray(48, 64);
    const bodyHash = bytesField(memo.subarray(0, 48));
    for (let g = 0; g <= maxGeneration; g++) {
      const expected = frToBytes(
        g === 0
          ? poseidon2Hash([TAG_STATETAG, nk, bodyHash])
          : poseidon2Hash([TAG_STATETAG, nk, bodyHash, BigInt(g)]),
      ).subarray(0, 16);
      if (eqBytes(tag, expected)) {
        const handle = kind === 1 ? new TextDecoder().decode(trimTrailingZeros(memo.subarray(4, 36))) : "";
        return { type: "handle", generation: g, kind, handle };
      }
    }
  }

  return null;
}
