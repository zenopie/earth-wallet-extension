// Grumpkin curve (y^2 = x^3 - 17 over BN254 scalar field Fr),
// value commitments, and Schnorr binding signature (PRIVACY_FORMATS.md §10).

import { sha512 } from "@noble/hashes/sha512";
import {
  FR_MODULUS,
  bigIntToBytesBE,
  bytesToBigIntBE,
  concatBytes,
  frAdd,
  frFromBytesStrict,
  frInv,
  frMul,
  frPow,
  frSquare,
  frSub,
  frTag,
  frToBytes,
} from "./fr";
import { poseidon2Hash } from "./poseidon2";

export const GRUMPKIN_P = FR_MODULUS;
export const GRUMPKIN_N =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const HALF_P = (GRUMPKIN_P - 1n) >> 1n;
const CURVE_B = frSub(0n, 17n);

const S2 = 28;
const Q = (GRUMPKIN_P - 1n) >> 28n;
const NON_RES_Z = frPow(5n, Q);

export interface GrumpkinPoint {
  readonly x: bigint;
  readonly y: bigint;
}

export const GRUMPKIN_INFINITY: GrumpkinPoint = { x: 0n, y: 0n };

export function isInfinity(pt: GrumpkinPoint): boolean {
  return pt.x === 0n && pt.y === 0n;
}

export function isOnCurve(pt: GrumpkinPoint): boolean {
  if (isInfinity(pt)) return true;
  const lhs = frSquare(pt.y);
  const rhs = frAdd(frMul(frSquare(pt.x), pt.x), CURVE_B);
  return lhs === rhs;
}

export function pointToBytes(pt: GrumpkinPoint): Uint8Array {
  return concatBytes(frToBytes(pt.x), frToBytes(pt.y));
}

export function pointFromBytes(bytes: Uint8Array): GrumpkinPoint {
  if (bytes.length !== 64) throw new Error("Grumpkin point must be 64 bytes");
  const pt = {
    x: frFromBytesStrict(bytes.slice(0, 32)),
    y: frFromBytesStrict(bytes.slice(32, 64)),
  };
  if (!isOnCurve(pt)) throw new Error("Point is not on Grumpkin");
  return pt;
}

export function pointNeg(pt: GrumpkinPoint): GrumpkinPoint {
  return isInfinity(pt) ? pt : { x: pt.x, y: frSub(0n, pt.y) };
}

interface JPoint {
  x: bigint;
  y: bigint;
  z: bigint;
}

const J_INF: JPoint = { x: 1n, y: 1n, z: 0n };

function toJ(pt: GrumpkinPoint): JPoint {
  return isInfinity(pt) ? J_INF : { x: pt.x, y: pt.y, z: 1n };
}

function toAffine(j: JPoint): GrumpkinPoint {
  if (j.z === 0n) return GRUMPKIN_INFINITY;
  const zi = frInv(j.z);
  const zi2 = frSquare(zi);
  return { x: frMul(j.x, zi2), y: frMul(j.y, frMul(zi2, zi)) };
}

function dblJ(q: JPoint): JPoint {
  if (q.z === 0n || q.y === 0n) return J_INF;
  const a = frSquare(q.x);
  const b = frSquare(q.y);
  const c = frSquare(b);
  let d = frSub(frSub(frSquare(frAdd(q.x, b)), a), c);
  d = frAdd(d, d);
  const e = frAdd(frAdd(a, a), a);
  const f = frSquare(e);
  const x3 = frSub(frSub(f, d), d);
  let c8 = frAdd(c, c);
  c8 = frAdd(c8, c8);
  c8 = frAdd(c8, c8);
  const y3 = frSub(frMul(e, frSub(d, x3)), c8);
  const yz = frMul(q.y, q.z);
  return { x: x3, y: y3, z: frAdd(yz, yz) };
}

function addJ(a: JPoint, b: JPoint): JPoint {
  if (a.z === 0n) return b;
  if (b.z === 0n) return a;
  const z1z1 = frSquare(a.z);
  const z2z2 = frSquare(b.z);
  const u1 = frMul(a.x, z2z2);
  const u2 = frMul(b.x, z1z1);
  const s1 = frMul(frMul(a.y, b.z), z2z2);
  const s2 = frMul(frMul(b.y, a.z), z1z1);
  if (u1 === u2) return s1 === s2 ? dblJ(a) : J_INF;
  const h = frSub(u2, u1);
  const i = frSquare(frAdd(h, h));
  const j = frMul(h, i);
  const r0 = frSub(s2, s1);
  const r = frAdd(r0, r0);
  const v = frMul(u1, i);
  const x3 = frSub(frSub(frSub(frSquare(r), j), v), v);
  const s1j = frMul(s1, j);
  const y3 = frSub(frSub(frMul(r, frSub(v, x3)), s1j), s1j);
  const z3 = frMul(frSub(frSub(frSquare(frAdd(a.z, b.z)), z1z1), z2z2), h);
  return { x: x3, y: y3, z: z3 };
}

export function pointAdd(a: GrumpkinPoint, b: GrumpkinPoint): GrumpkinPoint {
  return toAffine(addJ(toJ(a), toJ(b)));
}

export function pointSub(a: GrumpkinPoint, b: GrumpkinPoint): GrumpkinPoint {
  return pointAdd(a, pointNeg(b));
}

export function pointMul(pt: GrumpkinPoint, scalar: bigint): GrumpkinPoint {
  const s = ((scalar % GRUMPKIN_N) + GRUMPKIN_N) % GRUMPKIN_N;
  if (s === 0n || isInfinity(pt)) return GRUMPKIN_INFINITY;
  const base = toJ(pt);
  let acc = J_INF;
  const bits = s.toString(2);
  for (let i = 0; i < bits.length; i++) {
    acc = dblJ(acc);
    if (bits[i] === "1") acc = addJ(acc, base);
  }
  return toAffine(acc);
}

function sqrtFr(t: bigint): bigint {
  let m = S2;
  let c = NON_RES_Z;
  let tt = frPow(t, Q);
  let r = frPow(t, (Q + 1n) >> 1n);
  while (tt !== 1n) {
    let i = 0;
    let t2 = tt;
    while (t2 !== 1n) {
      t2 = frSquare(t2);
      i += 1;
    }
    let bb = c;
    for (let k = 0; k < m - i - 1; k++) bb = frSquare(bb);
    m = i;
    c = frSquare(bb);
    tt = frMul(tt, c);
    r = frMul(r, bb);
  }
  return r;
}

function canonicalY(x: bigint): bigint | null {
  const rhs = frAdd(frMul(frSquare(x), x), CURVE_B);
  if (rhs === 0n) return 0n;
  if (frPow(rhs, HALF_P) !== 1n) return null;
  let y = sqrtFr(rhs);
  if (y > HALF_P) y = frSub(0n, y);
  return y;
}

export const TAG_GEN = frTag("earth.gen");
export const TAG_CV_R = frTag("earth.cv.r");
export const TAG_BSIG = frTag("earth.bsig");
export const TAG_SPEND_G = frTag("earth.spend.g");
export const TAG_SASIG = frTag("earth.sasig");

const SASIG_NONCE_PREFIX = new TextEncoder().encode("earth.sasig.nonce");
export const SPEND_AUTH_SIG_BYTES = 96;

export function hashToPoint(tag: bigint, input: bigint): { point: GrumpkinPoint; ctr: number } {
  for (let ctr = 0; ; ctr++) {
    const x = poseidon2Hash([tag, input, BigInt(ctr)]);
    const y = canonicalY(x);
    if (y !== null) return { point: { x, y }, ctr };
  }
}

let cachedR: GrumpkinPoint | null = null;
export function grumpkinR(): GrumpkinPoint {
  if (!cachedR) cachedR = hashToPoint(TAG_CV_R, 0n).point;
  return cachedR;
}

let cachedGSpend: GrumpkinPoint | null = null;
export function grumpkinGSpend(): GrumpkinPoint {
  if (!cachedGSpend) cachedGSpend = hashToPoint(TAG_SPEND_G, 0n).point;
  return cachedGSpend;
}

const valueBaseCache = new Map<bigint, GrumpkinPoint>();
export function valueBase(assetId: bigint): GrumpkinPoint {
  let pt = valueBaseCache.get(assetId);
  if (!pt) {
    pt = hashToPoint(TAG_GEN, assetId).point;
    valueBaseCache.set(assetId, pt);
  }
  return pt;
}

export function valueCommit(
  assetSpend: bigint,
  vSpend: bigint,
  assetOut: bigint,
  vOut: bigint,
  rcv: bigint,
): GrumpkinPoint {
  const spendTerm = pointMul(valueBase(assetSpend), vSpend);
  const outTerm = pointMul(valueBase(assetOut), vOut);
  const randTerm = pointMul(grumpkinR(), rcv);
  return pointAdd(pointSub(spendTerm, outTerm), randTerm);
}

export function bindingKey(rcvs: readonly bigint[]): bigint {
  let sum = 0n;
  for (const r of rcvs) sum = (sum + r) % GRUMPKIN_N;
  return sum;
}

function bindingChallenge(rn: GrumpkinPoint, bvk: GrumpkinPoint, sighash: bigint): bigint {
  return poseidon2Hash([TAG_BSIG, rn.x, rn.y, bvk.x, bvk.y, sighash]);
}

export function signBinding(bsk: bigint, sighash: bigint, rnd32: Uint8Array): Uint8Array {
  if (rnd32.length !== 32) throw new Error("rnd32 must be 32 bytes");
  const bskMod = ((bsk % GRUMPKIN_N) + GRUMPKIN_N) % GRUMPKIN_N;
  if (bskMod === 0n) throw new Error("Degenerate binding key (bsk == 0)");
  const digest = sha512(concatBytes(bigIntToBytesBE(bskMod, 32), frToBytes(sighash), rnd32));
  const k = bytesToBigIntBE(digest) % GRUMPKIN_N;
  if (k === 0n) throw new Error("Zero binding nonce");
  const R = grumpkinR();
  const rn = pointMul(R, k);
  const bvk = pointMul(R, bskMod);
  const e = bindingChallenge(rn, bvk, sighash);
  const s = (k + e * bskMod) % GRUMPKIN_N;
  return concatBytes(pointToBytes(rn), bigIntToBytesBE(s, 32));
}

export function verifyBinding(bvk: GrumpkinPoint, sighash: bigint, sig: Uint8Array): boolean {
  if (sig.length !== 96 || isInfinity(bvk)) return false;
  let rn: GrumpkinPoint;
  try {
    rn = pointFromBytes(sig.slice(0, 64));
  } catch {
    return false;
  }
  if (isInfinity(rn)) return false;
  const s = bytesToBigIntBE(sig.slice(64, 96));
  if (s >= GRUMPKIN_N) return false;
  const lhs = pointMul(grumpkinR(), s);
  const rhs = pointAdd(rn, pointMul(bvk, bindingChallenge(rn, bvk, sighash)));
  return lhs.x === rhs.x && lhs.y === rhs.y;
}

// MARK: - Grumpkin Spend-Authorization Signatures (base G_SPEND)

/** ak = ask * G_SPEND. */
export function spendAuthKey(ask: bigint): GrumpkinPoint {
  return pointMul(grumpkinGSpend(), ask);
}

/** rk = ak + alpha * G_SPEND. */
export function randomizeAK(ak: GrumpkinPoint, alpha: bigint): GrumpkinPoint {
  return pointAdd(ak, pointMul(grumpkinGSpend(), alpha));
}

/** rsk = (ask + alpha) mod n. */
export function randomizeASK(ask: bigint, alpha: bigint): bigint {
  return (((ask + alpha) % GRUMPKIN_N) + GRUMPKIN_N) % GRUMPKIN_N;
}

function spendAuthChallenge(rn: GrumpkinPoint, rk: GrumpkinPoint, sighash: bigint): bigint {
  return poseidon2Hash([TAG_SASIG, rn.x, rn.y, rk.x, rk.y, sighash]);
}

/**
 * Grumpkin Schnorr spend-authorization signature under G_SPEND (earth-3):
 * k = SHA512("earth.sasig.nonce" || be32(rsk) || be32(sighash) || rnd32) mod n,
 * Rn = k * G_SPEND, rk = rsk * G_SPEND,
 * e = Poseidon2([TAG_SASIG, Rn.x, Rn.y, rk.x, rk.y, sighash]),
 * s = (k + e * rsk) mod n, sig = Rn.x(32) || Rn.y(32) || be32(s) (96 bytes).
 */
export function signSpendAuth(rsk: bigint, sighash: bigint, rnd32: Uint8Array): Uint8Array {
  if (rnd32.length !== 32) throw new Error("rnd32 must be 32 bytes");
  const rskMod = ((rsk % GRUMPKIN_N) + GRUMPKIN_N) % GRUMPKIN_N;
  if (rskMod === 0n) throw new Error("Degenerate randomized spend key (rsk == 0)");
  const digest = sha512(
    concatBytes(SASIG_NONCE_PREFIX, bigIntToBytesBE(rskMod, 32), frToBytes(sighash), rnd32),
  );
  const k = bytesToBigIntBE(digest) % GRUMPKIN_N;
  if (k === 0n) throw new Error("Zero spend-auth nonce");
  const gSpend = grumpkinGSpend();
  const rn = pointMul(gSpend, k);
  const rk = pointMul(gSpend, rskMod);
  const e = spendAuthChallenge(rn, rk, sighash);
  const s = (k + e * rskMod) % GRUMPKIN_N;
  return concatBytes(pointToBytes(rn), bigIntToBytesBE(s, 32));
}

/**
 * Verifies a 96-byte Grumpkin spend-authorization signature:
 * sig.length == 96, rk & Rn on curve and non-infinity, s < n, s * G_SPEND == Rn + e * rk.
 */
export function verifySpendAuth(rk: GrumpkinPoint, sighash: bigint, sig: Uint8Array): boolean {
  if (sig.length !== SPEND_AUTH_SIG_BYTES || !isOnCurve(rk) || isInfinity(rk)) return false;
  let rn: GrumpkinPoint;
  try {
    rn = pointFromBytes(sig.slice(0, 64));
  } catch {
    return false;
  }
  if (isInfinity(rn)) return false;
  const s = bytesToBigIntBE(sig.slice(64, 96));
  if (s >= GRUMPKIN_N) return false;
  const e = spendAuthChallenge(rn, rk, sighash);
  const lhs = pointMul(grumpkinGSpend(), s);
  const rhs = pointAdd(rn, pointMul(rk, e));
  return lhs.x === rhs.x && lhs.y === rhs.y;
}
