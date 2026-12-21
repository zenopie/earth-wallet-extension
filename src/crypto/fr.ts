// BN254 scalar field Fr arithmetic and byte/hex helpers.
// Matches Earth chain zk/poseidon2 & PRIVACY_FORMATS.md §1.

import { randomBytes as nobleRandomBytes } from "@noble/hashes/utils";

export const FR_MODULUS =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const FR_ZERO = 0n;
export const FR_ONE = 1n;

export function frMod(x: bigint): bigint {
  const r = x % FR_MODULUS;
  return r < 0n ? r + FR_MODULUS : r;
}

export function frAdd(a: bigint, b: bigint): bigint {
  const s = a + b;
  return s >= FR_MODULUS ? s - FR_MODULUS : s;
}

export function frSub(a: bigint, b: bigint): bigint {
  const d = a - b;
  return d < 0n ? d + FR_MODULUS : d;
}

export function frMul(a: bigint, b: bigint): bigint {
  return (a * b) % FR_MODULUS;
}

export function frSquare(a: bigint): bigint {
  return (a * a) % FR_MODULUS;
}

export function frPow(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = frMod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % FR_MODULUS;
    b = (b * b) % FR_MODULUS;
    e >>= 1n;
  }
  return result;
}

export function frInv(a: bigint): bigint {
  if (a === 0n) throw new Error("Division by zero in Fr");
  // Extended Euclidean algorithm
  let t = 0n;
  let newT = 1n;
  let r = FR_MODULUS;
  let newR = frMod(a);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r > 1n) throw new Error("Element is not invertible in Fr");
  return t < 0n ? t + FR_MODULUS : t;
}

export function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = 0; i < bytes.length; i++) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

export function bigIntToBytesBE(value: bigint, length = 32): Uint8Array {
  if (value < 0n) throw new Error("Negative bigint");
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error(`Value overflows ${length} bytes`);
  return out;
}

export function frFromBytesStrict(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) {
    throw new Error(`Expected 32-byte Fr, got ${bytes.length}`);
  }
  const v = bytesToBigIntBE(bytes);
  if (v >= FR_MODULUS) {
    throw new Error("Non-canonical Fr (>= modulus)");
  }
  return v;
}

export function frFromBytesMod(bytes: Uint8Array): bigint {
  return frMod(bytesToBigIntBE(bytes));
}

export function frToBytes(x: bigint): Uint8Array {
  return bigIntToBytesBE(frMod(x), 32);
}

export function frToHex(x: bigint): string {
  return bytesToHex(frToBytes(x));
}

export function frFromHexStrict(hex: string): bigint {
  return frFromBytesStrict(hexToBytes(hex));
}

export function frTag(ascii: string): bigint {
  const bytes = new TextEncoder().encode(ascii);
  return frMod(bytesToBigIntBE(bytes));
}

export function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return s;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("Invalid hex length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error("Invalid hex character");
    out[i] = byte;
  }
  return out;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function randomBytes(length: number): Uint8Array {
  return nobleRandomBytes(length);
}

export function randomFr(): bigint {
  // Rejection-free uniform reduction from 64 random bytes mod p
  return frFromBytesMod(randomBytes(64));
}

export function u64ToBytesBE(v: bigint | number): Uint8Array {
  return bigIntToBytesBE(BigInt(v), 8);
}

export function u32ToBytesBE(v: number): Uint8Array {
  return bigIntToBytesBE(BigInt(v >>> 0), 4);
}
