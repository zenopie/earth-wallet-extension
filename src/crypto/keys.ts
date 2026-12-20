// Earth Network BIP-39 / BIP-32 transparent & shielded key derivation
// and Bech32/Bech32m address encoding (PRIVACY_FORMATS.md §2 & §3).

import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha256";
import { sha512 } from "@noble/hashes/sha512";
import { ripemd160 } from "@noble/hashes/ripemd160";
import { secp256k1 } from "@noble/curves/secp256k1";
import { x25519 } from "@noble/curves/ed25519";
import { bech32, bech32m } from "@scure/base";
import { HDKey } from "@scure/bip32";
import { generateMnemonic, mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import {
  concatBytes,
  frFromBytesMod,
  frFromBytesStrict,
  frTag,
  frToBytes,
  u32ToBytesBE,
} from "./fr";
import { poseidon2Hash } from "./poseidon2";

const PRIVACY_HMAC_KEY = new TextEncoder().encode("earth.privacy.v1");
const LABEL_ID_SECRET = new TextEncoder().encode("id_secret");
const LABEL_NK = new TextEncoder().encode("nk");
const LABEL_EK = new TextEncoder().encode("ek");

export const TAG_ID = frTag("earth.id");
export const TAG_OWNER = frTag("earth.owner");

export const TRANSPARENT_HRP = "earth";
export const SHIELDED_HRP = "erthz";
export const SHIELDED_VERSION = 0x01;

export interface EarthWalletKeys {
  /** Transparent secp256k1 private key (32 bytes, m/44'/118'/0'/0/0). */
  privKey: Uint8Array;
  /** Compressed secp256k1 public key (33 bytes). */
  pubKey: Uint8Array;
  /** Raw 20-byte Cosmos address. */
  addressBytes: Uint8Array;
  /** Bech32 `earth1...` address. */
  address: string;
  /** Raw BIP-32 identity child key (m/2026'/118'/0'/0') for identity generations. */
  idChildKey: Uint8Array;
  /** Generation-0 identity secret (Fr). */
  idSecret: bigint;
  /** Generation-0 identity commitment `H(TAG_ID, id_secret)`. */
  idc: bigint;
  /** Nullifier deriving key (Fr). */
  nk: bigint;
  /** Pool/stake owner public key `H(TAG_OWNER, nk)`. */
  ownerPk: bigint;
  /** X25519 decryption private key (32 bytes). */
  ek: Uint8Array;
  /** X25519 encryption public key (32 bytes). */
  ekPub: Uint8Array;
  /** Bech32m `erthz1...` shielded address (116 chars). */
  shieldedAddress: string;
}

export function createMnemonic(strength: 128 | 256 = 128): string {
  return generateMnemonic(wordlist, strength);
}

export function isValidMnemonic(mnemonic: string): boolean {
  return validateMnemonic(mnemonic.trim().replace(/\s+/g, " "), wordlist);
}

export function deriveIdSecretGeneration(idChildKey: Uint8Array, generation: number): bigint {
  if (!Number.isInteger(generation) || generation < 0 || generation > 10_000) {
    throw new Error(`Invalid identity generation ${generation}`);
  }
  const data =
    generation === 0
      ? concatBytes(LABEL_ID_SECRET, idChildKey)
      : concatBytes(LABEL_ID_SECRET, idChildKey, u32ToBytesBE(generation));
  return frFromBytesMod(hmac(sha512, PRIVACY_HMAC_KEY, data));
}

export function deriveKeysFromMnemonic(mnemonic: string): EarthWalletKeys {
  const normalized = mnemonic.trim().replace(/\s+/g, " ");
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error("Invalid BIP-39 recovery phrase");
  }
  const seed = mnemonicToSeedSync(normalized, "");
  const root = HDKey.fromMasterSeed(seed);

  // Transparent Cosmos account: m/44'/118'/0'/0/0
  const cosmosNode = root.derive("m/44'/118'/0'/0/0");
  if (!cosmosNode.privateKey) throw new Error("Failed to derive Cosmos key");
  const privKey = new Uint8Array(cosmosNode.privateKey);
  const pubKey = secp256k1.getPublicKey(privKey, true);
  const addressBytes = ripemd160(sha256(pubKey));
  const address = bech32.encode(TRANSPARENT_HRP, bech32.toWords(addressBytes));

  // Privacy keys: m/2026'/118'/0'/{0',1',2'}
  const idNode = root.derive("m/2026'/118'/0'/0'");
  const nkNode = root.derive("m/2026'/118'/0'/1'");
  const ekNode = root.derive("m/2026'/118'/0'/2'");
  if (!idNode.privateKey || !nkNode.privateKey || !ekNode.privateKey) {
    throw new Error("Failed to derive privacy keys");
  }

  const idChildKey = new Uint8Array(idNode.privateKey);
  const idSecret = deriveIdSecretGeneration(idChildKey, 0);
  const idc = poseidon2Hash([TAG_ID, idSecret]);

  const nk = frFromBytesMod(
    hmac(sha512, PRIVACY_HMAC_KEY, concatBytes(LABEL_NK, nkNode.privateKey)),
  );
  const ownerPk = poseidon2Hash([TAG_OWNER, nk]);

  const ek = hmac(sha512, PRIVACY_HMAC_KEY, concatBytes(LABEL_EK, ekNode.privateKey)).slice(0, 32);
  const ekPub = x25519.getPublicKey(ek);
  const shieldedAddress = encodeShieldedAddress(ownerPk, ekPub);

  // Zero seed copy
  seed.fill(0);

  return {
    privKey,
    pubKey,
    addressBytes,
    address,
    idChildKey,
    idSecret,
    idc,
    nk,
    ownerPk,
    ek,
    ekPub,
    shieldedAddress,
  };
}

export function encodeShieldedAddress(ownerPk: bigint, ekPub: Uint8Array): string {
  if (ekPub.length !== 32) throw new Error("ekPub must be 32 bytes");
  const payload = concatBytes(new Uint8Array([SHIELDED_VERSION]), frToBytes(ownerPk), ekPub);
  // Limit 200 to bypass BIP-173 90-char cap (payload is 65 bytes -> 116 chars)
  return bech32m.encode(SHIELDED_HRP, bech32m.toWords(payload), 200);
}

export function decodeShieldedAddress(addr: string): { ownerPk: bigint; ekPub: Uint8Array } {
  if (addr !== addr.toLowerCase()) throw new Error("Shielded address must be lowercase");
  const decoded = bech32m.decode(addr as `${string}1${string}`, 200);
  if (decoded.prefix !== SHIELDED_HRP) {
    throw new Error(`Invalid shielded HRP: ${decoded.prefix}`);
  }
  const bytes = bech32m.fromWords(decoded.words);
  if (bytes.length !== 65 || bytes[0] !== SHIELDED_VERSION) {
    throw new Error("Invalid shielded address payload");
  }
  const ownerPk = frFromBytesStrict(bytes.slice(1, 33));
  const ekPub = bytes.slice(33, 65);
  return { ownerPk, ekPub };
}

export function decodeTransparentAddress(addr: string): Uint8Array {
  if (addr !== addr.toLowerCase()) throw new Error("Address must be lowercase");
  const decoded = bech32.decode(addr as `${string}1${string}`, 120);
  if (decoded.prefix !== TRANSPARENT_HRP) {
    throw new Error(`Invalid address HRP: ${decoded.prefix}`);
  }
  return new Uint8Array(bech32.fromWords(decoded.words));
}

export function isValidShieldedAddress(addr: string): boolean {
  try {
    decodeShieldedAddress(addr);
    return true;
  } catch {
    return false;
  }
}

export function isValidTransparentAddress(addr: string): boolean {
  try {
    const bytes = decodeTransparentAddress(addr);
    return bytes.length === 20 || bytes.length === 32;
  } catch {
    return false;
  }
}
