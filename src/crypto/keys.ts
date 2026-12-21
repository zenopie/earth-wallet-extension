// Earth Network (earth-3) BIP-39 / BIP-32 transparent & Orchard-grade shielded key derivation,
// HD sub-accounts, viewing keys (erthfvk1, erthivk1, erthovk1), and per-tx payment disclosures (erthpay1).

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
  bytesToBigIntBE,
  concatBytes,
  frFromBytesMod,
  frFromBytesStrict,
  frTag,
  frToBytes,
  u32ToBytesBE,
} from "./fr";
import {
  GRUMPKIN_N,
  GrumpkinPoint,
  isInfinity,
  isOnCurve,
  spendAuthKey,
} from "./grumpkin";
import { poseidon2Hash } from "./poseidon2";

const PRIVACY_HMAC_KEY = new TextEncoder().encode("earth.privacy.v1");
const LABEL_ID_SECRET = new TextEncoder().encode("id_secret");
const LABEL_NK = new TextEncoder().encode("nk");
const LABEL_EK = new TextEncoder().encode("ek");
const LABEL_ASK = new TextEncoder().encode("ask");
const LABEL_OVK = new TextEncoder().encode("ovk");

export const TAG_ID = frTag("earth.id");
export const TAG_OWNER = frTag("earth.owner");

export const TRANSPARENT_HRP = "earth";
export const SHIELDED_HRP = "erthz";
export const FVK_HRP = "erthfvk";
export const IVK_HRP = "erthivk";
export const OVK_HRP = "erthovk";
export const PAY_HRP = "erthpay";
export const SHIELDED_VERSION = 0x01;

export interface DecodedShieldedAddress {
  ownerPk: bigint;
  ekPub: Uint8Array;
}

export interface DecodedFullViewingKey {
  ak: GrumpkinPoint;
  nk: bigint;
  ek: Uint8Array;
  ovk: Uint8Array;
  ownerPk: bigint;
  ekPub: Uint8Array;
  shieldedAddress: string;
  incomingViewingKey: string;
  outgoingViewingKey: string;
}

export interface DecodedIncomingViewingKey {
  ownerPk: bigint;
  ek: Uint8Array;
  ekPub: Uint8Array;
  shieldedAddress: string;
}

export interface DecodedOutgoingViewingKey {
  ovk: Uint8Array;
}

export interface DecodedPaymentDisclosure {
  txHash: Uint8Array;
  actionIndex: number;
  recipient: DecodedShieldedAddress;
  recipientAddress: string;
  esk: Uint8Array;
}

export interface EarthWalletKeys {
  /** HD sub-account index (0 = main account; 1+ = isolated sub-accounts). */
  account: number;
  /** Transparent secp256k1 private key (32 bytes, m/44'/118'/<account>'/0/0). */
  privKey: Uint8Array;
  /** Compressed secp256k1 public key (33 bytes). */
  pubKey: Uint8Array;
  /** Raw 20-byte Cosmos address. */
  addressBytes: Uint8Array;
  /** Bech32 `earth1...` address. */
  address: string;
  /** Raw BIP-32 identity child key (m/2026'/118'/<account>'/0') for identity generations. */
  idChildKey: Uint8Array;
  /** Generation-0 identity secret (Fr). */
  idSecret: bigint;
  /** Generation-0 identity commitment `H(TAG_ID, id_secret)`. */
  idc: bigint;
  /** Grumpkin spend-authorization secret key `ask` (never leaves device). */
  ask: bigint;
  /** Grumpkin spend-authorization public key `ak = ask * G_SPEND`. */
  ak: GrumpkinPoint;
  /** Nullifier deriving key (Fr). */
  nk: bigint;
  /** Pool/stake owner public key `Poseidon2([TAG_OWNER, ak.x, ak.y, nk])`. */
  ownerPk: bigint;
  /** X25519 decryption private key (32 bytes). */
  ek: Uint8Array;
  /** X25519 encryption public key (32 bytes). */
  ekPub: Uint8Array;
  /** 32-byte outgoing viewing key for Action.out_ciphertext. */
  ovk: Uint8Array;
  /** Bech32m `erthz1...` shielded address (65B payload). */
  shieldedAddress: string;
  /** Bech32m `erthfvk1...` Full Viewing Key (161B payload). */
  fullViewingKey: string;
  /** Bech32m `erthivk1...` Incoming Viewing Key (65B payload). */
  incomingViewingKey: string;
  /** Bech32m `erthovk1...` Outgoing Viewing Key (33B payload). */
  outgoingViewingKey: string;
}

export function ownerPkFromAkNk(ak: GrumpkinPoint, nk: bigint): bigint {
  return poseidon2Hash([TAG_OWNER, ak.x, ak.y, nk]);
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

export function deriveKeysFromMnemonic(mnemonic: string, account = 0): EarthWalletKeys {
  if (!Number.isInteger(account) || account < 0 || account > 0x7fff_ffff) {
    throw new Error(`Invalid HD account index ${account}`);
  }
  const normalized = mnemonic.trim().replace(/\s+/g, " ");
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error("Invalid BIP-39 recovery phrase");
  }
  const seed = mnemonicToSeedSync(normalized, "");
  const root = HDKey.fromMasterSeed(seed);

  // Transparent Cosmos account: m/44'/118'/<account>'/0/0
  const cosmosNode = root.derive(`m/44'/118'/${account}'/0/0`);
  if (!cosmosNode.privateKey) throw new Error("Failed to derive Cosmos key");
  const privKey = new Uint8Array(cosmosNode.privateKey);
  const pubKey = secp256k1.getPublicKey(privKey, true);
  const addressBytes = ripemd160(sha256(pubKey));
  const address = bech32.encode(TRANSPARENT_HRP, bech32.toWords(addressBytes));

  // Orchard-grade privacy hierarchy: m/2026'/118'/<account>'/{0',1',2',3',4'}
  const basePath = `m/2026'/118'/${account}'`;
  const idNode = root.derive(`${basePath}/0'`);
  const nkNode = root.derive(`${basePath}/1'`);
  const ekNode = root.derive(`${basePath}/2'`);
  const askNode = root.derive(`${basePath}/3'`);
  const ovkNode = root.derive(`${basePath}/4'`);
  if (
    !idNode.privateKey ||
    !nkNode.privateKey ||
    !ekNode.privateKey ||
    !askNode.privateKey ||
    !ovkNode.privateKey
  ) {
    throw new Error("Failed to derive privacy keys");
  }

  const idChildKey = new Uint8Array(idNode.privateKey);
  const idSecret = deriveIdSecretGeneration(idChildKey, 0);
  const idc = poseidon2Hash([TAG_ID, idSecret]);

  const nk = frFromBytesMod(
    hmac(sha512, PRIVACY_HMAC_KEY, concatBytes(LABEL_NK, nkNode.privateKey)),
  );
  const ek = hmac(sha512, PRIVACY_HMAC_KEY, concatBytes(LABEL_EK, ekNode.privateKey)).slice(0, 32);
  const ekPub = x25519.getPublicKey(ek);

  let ask =
    bytesToBigIntBE(hmac(sha512, PRIVACY_HMAC_KEY, concatBytes(LABEL_ASK, askNode.privateKey))) %
    GRUMPKIN_N;
  if (ask === 0n) ask = 1n;
  const ak = spendAuthKey(ask);

  const ovk = hmac(sha512, PRIVACY_HMAC_KEY, concatBytes(LABEL_OVK, ovkNode.privateKey)).slice(
    0,
    32,
  );

  const ownerPk = ownerPkFromAkNk(ak, nk);
  const shieldedAddress = encodeShieldedAddress(ownerPk, ekPub);
  const fullViewingKey = encodeFullViewingKey(ak, nk, ek, ovk);
  const incomingViewingKey = encodeIncomingViewingKey(ownerPk, ek);
  const outgoingViewingKey = encodeOutgoingViewingKey(ovk);

  // Zero seed copy
  seed.fill(0);

  return {
    account,
    privKey,
    pubKey,
    addressBytes,
    address,
    idChildKey,
    idSecret,
    idc,
    ask,
    ak,
    nk,
    ownerPk,
    ek,
    ekPub,
    ovk,
    shieldedAddress,
    fullViewingKey,
    incomingViewingKey,
    outgoingViewingKey,
  };
}

// MARK: - BIP-350 Bech32m Helpers (no 90-char cap)

function decodeBech32mBytes(input: string, expectedHrp: string, expectedLen: number): Uint8Array {
  const s = input.trim();
  if (!s) throw new Error(`Empty ${expectedHrp} value`);
  if (s !== s.toLowerCase() && s !== s.toUpperCase()) {
    throw new Error(`Mixed-case ${expectedHrp} string`);
  }
  const decoded = bech32m.decode(s.toLowerCase() as `${string}1${string}`, false);
  if (decoded.prefix !== expectedHrp) {
    throw new Error(`Invalid HRP: expected ${expectedHrp}, got ${decoded.prefix}`);
  }
  const bytes = new Uint8Array(bech32m.fromWords(decoded.words));
  if (bytes.length !== expectedLen) {
    throw new Error(`Invalid ${expectedHrp} length: expected ${expectedLen}, got ${bytes.length}`);
  }
  if (bytes[0] !== SHIELDED_VERSION) {
    throw new Error(`Unsupported ${expectedHrp} version: ${bytes[0]}`);
  }
  return bytes;
}

// MARK: - Shielded Address (`erthz1...`, 65B)

export function shieldedAddressPayload(ownerPk: bigint, ekPub: Uint8Array): Uint8Array {
  if (ekPub.length !== 32) throw new Error("ekPub must be 32 bytes");
  return concatBytes(new Uint8Array([SHIELDED_VERSION]), frToBytes(ownerPk), ekPub);
}

export function encodeShieldedAddress(ownerPk: bigint, ekPub: Uint8Array): string {
  return bech32m.encode(SHIELDED_HRP, bech32m.toWords(shieldedAddressPayload(ownerPk, ekPub)), false);
}

export function decodeShieldedAddress(addr: string): DecodedShieldedAddress {
  const bytes = decodeBech32mBytes(addr, SHIELDED_HRP, 65);
  const ownerPk = frFromBytesStrict(bytes.slice(1, 33));
  const ekPub = bytes.slice(33, 65);
  return { ownerPk, ekPub };
}

// MARK: - Full Viewing Key (`erthfvk1...`, 161B)

export function encodeFullViewingKey(
  ak: GrumpkinPoint,
  nk: bigint,
  ek: Uint8Array,
  ovk: Uint8Array,
): string {
  if (!isOnCurve(ak) || isInfinity(ak)) {
    throw new Error("ak must be a non-infinity Grumpkin point");
  }
  if (ek.length !== 32 || ovk.length !== 32) {
    throw new Error("ek and ovk must be 32 bytes");
  }
  const payload = concatBytes(
    new Uint8Array([SHIELDED_VERSION]),
    frToBytes(ak.x),
    frToBytes(ak.y),
    frToBytes(nk),
    ek,
    ovk,
  );
  return bech32m.encode(FVK_HRP, bech32m.toWords(payload), false);
}

export function decodeFullViewingKey(fvk: string): DecodedFullViewingKey {
  const bytes = decodeBech32mBytes(fvk, FVK_HRP, 161);
  const ak: GrumpkinPoint = {
    x: frFromBytesStrict(bytes.slice(1, 33)),
    y: frFromBytesStrict(bytes.slice(33, 65)),
  };
  if (!isOnCurve(ak) || isInfinity(ak)) {
    throw new Error("ak must be a non-infinity Grumpkin point");
  }
  const nk = frFromBytesStrict(bytes.slice(65, 97));
  const ek = bytes.slice(97, 129);
  const ovk = bytes.slice(129, 161);
  const ownerPk = ownerPkFromAkNk(ak, nk);
  const ekPub = x25519.getPublicKey(ek);
  return {
    ak,
    nk,
    ek,
    ovk,
    ownerPk,
    ekPub,
    shieldedAddress: encodeShieldedAddress(ownerPk, ekPub),
    incomingViewingKey: encodeIncomingViewingKey(ownerPk, ek),
    outgoingViewingKey: encodeOutgoingViewingKey(ovk),
  };
}

// MARK: - Incoming Viewing Key (`erthivk1...`, 65B)

export function encodeIncomingViewingKey(ownerPk: bigint, ek: Uint8Array): string {
  if (ek.length !== 32) throw new Error("ek must be 32 bytes");
  const payload = concatBytes(new Uint8Array([SHIELDED_VERSION]), frToBytes(ownerPk), ek);
  return bech32m.encode(IVK_HRP, bech32m.toWords(payload), false);
}

export function decodeIncomingViewingKey(ivk: string): DecodedIncomingViewingKey {
  const bytes = decodeBech32mBytes(ivk, IVK_HRP, 65);
  const ownerPk = frFromBytesStrict(bytes.slice(1, 33));
  const ek = bytes.slice(33, 65);
  const ekPub = x25519.getPublicKey(ek);
  return {
    ownerPk,
    ek,
    ekPub,
    shieldedAddress: encodeShieldedAddress(ownerPk, ekPub),
  };
}

// MARK: - Outgoing Viewing Key (`erthovk1...`, 33B)

export function encodeOutgoingViewingKey(ovk: Uint8Array): string {
  if (ovk.length !== 32) throw new Error("ovk must be 32 bytes");
  const payload = concatBytes(new Uint8Array([SHIELDED_VERSION]), ovk);
  return bech32m.encode(OVK_HRP, bech32m.toWords(payload), false);
}

export function decodeOutgoingViewingKey(ovkStr: string): DecodedOutgoingViewingKey {
  const bytes = decodeBech32mBytes(ovkStr, OVK_HRP, 33);
  return { ovk: bytes.slice(1, 33) };
}

// MARK: - Per-Transaction Payment Disclosure (`erthpay1...`, 132B)

export function encodePaymentDisclosure(params: {
  txHash: Uint8Array;
  actionIndex: number;
  recipient: DecodedShieldedAddress | string;
  esk: Uint8Array;
}): string {
  if (params.txHash.length !== 32) throw new Error("txHash must be 32 bytes");
  if (params.esk.length !== 32) throw new Error("esk must be 32 bytes");
  if (!Number.isInteger(params.actionIndex) || params.actionIndex < 0 || params.actionIndex > 0xffff) {
    throw new Error("actionIndex must be a u16");
  }
  const recipient =
    typeof params.recipient === "string"
      ? decodeShieldedAddress(params.recipient)
      : params.recipient;
  const idxBytes = new Uint8Array([(params.actionIndex >> 8) & 0xff, params.actionIndex & 0xff]);
  const payload = concatBytes(
    new Uint8Array([SHIELDED_VERSION]),
    params.txHash,
    idxBytes,
    shieldedAddressPayload(recipient.ownerPk, recipient.ekPub),
    params.esk,
  );
  return bech32m.encode(PAY_HRP, bech32m.toWords(payload), false);
}

export function decodePaymentDisclosure(disclosure: string): DecodedPaymentDisclosure {
  const bytes = decodeBech32mBytes(disclosure, PAY_HRP, 132);
  const txHash = bytes.slice(1, 33);
  const actionIndex = (bytes[33] << 8) | bytes[34];
  if (bytes[35] !== SHIELDED_VERSION) {
    throw new Error(`Unsupported recipient version: ${bytes[35]}`);
  }
  const ownerPk = frFromBytesStrict(bytes.slice(36, 68));
  const ekPub = bytes.slice(68, 100);
  const esk = bytes.slice(100, 132);
  const recipient: DecodedShieldedAddress = { ownerPk, ekPub };
  return {
    txHash,
    actionIndex,
    recipient,
    recipientAddress: encodeShieldedAddress(ownerPk, ekPub),
    esk,
  };
}

// MARK: - Transparent Address Helpers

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
