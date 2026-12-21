// AES-GCM-256 + PBKDF2-SHA256 encrypted local vault for Earth Wallet Extension.

import { bytesToHex, hexToBytes, randomBytes } from "../crypto/fr";
import { EarthWalletKeys, createMnemonic, deriveKeysFromMnemonic, isValidMnemonic } from "../crypto/keys";

const STORAGE_VAULT_KEY = "earth_wallet_vault_v1";
const PBKDF2_ITERATIONS = 210_000;

export interface WalletMeta {
  id: string;
  name: string;
  account?: number;
  address: string;
  shieldedAddress: string;
  createdAt: number;
}

interface EncryptedVaultRecord {
  version: 1;
  saltHex: string;
  ivHex: string;
  ciphertextHex: string;
  activeId: string;
  wallets: WalletMeta[];
}

interface DecryptedVaultPayload {
  mnemonics: Record<string, string>;
}

async function deriveAesKey(password: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder().encode(password);
  const keyMaterial = await crypto.subtle.importKey("raw", enc, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptPayload(
  payload: DecryptedVaultPayload,
  password: string,
): Promise<{ saltHex: string; ivHex: string; ciphertextHex: string }> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveAesKey(password, salt);
  const pt = new TextEncoder().encode(JSON.stringify(payload));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, key, pt as BufferSource),
  );
  return {
    saltHex: bytesToHex(salt),
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(ct),
  };
}

async function decryptPayload(
  record: EncryptedVaultRecord,
  password: string,
): Promise<DecryptedVaultPayload> {
  const key = await deriveAesKey(password, hexToBytes(record.saltHex));
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: hexToBytes(record.ivHex) as BufferSource },
    key,
    hexToBytes(record.ciphertextHex) as BufferSource,
  );
  return JSON.parse(new TextDecoder().decode(ptBuf)) as DecryptedVaultPayload;
}

export interface StorageAdapter {
  get<T>(key: string): Promise<T | undefined>;
  set<T>(key: string, value: T): Promise<void>;
  remove(key: string): Promise<void>;
}

export const chromeLocalStorage: StorageAdapter = {
  async get<T>(key: string): Promise<T | undefined> {
    const res = await chrome.storage.local.get(key);
    return res[key] as T | undefined;
  },
  async set<T>(key: string, value: T): Promise<void> {
    await chrome.storage.local.set({ [key]: value });
  },
  async remove(key: string): Promise<void> {
    await chrome.storage.local.remove(key);
  },
};

export class VaultManager {
  private storage: StorageAdapter;
  private unlockedPayload: DecryptedVaultPayload | null = null;
  private cachedKeys = new Map<string, EarthWalletKeys>();

  constructor(storage: StorageAdapter = chromeLocalStorage) {
    this.storage = storage;
  }

  async hasVault(): Promise<boolean> {
    const rec = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    return Boolean(rec && rec.wallets.length > 0);
  }

  isUnlocked(): boolean {
    return this.unlockedPayload !== null;
  }

  async getMetadata(): Promise<{ wallets: WalletMeta[]; activeId: string | null }> {
    const rec = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    if (!rec) return { wallets: [], activeId: null };
    return { wallets: rec.wallets, activeId: rec.activeId };
  }

  async createOrImportWallet(params: {
    name: string;
    password: string;
    mnemonic?: string;
    account?: number;
    strength?: 128 | 256;
  }): Promise<{ meta: WalletMeta; mnemonic: string }> {
    const password = params.password;
    if (password.length < 6) {
      throw new Error("Password must be at least 6 characters");
    }
    const account = params.account ?? 0;
    const mnemonic = params.mnemonic
      ? params.mnemonic.trim().replace(/\s+/g, " ")
      : createMnemonic(params.strength ?? 128);
    if (!isValidMnemonic(mnemonic)) {
      throw new Error("Invalid recovery phrase");
    }
    const keys = deriveKeysFromMnemonic(mnemonic, account);
    const id = crypto.randomUUID();
    const meta: WalletMeta = {
      id,
      name: params.name.trim() || "Earth Wallet",
      account,
      address: keys.address,
      shieldedAddress: keys.shieldedAddress,
      createdAt: Date.now(),
    };

    const existing = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    let payload: DecryptedVaultPayload;
    let wallets: WalletMeta[];

    if (existing) {
      payload = this.unlockedPayload ?? (await decryptPayload(existing, password));
      wallets = [...existing.wallets, meta];
    } else {
      payload = { mnemonics: {} };
      wallets = [meta];
    }

    payload.mnemonics[id] = mnemonic;
    const enc = await encryptPayload(payload, password);
    await this.storage.set<EncryptedVaultRecord>(STORAGE_VAULT_KEY, {
      version: 1,
      ...enc,
      activeId: id,
      wallets,
    });

    this.unlockedPayload = payload;
    this.cachedKeys.set(id, keys);
    return { meta, mnemonic };
  }

  async unlock(password: string): Promise<WalletMeta> {
    const rec = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    if (!rec) throw new Error("No wallet found");
    let payload: DecryptedVaultPayload;
    try {
      payload = await decryptPayload(rec, password);
    } catch {
      throw new Error("Incorrect password");
    }
    this.unlockedPayload = payload;
    const active = rec.wallets.find((w) => w.id === rec.activeId) ?? rec.wallets[0];
    if (!active) throw new Error("Vault is empty");
    const keys = deriveKeysFromMnemonic(payload.mnemonics[active.id], active.account ?? 0);
    this.cachedKeys.set(active.id, keys);
    if (active.shieldedAddress !== keys.shieldedAddress || active.address !== keys.address) {
      active.address = keys.address;
      active.shieldedAddress = keys.shieldedAddress;
      await this.storage.set<EncryptedVaultRecord>(STORAGE_VAULT_KEY, rec);
    }
    return active;
  }

  lock(): void {
    this.unlockedPayload = null;
    this.cachedKeys.clear();
  }

  async switchActive(id: string): Promise<WalletMeta> {
    const rec = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    if (!rec) throw new Error("No wallet found");
    const target = rec.wallets.find((w) => w.id === id);
    if (!target) throw new Error("Wallet not found");
    await this.storage.set<EncryptedVaultRecord>(STORAGE_VAULT_KEY, {
      ...rec,
      activeId: id,
    });
    if (this.unlockedPayload && !this.cachedKeys.has(id)) {
      this.cachedKeys.set(
        id,
        deriveKeysFromMnemonic(this.unlockedPayload.mnemonics[id], target.account ?? 0),
      );
    }
    return target;
  }

  async getActiveKeys(): Promise<{ meta: WalletMeta; keys: EarthWalletKeys }> {
    if (!this.unlockedPayload) throw new Error("Wallet is locked");
    const rec = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    if (!rec) throw new Error("No wallet found");
    const active = rec.wallets.find((w) => w.id === rec.activeId) ?? rec.wallets[0];
    if (!active) throw new Error("No active wallet");
    let keys = this.cachedKeys.get(active.id);
    if (!keys) {
      const m = this.unlockedPayload.mnemonics[active.id];
      if (!m) throw new Error("Missing recovery phrase");
      keys = deriveKeysFromMnemonic(m, active.account ?? 0);
      this.cachedKeys.set(active.id, keys);
    }
    return { meta: active, keys };
  }

  async exportMnemonic(password: string): Promise<string> {
    const rec = await this.storage.get<EncryptedVaultRecord>(STORAGE_VAULT_KEY);
    if (!rec) throw new Error("No wallet found");
    const payload = await decryptPayload(rec, password);
    const active = rec.wallets.find((w) => w.id === rec.activeId) ?? rec.wallets[0];
    if (!active) throw new Error("No active wallet");
    return payload.mnemonics[active.id];
  }

  async resetVault(): Promise<void> {
    this.lock();
    await this.storage.remove(STORAGE_VAULT_KEY);
  }
}
