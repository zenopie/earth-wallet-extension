// Earth Network (earth-3) privacy indexer sync + LCD root verification + public balances.
// Implements NOTE_FORMAT = 3 (10 fields including cv & out_ciphertext), nullifiers, identity tree, handles.

import { base64 } from "@scure/base";
import { EARTH_CHAIN_ID, NetworkSettings, UANML, UERTH } from "./config";
import { bytesToHex, frFromHexStrict, frToHex, hexToBytes } from "../crypto/fr";
import { EarthWalletKeys, deriveIdSecretGeneration } from "../crypto/keys";
import { PoseidonMerkleTree } from "../crypto/merkle";
import {
  assetId,
  countryField,
  decryptOutCiphertext,
  decryptStakeNoteV2,
  decryptV1Note,
  decryptV1NoteWithEsk,
  decryptV2BlindNote,
  identityCommitment,
  identityLeaf,
  noteCm,
  noteNf,
  notePc,
  parseMemoRecord,
  stakeNf,
} from "../crypto/notes";

export const EXPECTED_NOTE_FORMAT = 3;
export const EXPECTED_NOTE_FIELDS = [
  "position",
  "height",
  "cm",
  "ciphertext",
  "amount",
  "owner_pk",
  "rho",
  "rcm",
  "cv",
  "out_ciphertext",
] as const;

export interface OwnedPoolNote {
  position: number;
  height: number;
  denom: string;
  assetIdHex: string;
  value: string; // decimal u64
  rhoHex: string;
  rcmHex: string;
  cmHex: string;
  nfHex: string;
  memoText: string;
  spent: boolean;
}

export interface OwnedStakeNote {
  position: number;
  height: number;
  assetIdHex: string;
  denom: string;
  amount: string;
  rhoHex: string;
  rcmHex: string;
  cmHex: string;
  nfHex: string;
  moveKeyHex: string;
  moveTime: string;
  exposed: string;
  spent: boolean;
}

export interface OutgoingNoteRecord {
  position: number;
  height: number;
  denom: string;
  assetIdHex: string;
  value: string;
  recipientEkPubHex: string;
  eskHex: string;
  cmHex: string;
  memoText: string;
}

export interface ActivityItem {
  id: string;
  kind: "send" | "receive" | "swap" | "shield" | "unshield" | "claim" | "stake" | "vote" | "contract";
  summary: string;
  amountText: string;
  txHash?: string;
  paymentDisclosure?: string;
  height?: number;
  timestamp: number;
  status: "confirmed" | "pending" | "failed";
}

export interface SyncedWalletState {
  genesis: string;
  noteCursor: number;
  nfCursor: number;
  idCursor: number;
  idZeroCursor: number;
  stakeNoteCursor: number;
  stakeNfCursor: number;
  verifiedHeight: number;
  lastSyncedAt: number;
  noteTreeLeaves: string[];
  identityTreeLeaves: string[];
  /** Parallel unix timestamps (seconds) from `/identity` 5th element (`time`), 0 if absent. */
  identityLeafTimes?: number[];
  stakeTreeLeaves: string[];
  notes: OwnedPoolNote[];
  outgoingNotes?: OutgoingNoteRecord[];
  stakeNotes: OwnedStakeNote[];
  spentNullifiers: string[];
  spentStakeNullifiers: string[];
  /** Identity registration status */
  identityIndex: number | null;
  identityGeneration: number;
  identityRegistered: boolean;
  identityCountry: string;
  identityDscKeyHex: string | null;
  identityActivatedAt?: number;
  identityPredecessorAt?: number;
  handle: string;
  /** Latest public balances (denom -> micro string) */
  publicBalances: Record<string, string>;
  /** Local activity log */
  activity: ActivityItem[];
}

export function emptySyncedState(): SyncedWalletState {
  return {
    genesis: "",
    noteCursor: 0,
    nfCursor: 0,
    idCursor: 0,
    idZeroCursor: 0,
    stakeNoteCursor: 0,
    stakeNfCursor: 0,
    verifiedHeight: 0,
    lastSyncedAt: 0,
    noteTreeLeaves: [],
    identityTreeLeaves: [],
    identityLeafTimes: [],
    stakeTreeLeaves: [],
    notes: [],
    outgoingNotes: [],
    stakeNotes: [],
    spentNullifiers: [],
    spentStakeNullifiers: [],
    identityIndex: null,
    identityGeneration: 0,
    identityRegistered: false,
    identityCountry: "",
    identityDscKeyHex: null,
    identityActivatedAt: 0,
    identityPredecessorAt: 0,
    handle: "",
    publicBalances: {},
    activity: [],
  };
}

async function fetchJson<T>(url: string): Promise<T> {
  const res = await fetch(url, { redirect: "error" });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new Error(`HTTP ${res.status} for ${url}: ${body.slice(0, 160)}`);
  }
  return (await res.json()) as T;
}

function parsePublicAmount(raw: string): { amount: bigint; denom: string } | null {
  const m = /^(\d+)([a-zA-Z][a-zA-Z0-9/:._-]{2,127})$/.exec(raw);
  if (!m || m[2].startsWith("asset/")) return null;
  return { amount: BigInt(m[1]), denom: m[2] };
}

export interface ShieldedAssetsResponse {
  assets?: Array<{ denom?: string }>;
}

export interface DexPoolsResponse {
  pool?: Array<{
    pool_id?: string | number;
    id?: string | number;
    reserve_token?: { denom?: string };
    token_denom?: string;
  }>;
}

export function mergeKnownDenomsFromResponses(
  assetsResp?: ShieldedAssetsResponse | null,
  poolsResp?: DexPoolsResponse | null,
): Map<string, string> {
  const map = new Map<string, string>();
  const register = (denom?: string) => {
    if (denom && typeof denom === "string") {
      map.set(frToHex(assetId(denom)), denom);
    }
  };
  register(UERTH);
  register(UANML);

  for (const a of assetsResp?.assets ?? []) {
    register(a.denom);
  }
  for (const p of poolsResp?.pool ?? []) {
    const id = p.pool_id ?? p.id;
    register(p.reserve_token?.denom ?? p.token_denom);
    if (id !== undefined && id !== null && String(id) !== "") {
      register(`dexlp/${id}`);
    }
  }
  return map;
}

export async function fetchKnownDenoms(lcdUrl: string): Promise<Map<string, string>> {
  const [assetsRes, poolsRes] = await Promise.allSettled([
    fetchJson<ShieldedAssetsResponse>(`${lcdUrl}/earth/shielded/v1/assets?pagination.limit=200`),
    fetchJson<DexPoolsResponse>(`${lcdUrl}/earth/dex/v1/pool?pagination.limit=200`),
  ]);
  return mergeKnownDenomsFromResponses(
    assetsRes.status === "fulfilled" ? assetsRes.value : null,
    poolsRes.status === "fulfilled" ? poolsRes.value : null,
  );
}

export async function fetchPublicBalances(
  lcdUrl: string,
  address: string,
): Promise<Record<string, string>> {
  const data = await fetchJson<{ balances?: Array<{ denom: string; amount: string }> }>(
    `${lcdUrl}/cosmos/bank/v1beta1/balances/${address}?pagination.limit=100`,
  );
  const out: Record<string, string> = {};
  for (const c of data.balances ?? []) {
    out[c.denom] = c.amount;
  }
  return out;
}

export async function fetchLatestBlock(lcdUrl: string): Promise<{ height: number; timeUnix: number }> {
  const data = await fetchJson<{
    block?: { header?: { height?: string; time?: string } };
  }>(`${lcdUrl}/cosmos/base/tendermint/v1beta1/blocks/latest`);
  const h = Number(data.block?.header?.height ?? "0");
  const t = data.block?.header?.time ? Math.floor(Date.parse(data.block.header.time) / 1000) : 0;
  return { height: h, timeUnix: t };
}

export async function verifyNoteRootOnChain(lcdUrl: string, rootHex: string): Promise<boolean> {
  try {
    const data = await fetchJson<{ valid?: boolean }>(
      `${lcdUrl}/earth/shielded/v1/roots/${rootHex}`,
    );
    return data.valid === true;
  } catch {
    return false;
  }
}

export function computeShieldedBalances(notes: readonly OwnedPoolNote[]): Record<string, string> {
  const totals = new Map<string, bigint>();
  for (const n of notes) {
    if (n.spent) continue;
    const v = BigInt(n.value);
    if (v <= 0n) continue;
    totals.set(n.denom, (totals.get(n.denom) ?? 0n) + v);
  }
  const out: Record<string, string> = {};
  for (const [denom, val] of totals) out[denom] = val.toString();
  return out;
}

export interface MatchedIdentityLeaf {
  index: number;
  country: bigint;
  activatedAt: number;
  predecessorAt: number;
}

/**
 * Matches a live identity leaf in `idTree` against the chain's 6-input `IdentityLeaf`:
 * `H(TAG_LEAF, H(TAG_ID, id_secret), dsc_key, country, activated_at, predecessor_at)`.
 * Checks newest leaves first and tries both `predecessor_at = 0` (fresh passport) and
 * `predecessor_at = activated_at` (switch / re-entry).
 */
export function matchIdentityLeaf(params: {
  idTree: PoseidonMerkleTree;
  leafTimes: readonly number[];
  idSecret: bigint;
  dscKey: bigint;
  countryHint: string;
}): MatchedIdentityLeaf | null {
  const idc = identityCommitment(params.idSecret);
  const hinted = countryField(params.countryHint);
  const candidateCountries = hinted !== 0n ? [hinted, 0n] : [0n];

  for (let i = params.idTree.size - 1; i >= 0; i--) {
    const leaf = params.idTree.getLeaf(i);
    if (leaf === 0n) continue;
    const t = params.leafTimes[i] ?? 0;
    const candidatePreds = t > 0 ? [0, t] : [0];
    for (const c of candidateCountries) {
      for (const pred of candidatePreds) {
        if (identityLeaf(idc, params.dscKey, c, t, pred) === leaf) {
          return { index: i, country: c, activatedAt: t, predecessorAt: pred };
        }
      }
    }
  }
  return null;
}

interface PrivacyStatus {
  chain_id: string | null;
  genesis: string | null;
  base: string | null;
  halted: string | null;
}

interface NotesPage {
  format: number;
  fields: string[];
  notes: unknown[][];
  next_pos: number;
  complete: boolean;
  synced_height: number;
}

interface NullifiersPage {
  blocks: [number, string[]][];
  next_height: number;
  complete: boolean;
  synced_height: number;
}

interface IdentityPage {
  leaves: [number, number, string, number | null, number?][];
  size: number;
  next_index: number;
  complete: boolean;
  synced_height: number;
}

interface IdentityZeroedPage {
  blocks: [number, number[]][];
  next_height: number;
  complete: boolean;
  synced_height: number;
}

interface StakeNotesPage {
  format?: number;
  notes: [number, number, string, string][];
  next_pos: number;
  complete: boolean;
  synced_height: number;
}

export async function syncWalletWithIndexer(params: {
  keys: EarthWalletKeys;
  network: NetworkSettings;
  prevState: SyncedWalletState;
  onProgress?: (msg: string) => void;
}): Promise<SyncedWalletState> {
  const { keys, network, onProgress } = params;
  const state: SyncedWalletState = structuredClone(params.prevState);

  // 1. Refresh public balances & latest block in parallel
  const [publicBalances, latestBlock, knownDenoms] = await Promise.all([
    fetchPublicBalances(network.lcdUrl, keys.address).catch(() => state.publicBalances),
    fetchLatestBlock(network.lcdUrl),
    fetchKnownDenoms(network.lcdUrl),
  ]);
  state.publicBalances = publicBalances;

  // 2. Check privacy indexer status & validate base path (§17)
  onProgress?.("Checking privacy indexer…");
  const status = await fetchJson<PrivacyStatus>(`${network.apiUrl}/privacy/status`);
  if (status.halted) throw new Error(`Privacy indexer halted: ${status.halted}`);
  if (status.chain_id !== EARTH_CHAIN_ID || !status.genesis || !status.base) {
    throw new Error(`Unexpected indexer status for ${status.chain_id}`);
  }
  const expectedBase = `/privacy/${status.chain_id}/${status.genesis}`;
  if (status.base !== expectedBase || !/^[0-9a-f]{16}$/.test(status.genesis)) {
    throw new Error("Invalid indexer base path");
  }
  const baseUrl = `${network.apiUrl}${status.base}`;

  // Reset all shielded state on genesis switch
  if (state.genesis && state.genesis !== status.genesis) {
    Object.assign(state, emptySyncedState(), {
      publicBalances,
    });
  }
  state.genesis = status.genesis;

  const noteTree = PoseidonMerkleTree.fromSerializedLeaves(state.noteTreeLeaves);
  const spentSet = new Set(state.spentNullifiers);
  const ownedByPos = new Map(state.notes.map((n) => [n.position, n]));
  const outgoingByPos = new Map((state.outgoingNotes ?? []).map((n) => [n.position, n]));

  // 3. Sync pool notes (NOTE_FORMAT = 3, 10 fields, limit 1000)
  const LIMIT = 1000;
  let maxSyncedHeight = state.verifiedHeight;
  while (true) {
    const pageStart = state.noteCursor - (state.noteCursor % LIMIT);
    onProgress?.(`Syncing shielded notes (${state.noteCursor}…)`);
    const page = await fetchJson<NotesPage>(
      `${baseUrl}/notes?from_pos=${pageStart}&limit=${LIMIT}`,
    );
    if (page.format !== EXPECTED_NOTE_FORMAT) {
      throw new Error(
        `Unsupported notes stream format ${page.format} (expected ${EXPECTED_NOTE_FORMAT})`,
      );
    }
    const col = Object.fromEntries(page.fields.map((f, i) => [f, i]));
    for (const f of EXPECTED_NOTE_FIELDS) {
      if (col[f] === undefined) {
        throw new Error(`Notes stream missing required field "${f}"`);
      }
    }
    const newLeaves: bigint[] = [];

    for (const row of page.notes) {
      const pos = Number(row[col.position]);
      if (pos < state.noteCursor) continue;
      const height = Number(row[col.height]);
      const cmHex = String(row[col.cm]);
      const cm = frFromHexStrict(cmHex);
      newLeaves.push(cm);

      const ctB64 = row[col.ciphertext] as string | null;
      const amountStr = row[col.amount] as string | null;
      const openOwnerHex = row[col.owner_pk] as string | null;
      const openRhoHex = row[col.rho] as string | null;
      const openRcmHex = row[col.rcm] as string | null;
      const cvHex = row[col.cv] as string | null;
      const outCtB64 = row[col.out_ciphertext] as string | null;

      if (ctB64) {
        const ct = base64.decode(ctB64);
        if (amountStr) {
          // v2 blind note
          const parsed = parsePublicAmount(amountStr);
          if (parsed) {
            const dec = decryptV2BlindNote(ct, cm, parsed.denom, parsed.amount, keys.ek, keys.ownerPk);
            if (dec) {
              const nfHex = frToHex(noteNf(keys.nk, dec.rho, pos));
              ownedByPos.set(pos, {
                position: pos,
                height,
                denom: parsed.denom,
                assetIdHex: frToHex(assetId(parsed.denom)),
                value: parsed.amount.toString(),
                rhoHex: frToHex(dec.rho),
                rcmHex: frToHex(dec.rcm),
                cmHex,
                nfHex,
                memoText: dec.memoText,
                spent: spentSet.has(nfHex),
              });
            }
          }
        } else {
          // v1 bundle output note
          const dec = decryptV1Note(ct, cm, keys.ek, keys.ownerPk);
          if (dec) {
            if (dec.value === 0n) {
              // Check value-0 memo state records (§6)
              const rec = parseMemoRecord(dec.memoBytes, keys.nk, state.identityGeneration + 8);
              if (rec?.type === "registration") {
                state.identityGeneration = Math.max(state.identityGeneration, rec.generation);
                state.identityCountry = rec.country;
                state.identityDscKeyHex = frToHex(rec.dscKey);
              } else if (rec?.type === "handle") {
                state.handle = rec.kind === 1 ? rec.handle : "";
              }
            } else {
              const aHex = frToHex(dec.assetId);
              const denom = knownDenoms.get(aHex) ?? `asset/${aHex.slice(0, 10)}`;
              const nfHex = frToHex(noteNf(keys.nk, dec.rho, pos));
              ownedByPos.set(pos, {
                position: pos,
                height,
                denom,
                assetIdHex: aHex,
                value: dec.value.toString(),
                rhoHex: frToHex(dec.rho),
                rcmHex: frToHex(dec.rcm),
                cmHex,
                nfHex,
                memoText: dec.memoText,
                spent: spentSet.has(nfHex),
              });
            }
          } else if (cvHex && outCtB64 && ct.length === 217) {
            // Outgoing note recovery via OVK + Action.out_ciphertext ("earth.out.v1")
            const openedOut = decryptOutCiphertext({
              ovk: keys.ovk,
              outCiphertext: base64.decode(outCtB64),
              cm,
              cv: hexToBytes(cvHex),
              epk: ct.subarray(0, 32),
            });
            if (openedOut) {
              const sent = decryptV1NoteWithEsk(ct, cm, openedOut.recipientEkPub, openedOut.esk);
              if (sent && sent.value > 0n) {
                const aHex = frToHex(sent.assetId);
                const denom = knownDenoms.get(aHex) ?? `asset/${aHex.slice(0, 10)}`;
                outgoingByPos.set(pos, {
                  position: pos,
                  height,
                  denom,
                  assetIdHex: aHex,
                  value: sent.value.toString(),
                  recipientEkPubHex: bytesToHex(openedOut.recipientEkPub),
                  eskHex: bytesToHex(openedOut.esk),
                  cmHex,
                  memoText: sent.memoText,
                });
              }
            }
          }
        }
      } else if (amountStr && openOwnerHex && openRhoHex && openRcmHex) {
        // Open referral note (§5)
        const ownerPk = frFromHexStrict(openOwnerHex);
        if (ownerPk === keys.ownerPk) {
          const parsed = parsePublicAmount(amountStr);
          if (parsed) {
            const rho = frFromHexStrict(openRhoHex);
            const rcm = frFromHexStrict(openRcmHex);
            if (noteCm(assetId(parsed.denom), parsed.amount, notePc(ownerPk, rho, rcm)) === cm) {
              const nfHex = frToHex(noteNf(keys.nk, rho, pos));
              ownedByPos.set(pos, {
                position: pos,
                height,
                denom: parsed.denom,
                assetIdHex: frToHex(assetId(parsed.denom)),
                value: parsed.amount.toString(),
                rhoHex: openRhoHex,
                rcmHex: openRcmHex,
                cmHex,
                nfHex,
                memoText: "Referral",
                spent: spentSet.has(nfHex),
              });
            }
          }
        }
      }
    }

    if (newLeaves.length > 0) {
      noteTree.appendLeaves(newLeaves);
      state.noteCursor += newLeaves.length;
    }
    maxSyncedHeight = Math.max(maxSyncedHeight, page.synced_height || 0);
    if (!page.complete || page.notes.length < LIMIT) break;
  }

  // 4. Sync pool nullifiers
  while (true) {
    const page = await fetchJson<NullifiersPage>(
      `${baseUrl}/nullifiers?from_height=${state.nfCursor}&limit=${LIMIT}`,
    );
    for (const [, nfs] of page.blocks) {
      for (const nf of nfs) spentSet.add(nf.toLowerCase());
    }
    state.nfCursor = Math.max(state.nfCursor, page.next_height);
    maxSyncedHeight = Math.max(maxSyncedHeight, page.synced_height || 0);
    if (!page.complete) break;
  }

  // Mark spent notes & self-heal previously cached `asset/<hex>` denoms
  const finalNotes = Array.from(ownedByPos.values())
    .sort((a, b) => a.position - b.position)
    .map((n) => ({
      ...n,
      denom: knownDenoms.get(n.assetIdHex) ?? n.denom,
      spent: spentSet.has(n.nfHex.toLowerCase()),
    }));

  // 5. Sync identity tree leaves & check if our registration leaf is live
  // Migrate legacy sync states that did not persist per-leaf activation timestamps
  if (
    state.idCursor > 0 &&
    (!Array.isArray(state.identityLeafTimes) || state.identityLeafTimes.length < state.idCursor)
  ) {
    state.idCursor = 0;
    state.idZeroCursor = 0;
    state.identityTreeLeaves = [];
    state.identityLeafTimes = [];
  }
  const idTree = PoseidonMerkleTree.fromSerializedLeaves(state.identityTreeLeaves);
  const idLeafTimes: number[] = Array.isArray(state.identityLeafTimes)
    ? [...state.identityLeafTimes]
    : [];

  while (true) {
    const pageStart = state.idCursor - (state.idCursor % LIMIT);
    const page = await fetchJson<IdentityPage>(
      `${baseUrl}/identity?from_index=${pageStart}&limit=${LIMIT}`,
    );
    const newLeaves: bigint[] = [];
    const newTimes: number[] = [];
    for (const [idx, , leafHex, zeroedHeight, leafTime] of page.leaves) {
      if (idx < state.idCursor) continue;
      const leaf = zeroedHeight ? 0n : frFromHexStrict(leafHex);
      newLeaves.push(leaf);
      const t =
        typeof leafTime === "number" && Number.isFinite(leafTime) && leafTime > 0
          ? Math.trunc(leafTime)
          : 0;
      newTimes.push(t);
    }
    if (newLeaves.length > 0) {
      idTree.appendLeaves(newLeaves);
      idLeafTimes.push(...newTimes);
      state.idCursor += newLeaves.length;
    }
    if (page.leaves.length < LIMIT || state.idCursor >= page.size) break;
  }

  while (true) {
    const page = await fetchJson<IdentityZeroedPage>(
      `${baseUrl}/identity/zeroed?from_height=${state.idZeroCursor}&limit=${LIMIT}`,
    );
    for (const [, indices] of page.blocks) {
      for (const idx of indices) {
        if (idx >= 0 && idx < idTree.size) {
          idTree.setLeaf(idx, 0n);
        }
      }
    }
    state.idZeroCursor = Math.max(state.idZeroCursor, page.next_height);
    if (!page.complete) break;
  }

  // Re-check if our registration record matches a live leaf in idTree
  if (state.identityDscKeyHex) {
    const dscKey = frFromHexStrict(state.identityDscKeyHex);
    const idSec = deriveIdSecretGeneration(keys.idChildKey, state.identityGeneration);
    const match = matchIdentityLeaf({
      idTree,
      leafTimes: idLeafTimes,
      idSecret: idSec,
      dscKey,
      countryHint: state.identityCountry,
    });
    if (match) {
      state.identityIndex = match.index;
      state.identityRegistered = true;
      state.identityActivatedAt = match.activatedAt;
      state.identityPredecessorAt = match.predecessorAt;
      if (match.country === 0n) {
        state.identityCountry = "";
      }
    } else {
      state.identityIndex = null;
      state.identityRegistered = false;
      state.identityActivatedAt = 0;
      state.identityPredecessorAt = 0;
    }
  }

  // 6. Sync stake notes + nullifiers
  const stakeTree = PoseidonMerkleTree.fromSerializedLeaves(state.stakeTreeLeaves);
  const spentStakeSet = new Set(state.spentStakeNullifiers);
  const ownedStakeByPos = new Map(state.stakeNotes.map((n) => [n.position, n]));

  try {
    while (true) {
      const pageStart = state.stakeNoteCursor - (state.stakeNoteCursor % LIMIT);
      const page = await fetchJson<StakeNotesPage>(
        `${baseUrl}/stake/notes?from_pos=${pageStart}&limit=${LIMIT}`,
      );
      if (page.format !== undefined && page.format !== 2) {
        throw new Error(`Unsupported stake notes stream format ${page.format} (expected 2)`);
      }
      const newLeaves: bigint[] = [];
      for (const [pos, height, cmHex, ctB64] of page.notes) {
        if (pos < state.stakeNoteCursor) continue;
        const cm = frFromHexStrict(cmHex);
        newLeaves.push(cm);
        if (ctB64) {
          const dec = decryptStakeNoteV2(base64.decode(ctB64), cm, keys.ek, keys.ownerPk);
          if (dec) {
            const nfHex = frToHex(stakeNf(keys.nk, dec.rho, pos));
            const aHex = frToHex(dec.assetId);
            ownedStakeByPos.set(pos, {
              position: pos,
              height,
              assetIdHex: aHex,
              denom: knownDenoms.get(aHex) ?? `derth/${aHex.slice(0, 10)}`,
              amount: dec.amount.toString(),
              rhoHex: frToHex(dec.rho),
              rcmHex: frToHex(dec.rcm),
              cmHex,
              nfHex,
              moveKeyHex: frToHex(dec.moveKey),
              moveTime: dec.moveTime.toString(),
              exposed: dec.exposed.toString(),
              spent: spentStakeSet.has(nfHex),
            });
          }
        }
      }
      if (newLeaves.length > 0) {
        stakeTree.appendLeaves(newLeaves);
        state.stakeNoteCursor += newLeaves.length;
      }
      if (!page.complete || page.notes.length < LIMIT) break;
    }

    while (true) {
      const page = await fetchJson<NullifiersPage>(
        `${baseUrl}/stake/nullifiers?from_height=${state.stakeNfCursor}&limit=${LIMIT}`,
      );
      for (const [, nfs] of page.blocks) {
        for (const nf of nfs) spentStakeSet.add(nf.toLowerCase());
      }
      state.stakeNfCursor = Math.max(state.stakeNfCursor, page.next_height);
      if (!page.complete) break;
    }
  } catch {
    // Stake sync is optional on chains with empty stake stream
  }

  // 7. Verify note root against chain LCD
  if (noteTree.size > 0) {
    const rootHex = frToHex(noteTree.root());
    const ok = await verifyNoteRootOnChain(network.lcdUrl, rootHex);
    if (!ok) {
      console.warn("Local note root did not verify against LCD:", rootHex);
    }
  }

  state.noteTreeLeaves = noteTree.serializeLeaves();
  state.identityTreeLeaves = idTree.serializeLeaves();
  state.identityLeafTimes = idLeafTimes;
  state.stakeTreeLeaves = stakeTree.serializeLeaves();
  state.notes = finalNotes;
  state.outgoingNotes = Array.from(outgoingByPos.values())
    .sort((a, b) => a.position - b.position)
    .map((n) => ({
      ...n,
      denom: knownDenoms.get(n.assetIdHex) ?? n.denom,
    }));
  state.stakeNotes = Array.from(ownedStakeByPos.values()).map((n) => ({
    ...n,
    spent: spentStakeSet.has(n.nfHex.toLowerCase()),
  }));
  state.spentNullifiers = Array.from(spentSet);
  state.spentStakeNullifiers = Array.from(spentStakeSet);
  state.verifiedHeight = Math.max(maxSyncedHeight, latestBlock.height);
  state.lastSyncedAt = Date.now();
  return state;
}
