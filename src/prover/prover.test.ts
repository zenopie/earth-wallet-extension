import { readFileSync } from "fs";
import { resolve } from "path";
import { describe, expect, it } from "vitest";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import { frToHex, randomBytes, randomFr } from "../crypto/fr";
import {
  randomizeAK,
  randomizeASK,
  signSpendAuth,
  valueCommit,
  verifySpendAuth,
} from "../crypto/grumpkin";
import { deriveKeysFromMnemonic } from "../crypto/keys";
import { PoseidonMerkleTree } from "../crypto/merkle";
import {
  assetId,
  countryField,
  identityCommitment,
  identityLeaf,
  noteCm,
  noteNf,
  notePc,
  scopeField,
  scopeNullifier,
} from "../crypto/notes";
import { EXPECTED_PROOF_BYTES, EarthLocalProver } from "./localProver";

const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("Local UltraHonk Prover (earth-3, bb.js v5.0.0 + noir_js beta.22)", () => {
  it("proves and verifies a real earth-3 action circuit with rk, spend-auth sig, and 14,656-byte proof", async () => {
    const prover = new EarthLocalProver(async (kind) => {
      const p = resolve(__dirname, `../../public/circuits/${kind}.json`);
      return JSON.parse(readFileSync(p, "utf8")) as CompiledCircuit;
    });

    try {
      const keys = deriveKeysFromMnemonic(ABANDON);
      const erth = assetId("uerth");
      const sRho = randomFr();
      const sRcm = randomFr();
      const oRho = randomFr();
      const oRcm = randomFr();
      const rcv = randomFr();
      const alpha = randomFr();
      const sighash = 42n;

      const rk = randomizeAK(keys.ak, alpha);
      const rsk = randomizeASK(keys.ask, alpha);
      const spendAuthSig = signSpendAuth(rsk, sighash, randomBytes(32));
      expect(verifySpendAuth(rk, sighash, spendAuthSig)).toBe(true);

      const sPc = notePc(keys.ownerPk, sRho, sRcm);
      const sCm = noteCm(erth, 1_000_000n, sPc);
      const tree = new PoseidonMerkleTree();
      tree.appendLeaves([sCm]);
      const anchor = tree.root();
      const { siblings } = tree.path(0);

      const nf = noteNf(keys.nk, sRho, 0);
      const oPc = notePc(keys.ownerPk, oRho, oRcm);
      const cmOut = noteCm(erth, 900_000n, oPc);
      const cv = valueCommit(erth, 1_000_000n, erth, 900_000n, rcv);

      const hex = (x: bigint) => "0x" + frToHex(x);
      const res = await prover.prove("action", {
        ak_x: hex(keys.ak.x),
        ak_y: hex(keys.ak.y),
        alpha: hex(alpha),
        nk: hex(keys.nk),
        s_asset: hex(erth),
        s_value: "1000000",
        s_rho: hex(sRho),
        s_rcm: hex(sRcm),
        s_pos: 0,
        s_path: siblings.map(hex),
        o_asset: hex(erth),
        o_value: "900000",
        o_pc: hex(oPc),
        rcv: hex(rcv),
        anchor: hex(anchor),
        nf: hex(nf),
        cm_out: hex(cmOut),
        cv_x: hex(cv.x),
        cv_y: hex(cv.y),
        rk_x: hex(rk.x),
        rk_y: hex(rk.y),
        sighash: hex(sighash),
      });

      expect(res.proof.length).toBe(EXPECTED_PROOF_BYTES);
      expect(res.publicInputs.length).toBe(8);
      const ok = await prover.verify("action", res.proof, res.publicInputs);
      expect(ok).toBe(true);
    } finally {
      await prover.destroy();
    }
  }, 60_000);

  it("proves and verifies a real membership circuit using 6-input IdentityLeaf with non-zero activated_at & predecessor_at", async () => {
    const prover = new EarthLocalProver(async (kind) => {
      const p = resolve(__dirname, `../../public/circuits/${kind}.json`);
      return JSON.parse(readFileSync(p, "utf8")) as CompiledCircuit;
    });

    try {
      const keys = deriveKeysFromMnemonic(ABANDON);
      const idSec = keys.idSecret;
      const idc = identityCommitment(idSec);
      const dscKey = 123456789n;
      const country = countryField("US");
      const activatedAt = 1_798_156_800n;
      const predecessorAt = 1_798_000_000n;
      const leaf = identityLeaf(idc, dscKey, country, activatedAt, predecessorAt);

      const tree = new PoseidonMerkleTree();
      tree.appendLeaves([leaf]);
      const root = tree.root();
      const { siblings } = tree.path(0);

      const scope = scopeField("app", 1n, 2n);
      const nf = scopeNullifier(idSec, scope);
      const signal = 9999n;
      const noBound = (1n << 63n) - 1n;

      const hex = (x: bigint) => "0x" + frToHex(x);
      const res = await prover.prove("membership", {
        id_secret: hex(idSec),
        dsc_key: hex(dscKey),
        country: hex(country),
        activated_at: "0x" + activatedAt.toString(16),
        predecessor_at: "0x" + predecessorAt.toString(16),
        leaf_index: 0,
        siblings: siblings.map(hex),
        root: hex(root),
        scope: hex(scope),
        nullifier: hex(nf),
        signal: hex(signal),
        excluded_dsc: hex(0n),
        excluded_country: hex(0n),
        max_activation: "0x" + noBound.toString(16),
        max_predecessor: "0x" + (activatedAt - 100n).toString(16),
      });

      expect(res.proof.length).toBe(EXPECTED_PROOF_BYTES);
      expect(res.publicInputs.length).toBe(8);
      const ok = await prover.verify("membership", res.proof, res.publicInputs);
      expect(ok).toBe(true);
    } finally {
      await prover.destroy();
    }
  }, 60_000);
});
