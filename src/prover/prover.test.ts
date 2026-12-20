import { readFileSync } from "fs";
import { resolve } from "path";
import { describe, expect, it } from "vitest";
import type { CompiledCircuit } from "@noir-lang/noir_js";
import { frToHex, randomFr } from "../crypto/fr";
import { valueCommit } from "../crypto/grumpkin";
import { deriveKeysFromMnemonic } from "../crypto/keys";
import { PoseidonMerkleTree } from "../crypto/merkle";
import { assetId, noteCm, noteNf, notePc } from "../crypto/notes";
import { EXPECTED_PROOF_BYTES, EarthLocalProver } from "./localProver";

const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("Local UltraHonk Prover (bb.js v5.0.0 + noir_js beta.22)", () => {
  it("proves and verifies a real Earth action circuit with exact 14,656-byte proof", async () => {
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
      const sighash = 42n;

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
        sighash: hex(sighash),
      });

      expect(res.proof.length).toBe(EXPECTED_PROOF_BYTES);
      expect(res.publicInputs.length).toBe(6);
      const ok = await prover.verify("action", res.proof, res.publicInputs);
      expect(ok).toBe(true);
    } finally {
      await prover.destroy();
    }
  }, 60_000);
});
