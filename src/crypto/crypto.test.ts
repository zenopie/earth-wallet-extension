// Golden vector tests directly from PRIVACY_FORMATS.md §§1–6 and §10.
import { describe, expect, it } from "vitest";
import { bytesToHex, frFromHexStrict, frToHex, hexToBytes } from "./fr";
import { poseidon2Hash } from "./poseidon2";
import {
  bindingKey,
  grumpkinR,
  pointMul,
  signBinding,
  valueCommit,
  verifyBinding,
} from "./grumpkin";
import {
  decodeShieldedAddress,
  deriveIdSecretGeneration,
  deriveKeysFromMnemonic,
} from "./keys";
import {
  assetId,
  decryptStakeNoteV2,
  decryptV1Note,
  decryptV2BlindNote,
  encryptStakeNoteV2,
  encryptV1Note,
  encryptV2BlindNote,
  noteCm,
  notePc,
  parseMemoRecord,
  stakeCm,
  stakeLabel,
  stakeSpc,
} from "./notes";
import { PoseidonMerkleTree } from "./merkle";
import { x25519 } from "@noble/curves/ed25519";

const ABANDON_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("Earth Network Cryptography Golden Vectors", () => {
  it("matches AssetID('uerth') golden vector (§1)", () => {
    expect(frToHex(assetId("uerth"))).toBe(
      "0ad44a14c7205c61e39db2c64b79005ffb14a2a927977e8cda2208be2e3fe54c",
    );
  });

  it("matches key derivation, identity generations, and shielded address goldens (§2, §3)", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    expect(frToHex(keys.idSecret)).toBe(
      "059b96926ae7a563f2ddeb6fe425a6ccdd1c267f1d06d92457f1b6dba741fcba",
    );
    expect(frToHex(keys.nk)).toBe(
      "0a67906d75dbdf06237678494da622b51aab4bcefea0134f5ead80d7c9440b81",
    );
    expect(bytesToHex(keys.ekPub)).toBe(
      "c6327c6004804dce1fd6a876c9c983204cb251507a5da8ae845e52cde8585773",
    );
    expect(frToHex(deriveIdSecretGeneration(keys.idChildKey, 1))).toBe(
      "1578439fcb7abad1387e5fe1f7a46ad6ed3300186b8f4e0c783ec7a39fc7de87",
    );
    expect(frToHex(deriveIdSecretGeneration(keys.idChildKey, 2))).toBe(
      "11b2df44a02f56ef93dbe19933e65939c426c7a58ef8d021c14809b2cce04164",
    );
    expect(frToHex(deriveIdSecretGeneration(keys.idChildKey, 3))).toBe(
      "0aa6bcc31d78717aab7c87ba4b8d88f785842444a48cc229ef673233400bd084",
    );
    expect(keys.shieldedAddress).toBe(
      "erthz1qyh7prm54w0lu9ymzm3dtpm3r3juewetjuu8675hw0gpu5hywx4ll33j03sqfqzdec0ad2rke8ycxgzvkfg4q7ja4zhgghjjeh59s4mn9gwhg2",
    );
    const decoded = decodeShieldedAddress(keys.shieldedAddress);
    expect(decoded.ownerPk).toBe(keys.ownerPk);
    expect(bytesToHex(decoded.ekPub)).toBe(bytesToHex(keys.ekPub));
    expect(keys.address.startsWith("earth1")).toBe(true);
  });

  it("matches v1 note encryption & decryption golden (§5)", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const esk = new Uint8Array(32);
    for (let i = 0; i < 32; i++) esk[i] = i + 1;
    const rho = poseidon2Hash([7n]);
    const rcm = poseidon2Hash([8n]);
    const asset = assetId("uanml");
    const value = 1_000_000n;
    const cm = noteCm(asset, value, notePc(keys.ownerPk, rho, rcm));
    expect(frToHex(cm)).toBe(
      "05e80ddba92b607efc03967707d42b7cbc814f5767040a9066902fb53b3ff5a3",
    );

    const ct = encryptV1Note({
      ekPub: keys.ekPub,
      assetId: asset,
      value,
      rho,
      rcm,
      cm,
      memo: "memo",
      esk,
    });
    const expectedHex =
      "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c27a4ccf6eb32e22c660248ac5cfc37d11c" +
      "e870fdb324e97e1e94176876b187056319e704577b33ba5fa53a834ac83f419c51cbea350859acf194fd7c69dc74074d50" +
      "3714b4783349656cd5427e678cfec273deb29a786db6ca40b1b95cf5a5356bab620aa7657442f8d130c415aa7c9bfdbc70" +
      "094c927ecc8448cd159c76fb0d937b4af129915b6eee36c1066dfd4e66ccbd1fa244c0ce319a0cc12095a58d894477a819" +
      "4318471c9d1365d3eb99e330944de6893064b50614";
    expect(bytesToHex(ct)).toBe(expectedHex);

    const opened = decryptV1Note(ct, cm, keys.ek, keys.ownerPk);
    expect(opened).not.toBeNull();
    expect(opened!.value).toBe(value);
    expect(opened!.memoText).toBe("memo");
  });

  it("matches v2 blind note encryption & decryption golden (§5)", () => {
    const ek = new Uint8Array(32);
    const esk = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      ek[i] = i + 1;
      esk[i] = 0x40 + i;
    }
    const ekPub = x25519.getPublicKey(ek);
    const ct = encryptV2BlindNote({
      ekPub,
      rho: 11n,
      rcm: 13n,
      memo: "golden memo",
      esk,
    });
    const expectedHex =
      "79a631eede1bf9c98f12032cdeadd0e7a079398fc786b88cc846ec89af85a51a8b8d4fe44e9fcb771cba93975cb4507ff1d20e44" +
      "6a6a4cd8336f9a50186a7de58a5b4570c62bfd9cd347f5921103700103da6af3ce492bbd1f936a4310b3b01a1d583847125f76" +
      "32547dfb2ea23c438f21cd4a419f9ef66d92660af42686e93c890bc37f68cf282f46ca2550ab2df0ce7191a11e7721ce736e0d" +
      "1bdd62af8be221017ee455ab79e7b2ea0e756a86c39910";
    expect(bytesToHex(ct)).toBe(expectedHex);

    const ownerPk = poseidon2Hash([frFromHexStrict("0000000000000000000000000000000000000000000000000000000000000007")]);
    const cm = noteCm(assetId("uerth"), 500_000n, notePc(ownerPk, 11n, 13n));
    const opened = decryptV2BlindNote(ct, cm, "uerth", 500_000n, ek, ownerPk);
    expect(opened).not.toBeNull();
    expect(opened!.memoText).toBe("golden memo");
  });

  it("round-trips stake v2 note encryption and registration memo record golden (§5, §6)", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const asset = assetId("derth/earthvaloper1test");
    const spc = stakeSpc(keys.ownerPk, 11n, 13n);
    const label = stakeLabel(0x4d4bn, 1000n, 200n);
    const cm = stakeCm(asset, 1_800_000n, spc, label);
    const ct = encryptStakeNoteV2({
      ekPub: keys.ekPub,
      assetId: asset,
      amount: 1_800_000n,
      rho: 11n,
      rcm: 13n,
      cm,
      moveKey: 0x4d4bn,
      moveTime: 1000n,
      exposed: 200n,
    });
    const opened = decryptStakeNoteV2(ct, cm, keys.ek, keys.ownerPk);
    expect(opened).not.toBeNull();
    expect(opened!.amount).toBe(1_800_000n);
    expect(opened!.exposed).toBe(200n);

    // Registration record golden (§6)
    const regMemo = hexToBytes(
      "4552024652000000006ab13b8000000000000000000000000000000000000000000000000000000000000000" +
        "4d1d3756b83dfd918fa510770bc257079b000000",
    );
    const parsed = parseMemoRecord(regMemo, keys.nk);
    expect(parsed).toEqual({
      type: "registration",
      generation: 0,
      country: "FR",
      builtAt: 1790000000,
      dscKey: 77n,
    });
  });

  it("verifies Grumpkin value commitment & binding signature + Merkle tree", () => {
    const erth = assetId("uerth");
    const cv1 = valueCommit(erth, 100n, erth, 60n, 12345n);
    const cv2 = valueCommit(erth, 0n, erth, 30n, 67890n);
    // Balance = 100 - 60 - 30 = 10 uerth
    const bsk = bindingKey([12345n, 67890n]);
    const bvk = pointMul(grumpkinR(), bsk);
    const sighash = poseidon2Hash([999n]);
    const sig = signBinding(bsk, sighash, new Uint8Array(32).fill(7));
    expect(sig.length).toBe(96);
    expect(verifyBinding(bvk, sighash, sig)).toBe(true);
    expect(cv1.x).not.toBe(0n);
    expect(cv2.x).not.toBe(0n);

    const tree = new PoseidonMerkleTree();
    tree.appendLeaves([11n, 22n, 33n]);
    const { siblings, indices } = tree.path(1);
    let cur = 22n;
    for (let i = 0; i < 32; i++) {
      cur = indices[i] === 0 ? poseidon2Hash([cur, siblings[i]]) : poseidon2Hash([siblings[i], cur]);
    }
    expect(cur).toBe(tree.root());
  });
});
