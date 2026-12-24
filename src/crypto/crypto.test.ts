// Canonical earth-3 Cryptography & Orchard-grade Viewing Key tests.
import { describe, expect, it } from "vitest";
import { bytesToHex, frFromHexStrict, frToBytes, frToHex, hexToBytes } from "./fr";
import { poseidon2Hash } from "./poseidon2";
import {
  GRUMPKIN_INFINITY,
  GRUMPKIN_N,
  TAG_SPEND_G,
  bindingKey,
  grumpkinGSpend,
  grumpkinR,
  hashToPoint,
  isOnCurve,
  pointMul,
  pointToBytes,
  randomizeAK,
  randomizeASK,
  signBinding,
  signSpendAuth,
  spendAuthKey,
  valueCommit,
  verifyBinding,
  verifySpendAuth,
} from "./grumpkin";
import {
  TAG_OWNER,
  decodeFullViewingKey,
  decodeIncomingViewingKey,
  decodeOutgoingViewingKey,
  decodePaymentDisclosure,
  decodeShieldedAddress,
  deriveIdSecretGeneration,
  deriveKeysFromMnemonic,
  encodeFullViewingKey,
  encodePaymentDisclosure,
  encodeShieldedAddress,
  ownerPkFromAkNk,
} from "./keys";
import {
  OUT_CIPHERTEXT_BYTES,
  assetId,
  countryField,
  decryptOutCiphertext,
  decryptStakeNoteV2,
  decryptV1Note,
  decryptV1NoteWithEsk,
  decryptV2BlindNote,
  dummyOutCiphertext,
  encryptOutCiphertext,
  encryptStakeNoteV2,
  encryptV1NoteWithEsk,
  encryptV2BlindNote,
  identityCommitment,
  identityLeaf,
  noteCm,
  notePc,
  parseMemoRecord,
  stakeCm,
  stakeLabel,
  stakeSpc,
  verifyPaymentDisclosure,
} from "./notes";
import { PoseidonMerkleTree } from "./merkle";
import {
  NO_BOUND,
  buildBindHandleSighashFields,
  buildClaimAnmlDaysSighashFields,
  buildSetCaretakerSighashFields,
  buildVoteProposalSighashFields,
  computePrivateWasmGasAndFee,
  computeProtoBundleDigest,
  computeStakeFields,
  computeStakeVoteSighashFields,
  resolveOptionalBound,
} from "../chain/tx";
import {
  encodeAction,
  encodeMsgAddLiquidity,
  encodeMsgBindHandle,
  encodeMsgRemoveLiquidity,
  encodeMsgSetCaretaker,
  encodeMsgStakeVote,
  encodeStakeProof,
} from "../chain/proto";
import { matchIdentityLeaf, mergeKnownDenomsFromResponses } from "../chain/sync";
import {
  summarizeDappRequest,
  validateDappWriteParams,
  validateExecuteContractPrivateParams,
} from "../background/validation";
import { x25519 } from "@noble/curves/ed25519";

const ABANDON_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("Earth Network (earth-3) Cryptography & Viewing Keys", () => {
  it("matches AssetID('uerth') and G_SPEND canonical constants", () => {
    expect(frToHex(assetId("uerth"))).toBe(
      "0ad44a14c7205c61e39db2c64b79005ffb14a2a927977e8cda2208be2e3fe54c",
    );

    const { point, ctr } = hashToPoint(TAG_SPEND_G, 0n);
    expect(ctr).toBe(0);
    expect(frToHex(point.x)).toBe(
      "2b484d8b090a9daa84cd3ef668487e4da10a2c9554796636bf5a80e59436d031",
    );
    expect(frToHex(point.y)).toBe(
      "0b11f4a0cb6acc0a44e19fc9bf178291011a67ac375bf1f6aae67a35d5fa90d0",
    );
    expect(grumpkinGSpend()).toEqual(point);
    expect(isOnCurve(point)).toBe(true);
  });

  it("matches earth-3 HD key hierarchy, 4-element owner_pk, and sub-account isolation", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    expect(keys.account).toBe(0);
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

    // 4-element owner_pk = Poseidon2([TAG_OWNER, ak.x, ak.y, nk])
    expect(keys.ak).toEqual(spendAuthKey(keys.ask));
    expect(isOnCurve(keys.ak)).toBe(true);
    expect(keys.ownerPk).toBe(poseidon2Hash([TAG_OWNER, keys.ak.x, keys.ak.y, keys.nk]));
    expect(keys.ownerPk).toBe(ownerPkFromAkNk(keys.ak, keys.nk));
    expect(keys.ownerPk).not.toBe(poseidon2Hash([TAG_OWNER, keys.nk]));

    // Shielded address round-trip (65B -> 116 chars)
    expect(keys.shieldedAddress.startsWith("erthz1")).toBe(true);
    expect(keys.shieldedAddress.length).toBe(116);
    const decoded = decodeShieldedAddress(keys.shieldedAddress);
    expect(decoded.ownerPk).toBe(keys.ownerPk);
    expect(bytesToHex(decoded.ekPub)).toBe(bytesToHex(keys.ekPub));
    expect(keys.address.startsWith("earth1")).toBe(true);

    // HD sub-account isolation
    const sub1 = deriveKeysFromMnemonic(ABANDON_MNEMONIC, 1);
    expect(sub1.account).toBe(1);
    expect(sub1.shieldedAddress).not.toBe(keys.shieldedAddress);
    expect(sub1.ak).not.toEqual(keys.ak);
    expect(sub1.nk).not.toBe(keys.nk);
    expect(bytesToHex(sub1.ovk)).not.toBe(bytesToHex(keys.ovk));
    expect(sub1.fullViewingKey).not.toBe(keys.fullViewingKey);
  });

  it("round-trips and validates erthfvk1, erthivk1, erthovk1, and erthpay1 (BIP-350 bech32m)", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);

    expect(keys.fullViewingKey.startsWith("erthfvk1")).toBe(true);
    expect(keys.incomingViewingKey.startsWith("erthivk1")).toBe(true);
    expect(keys.outgoingViewingKey.startsWith("erthovk1")).toBe(true);

    const fvk = decodeFullViewingKey(keys.fullViewingKey);
    expect(fvk.ak).toEqual(keys.ak);
    expect(fvk.nk).toBe(keys.nk);
    expect(bytesToHex(fvk.ek)).toBe(bytesToHex(keys.ek));
    expect(bytesToHex(fvk.ovk)).toBe(bytesToHex(keys.ovk));
    expect(fvk.ownerPk).toBe(keys.ownerPk);
    expect(fvk.shieldedAddress).toBe(keys.shieldedAddress);
    expect(fvk.incomingViewingKey).toBe(keys.incomingViewingKey);
    expect(fvk.outgoingViewingKey).toBe(keys.outgoingViewingKey);

    const ivk = decodeIncomingViewingKey(keys.incomingViewingKey);
    expect(ivk.ownerPk).toBe(keys.ownerPk);
    expect(bytesToHex(ivk.ek)).toBe(bytesToHex(keys.ek));
    expect(ivk.shieldedAddress).toBe(keys.shieldedAddress);

    const ovk = decodeOutgoingViewingKey(keys.outgoingViewingKey);
    expect(bytesToHex(ovk.ovk)).toBe(bytesToHex(keys.ovk));

    // Reject infinity or off-curve ak in FVK
    expect(() => encodeFullViewingKey(GRUMPKIN_INFINITY, keys.nk, keys.ek, keys.ovk)).toThrow();
    expect(() =>
      encodeFullViewingKey({ x: keys.ak.x, y: keys.ak.y + 1n }, keys.nk, keys.ek, keys.ovk),
    ).toThrow();

    // Payment disclosure round-trip (132B)
    const txHash = new Uint8Array(32).fill(0xab);
    const esk = new Uint8Array(32).fill(0xcd);
    const pay = encodePaymentDisclosure({
      txHash,
      actionIndex: 2,
      recipient: keys.shieldedAddress,
      esk,
    });
    expect(pay.startsWith("erthpay1")).toBe(true);
    const decodedPay = decodePaymentDisclosure(pay);
    expect(bytesToHex(decodedPay.txHash)).toBe(bytesToHex(txHash));
    expect(decodedPay.actionIndex).toBe(2);
    expect(decodedPay.recipientAddress).toBe(keys.shieldedAddress);
    expect(bytesToHex(decodedPay.esk)).toBe(bytesToHex(esk));
  });

  it("signs and verifies Grumpkin spend-authorization signatures", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const alpha = 123456789n;
    const rk = randomizeAK(keys.ak, alpha);
    const rsk = randomizeASK(keys.ask, alpha);
    expect(spendAuthKey(rsk)).toEqual(rk);

    const sighash = poseidon2Hash([42n, 99n]);
    const sig = signSpendAuth(rsk, sighash, new Uint8Array(32).fill(5));
    expect(sig.length).toBe(96);
    expect(verifySpendAuth(rk, sighash, sig)).toBe(true);
    expect(verifySpendAuth(rk, sighash + 1n, sig)).toBe(false);
    expect(verifySpendAuth(GRUMPKIN_INFINITY, sighash, sig)).toBe(false);
    expect(verifySpendAuth(rk, sighash, sig.slice(0, 95))).toBe(false);

    // Reject s >= n
    const badSig = new Uint8Array(sig);
    badSig.set(frToBytes(GRUMPKIN_N), 64);
    expect(verifySpendAuth(rk, sighash, badSig)).toBe(false);
  });

  it("round-trips v1 notes, 80-byte out_ciphertext (OVK), and erthpay1 payment disclosures", () => {
    const sender = deriveKeysFromMnemonic(ABANDON_MNEMONIC, 0);
    const recipient = deriveKeysFromMnemonic(ABANDON_MNEMONIC, 1);

    const esk = new Uint8Array(32);
    for (let i = 0; i < 32; i++) esk[i] = i + 1;
    const rho = poseidon2Hash([7n]);
    const rcm = poseidon2Hash([8n]);
    const asset = assetId("uanml");
    const value = 5_000_000n;
    const cm = noteCm(asset, value, notePc(recipient.ownerPk, rho, rcm));
    const cv = valueCommit(asset, 0n, asset, value, 777n);

    const { ciphertext: ct, esk: usedEsk } = encryptV1NoteWithEsk({
      ekPub: recipient.ekPub,
      assetId: asset,
      value,
      rho,
      rcm,
      cm,
      memo: "earth-3 receipt",
      esk,
    });
    expect(bytesToHex(usedEsk)).toBe(bytesToHex(esk));

    // Recipient incoming decryption via IVK
    const openedIn = decryptV1Note(ct, cm, recipient.ek, recipient.ownerPk);
    expect(openedIn).not.toBeNull();
    expect(openedIn!.value).toBe(value);
    expect(openedIn!.memoText).toBe("earth-3 receipt");

    // Sender outgoing viewing ciphertext (80 bytes) & OVK recovery
    const outCt = encryptOutCiphertext({
      ovk: sender.ovk,
      recipientEkPub: recipient.ekPub,
      esk,
      cm,
      cv: pointToBytes(cv),
      epk: ct.subarray(0, 32),
    });
    expect(outCt.length).toBe(OUT_CIPHERTEXT_BYTES);
    expect(dummyOutCiphertext().length).toBe(OUT_CIPHERTEXT_BYTES);

    const decOut = decryptOutCiphertext({
      ovk: sender.ovk,
      outCiphertext: outCt,
      cm,
      cv: pointToBytes(cv),
      epk: ct.subarray(0, 32),
    });
    expect(decOut).not.toBeNull();
    expect(bytesToHex(decOut!.recipientEkPub)).toBe(bytesToHex(recipient.ekPub));
    expect(bytesToHex(decOut!.esk)).toBe(bytesToHex(esk));

    // Wrong OVK cannot open out_ciphertext
    expect(
      decryptOutCiphertext({
        ovk: recipient.ovk,
        outCiphertext: outCt,
        cm,
        cv: pointToBytes(cv),
        epk: ct.subarray(0, 32),
      }),
    ).toBeNull();

    // Decrypt v1 note using recovered (recipientEkPub, esk)
    const recoveredSent = decryptV1NoteWithEsk(ct, cm, decOut!.recipientEkPub, decOut!.esk);
    expect(recoveredSent).not.toBeNull();
    expect(recoveredSent!.value).toBe(value);
    expect(recoveredSent!.memoText).toBe("earth-3 receipt");

    // Per-tx erthpay1... payment disclosure verification
    const payStr = encodePaymentDisclosure({
      txHash: new Uint8Array(32).fill(0x22),
      actionIndex: 0,
      recipient: recipient.shieldedAddress,
      esk,
    });
    const decodedPay = decodePaymentDisclosure(payStr);
    const verified = verifyPaymentDisclosure(decodedPay, ct, cm);
    expect(verified).not.toBeNull();
    expect(verified!.value).toBe(value);
    expect(verified!.memoText).toBe("earth-3 receipt");

    // Wrong recipient, wrong commitment, or low-order epk/ekPub must fail
    const badRecipientPay = decodePaymentDisclosure(
      encodePaymentDisclosure({
        txHash: new Uint8Array(32).fill(0x22),
        actionIndex: 0,
        recipient: sender.shieldedAddress,
        esk,
      }),
    );
    expect(verifyPaymentDisclosure(badRecipientPay, ct, cm)).toBeNull();
    expect(verifyPaymentDisclosure(decodedPay, ct, cm + 1n)).toBeNull();

    const lowOrderCt = new Uint8Array(ct);
    lowOrderCt.fill(0, 0, 32); // all-zero low-order epk
    expect(verifyPaymentDisclosure(decodedPay, lowOrderCt, cm)).toBeNull();

    const lowOrderRecipient = {
      recipient: { ownerPk: recipient.ownerPk, ekPub: new Uint8Array(32) },
      esk,
    };
    expect(verifyPaymentDisclosure(lowOrderRecipient, ct, cm)).toBeNull();

    // Reject out-of-range note values & degenerate zero binding key
    expect(() =>
      encryptV1NoteWithEsk({
        ekPub: recipient.ekPub,
        assetId: asset,
        value: 1n << 63n,
        rho,
        rcm,
        cm,
      }),
    ).toThrow();
    expect(() => signBinding(0n, 42n, new Uint8Array(32).fill(1))).toThrow();
  });

  it("matches v2 blind note golden, stake v2 note round-trip, and registration memo golden", () => {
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

    const ownerPk = poseidon2Hash([
      frFromHexStrict("0000000000000000000000000000000000000000000000000000000000000007"),
    ]);
    const cm = noteCm(assetId("uerth"), 500_000n, notePc(ownerPk, 11n, 13n));
    const opened = decryptV2BlindNote(ct, cm, "uerth", 500_000n, ek, ownerPk);
    expect(opened).not.toBeNull();
    expect(opened!.memoText).toBe("golden memo");

    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const asset = assetId("derth/earthvaloper1test");
    const spc = stakeSpc(keys.ownerPk, 11n, 13n);
    const label = stakeLabel(0x4d4bn, 1000n, 200n);
    const sCm = stakeCm(asset, 1_800_000n, spc, label);
    const sCt = encryptStakeNoteV2({
      ekPub: keys.ekPub,
      assetId: asset,
      amount: 1_800_000n,
      rho: 11n,
      rcm: 13n,
      cm: sCm,
      moveKey: 0x4d4bn,
      moveTime: 1000n,
      exposed: 200n,
    });
    const openedStake = decryptStakeNoteV2(sCt, sCm, keys.ek, keys.ownerPk);
    expect(openedStake).not.toBeNull();
    expect(openedStake!.amount).toBe(1_800_000n);
    expect(openedStake!.exposed).toBe(200n);

    const regMemo = hexToBytes(
      "4552024652000000006ab13b8000000000000000000000000000000000000000000000000000000000000000" +
        "4d1d3756b83dfd918fa510770bc257079b000000",
    );
    expect(parseMemoRecord(regMemo, keys.nk)).toEqual({
      type: "registration",
      generation: 0,
      country: "FR",
      builtAt: 1790000000,
      dscKey: 77n,
    });
  });

  it("verifies earth-3 Bundle.Digest (9 fields/action), StakeFields (22), MsgStakeVote sighash & protos", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const erth = assetId("uerth");
    const cv1 = valueCommit(erth, 100n, erth, 60n, 12345n);
    const cv2 = valueCommit(erth, 0n, erth, 30n, 67890n);
    const rk1 = randomizeAK(keys.ak, 111n);
    const rk2 = randomizeAK(keys.ak, 222n);

    const action1 = {
      anchor: frToBytes(1n),
      nullifier: frToBytes(2n),
      commitment: frToBytes(3n),
      cv: pointToBytes(cv1),
      ciphertext: new Uint8Array([1, 2, 3]),
      proof: new Uint8Array([4, 5]),
      rk: pointToBytes(rk1),
      spendAuthSig: new Uint8Array(96).fill(7),
      outCiphertext: new Uint8Array(80).fill(9),
    };
    const action2 = {
      ...action1,
      nullifier: frToBytes(4n),
      commitment: frToBytes(5n),
      cv: pointToBytes(cv2),
      rk: pointToBytes(rk2),
    };
    const bundle = {
      actions: [action1, action2],
      balances: [{ denom: "uerth", amount: 10n }],
      bindingSig: new Uint8Array(96),
    };
    const digestA = computeProtoBundleDigest(bundle);
    // Changing rk or outCiphertext MUST change Bundle.Digest
    const digestChangedOut = computeProtoBundleDigest({
      ...bundle,
      actions: [{ ...action1, outCiphertext: new Uint8Array(80).fill(8) }, action2],
    });
    const digestChangedRk = computeProtoBundleDigest({
      ...bundle,
      actions: [{ ...action1, rk: pointToBytes(rk2) }, action2],
    });
    expect(digestA).not.toBe(digestChangedOut);
    expect(digestA).not.toBe(digestChangedRk);
    expect(encodeAction(action1).length).toBeGreaterThan(200);

    // StakeFields: 22 fields with rk_x, rk_y appended
    const stakeProof = {
      proof: new Uint8Array(4),
      anchor: frToBytes(10n),
      nullifiers: [frToBytes(11n), frToBytes(12n)],
      commitment: frToBytes(13n),
      ciphertext: new Uint8Array(8),
      creditNullifier: frToBytes(0n),
      creditCommitment: frToBytes(0n),
      creditCiphertext: new Uint8Array(0),
      clearBefore: 100n,
      debtRoot: frToBytes(14n),
      groundworksTags: [frToBytes(15n), frToBytes(16n)],
      creditGroundworksTag: frToBytes(0n),
      voteTag: frToBytes(17n),
      voteWeight: 500n,
      creditVoteTag: frToBytes(0n),
      creditVoteWeight: 0n,
      pendingKey: frToBytes(0n),
      pendingTime: 0n,
      pendingExposed: 0n,
      rk: pointToBytes(rk1),
      spendAuthSig: new Uint8Array(96).fill(3),
    };
    const sf = computeStakeFields(stakeProof);
    expect(sf.length).toBe(22);
    expect(sf[20]).toBe(rk1.x);
    expect(sf[21]).toBe(rk1.y);
    expect(encodeStakeProof(stakeProof).length).toBeGreaterThan(150);

    // MsgStakeVote sighash fields: rk_x, rk_y after debt_root and before vintage
    const voteFieldsNoVintage = computeStakeVoteSighashFields({
      proposalId: 7n,
      validator: "earthvaloper1test",
      options: [{ option: 1, weight: "1.000000000000000000" }],
      weight: 1_000_000n,
      voteNullifiers: [frToBytes(21n), frToBytes(22n)],
      debtRoot: frToBytes(23n),
      rk: pointToBytes(rk1),
    });
    expect(voteFieldsNoVintage.length).toBe(9);
    expect(voteFieldsNoVintage[6]).toBe(23n);
    expect(voteFieldsNoVintage[7]).toBe(rk1.x);
    expect(voteFieldsNoVintage[8]).toBe(rk1.y);

    const voteFieldsWithVintage = computeStakeVoteSighashFields({
      proposalId: 7n,
      validator: "earthvaloper1test",
      options: [{ option: 1, weight: "1.000000000000000000" }],
      weight: 1_000_000n,
      voteNullifiers: [frToBytes(21n), frToBytes(22n)],
      debtRoot: frToBytes(23n),
      rk: pointToBytes(rk1),
      vintage: 202612,
    });
    expect(voteFieldsWithVintage.length).toBe(10);
    expect(voteFieldsWithVintage[9]).toBe(202612n);

    expect(
      encodeMsgStakeVote({
        bundle,
        proposalId: 7n,
        validator: "earthvaloper1test",
        options: [{ option: 1, weight: "1.000000000000000000" }],
        weight: 1_000_000n,
        proof: new Uint8Array(8),
        voteNullifiers: [frToBytes(21n), frToBytes(22n)],
        debtRoot: frToBytes(23n),
        vintage: 202612,
        rk: pointToBytes(rk1),
        spendAuthSig: new Uint8Array(96).fill(4),
      }).length,
    ).toBeGreaterThan(200);

    // Binding signature & Merkle tree check
    const bsk = bindingKey([12345n, 67890n]);
    const bvk = pointMul(grumpkinR(), bsk);
    const sighash = poseidon2Hash([999n]);
    const sig = signBinding(bsk, sighash, new Uint8Array(32).fill(7));
    expect(sig.length).toBe(96);
    expect(verifyBinding(bvk, sighash, sig)).toBe(true);

    const tree = new PoseidonMerkleTree();
    tree.appendLeaves([11n, 22n, 33n]);
    const { siblings, indices } = tree.path(1);
    let cur = 22n;
    for (let i = 0; i < 32; i++) {
      cur = indices[i] === 0 ? poseidon2Hash([cur, siblings[i]]) : poseidon2Hash([siblings[i], cur]);
    }
    expect(cur).toBe(tree.root());
  });

  it("C-6: derives 6-input IdentityLeaf with idc = H(TAG_ID, idSec) and matches fresh & switched leaves", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const idc = identityCommitment(keys.idSecret);
    expect(idc).toBe(keys.idc);
    expect(countryField("US")).toBe(0x5553n);
    expect(countryField("FR")).toBe(0x4652n);
    expect(countryField("")).toBe(0n);
    expect(countryField("us")).toBe(0n);

    const dscKey = 77n;
    const activatedAt = 1_798_156_800; // earth-4 launch day
    const freshLeaf = identityLeaf(idc, dscKey, countryField("US"), activatedAt, 0);
    const switchedLeaf = identityLeaf(idc, dscKey, countryField("US"), activatedAt + 3600, activatedAt + 3600);

    const tree = new PoseidonMerkleTree();
    tree.appendLeaves([123n, freshLeaf]);
    const matchFresh = matchIdentityLeaf({
      idTree: tree,
      leafTimes: [activatedAt - 10, activatedAt],
      idSecret: keys.idSecret,
      dscKey,
      countryHint: "US",
    });
    expect(matchFresh).toEqual({
      index: 1,
      country: 0x5553n,
      activatedAt,
      predecessorAt: 0,
    });

    // Zero old leaf and append switched leaf (predecessorAt == activatedAt)
    tree.setLeaf(1, 0n);
    tree.appendLeaves([switchedLeaf]);
    const matchSwitched = matchIdentityLeaf({
      idTree: tree,
      leafTimes: [activatedAt - 10, activatedAt, activatedAt + 3600],
      idSecret: keys.idSecret,
      dscKey,
      countryHint: "US",
    });
    expect(matchSwitched).toEqual({
      index: 2,
      country: 0x5553n,
      activatedAt: activatedAt + 3600,
      predecessorAt: activatedAt + 3600,
    });
  });

  it("C-7: computes dynamic gasLimit and CheckTx-passing fee for Zoo Casino wasmGasLimits", () => {
    for (const wasmGasLimit of [1_500_000n, 3_550_000n, 6_000_000n, 8_000_000n]) {
      const { gasLimit, feeUerth } = computePrivateWasmGasAndFee({
        actionCount: 2,
        wasmGasLimit,
        msgBytesLen: 20_000,
      });
      const expectedActualUsed = 100_000n + 2n * 2_300_000n + 100_000n + wasmGasLimit + (32_000n + 20_000n + 2_000n) * 10n;
      expect(gasLimit).toBeGreaterThan(expectedActualUsed);
      expect(gasLimit).toBeLessThan(expectedActualUsed * 2n);
      // Must pass CheckTx at 0.005 uerth/gas
      const minCheckTxFee = (gasLimit * 5n + 999n) / 1000n;
      expect(feeUerth).toBeGreaterThanOrEqual(minCheckTxFee);
    }
    // 6M wasmGasLimit must exceed legacy hardcoded 50_000n fee
    const big = computePrivateWasmGasAndFee({
      actionCount: 2,
      wasmGasLimit: 6_000_000n,
      msgBytesLen: 20_000,
    });
    expect(big.feeUerth).toBeGreaterThan(50_000n);
  });

  it("H-11: builds exact chain-order SighashFields & encodes maxPredecessor for personhood/assembly msgs", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const root = 1001n;
    const nf = 2002n;
    const maxPred = 1_798_000_000n;

    const caretakerFields = buildSetCaretakerSighashFields({
      percentages: [
        { optionId: 1, percent: 60 },
        { optionId: 3, percent: 40 },
      ],
      root,
      nullifier: nf,
      maxPredecessor: maxPred,
    });
    expect(caretakerFields).toEqual([1n, 60n, 3n, 40n, root, nf, maxPred]);

    const handleFields = buildBindHandleSighashFields({
      handle: "alice",
      ownerPk: keys.ownerPk,
      ekPub: keys.ekPub,
      root,
      nullifier: nf,
      maxPredecessor: maxPred,
    });
    expect(handleFields.length).toBe(6);
    expect(handleFields[1]).toBe(keys.ownerPk);
    expect(handleFields[3]).toBe(root);
    expect(handleFields[4]).toBe(nf);
    expect(handleFields[5]).toBe(maxPred);

    const voteFields = buildVoteProposalSighashFields({
      proposalId: 42n,
      option: 1,
      root,
      nullifier: nf,
    });
    expect(voteFields).toEqual([42n, 1n, root, nf]);

    const claimFields = buildClaimAnmlDaysSighashFields({
      firstDay: 20800n,
      day: 20802n,
      pc: 777n,
      ciphertext: new Uint8Array(177).fill(1),
      root,
      nullifiers: [11n, 22n, 33n],
    });
    expect(claimFields.length).toBe(9);
    expect(claimFields[0]).toBe(20800n);
    expect(claimFields[1]).toBe(20802n);
    expect(claimFields[2]).toBe(777n);
    expect(claimFields[4]).toBe(root);
    expect(claimFields[5]).toBe(3n);
    expect(claimFields.slice(6)).toEqual([11n, 22n, 33n]);

    const dummyBundle = { actions: [], balances: [], bindingSig: new Uint8Array(96) };
    const dummyMem = { proof: new Uint8Array(4), root: frToBytes(root), nullifier: frToBytes(nf) };
    const ctWithPred = encodeMsgSetCaretaker({
      fee: dummyBundle,
      membership: dummyMem,
      percentages: [{ optionId: 1, percent: 100 }],
      maxPredecessor: maxPred,
    });
    const ctWithoutPred = encodeMsgSetCaretaker({
      fee: dummyBundle,
      membership: dummyMem,
      percentages: [{ optionId: 1, percent: 100 }],
    });
    expect(ctWithPred.length).toBeGreaterThan(ctWithoutPred.length);

    const bhWithPred = encodeMsgBindHandle({
      fee: dummyBundle,
      membership: dummyMem,
      handle: "alice",
      address: keys.shieldedAddress,
      maxPredecessor: maxPred,
    });
    const bhWithoutPred = encodeMsgBindHandle({
      fee: dummyBundle,
      membership: dummyMem,
      handle: "alice",
      address: keys.shieldedAddress,
    });
    expect(bhWithPred.length).toBeGreaterThan(bhWithoutPred.length);
  });

  it("C-1 & C-2: validates & prominently surfaces external shield recipients and attached contract funds", () => {
    const self = deriveKeysFromMnemonic(ABANDON_MNEMONIC, 0);
    const attacker = deriveKeysFromMnemonic(ABANDON_MNEMONIC, 1);

    // C-1: Shield to own address shows normal summary
    const selfShield = summarizeDappRequest(
      "shield",
      { denom: "uerth", amount: "5000000" },
      { activeShieldedAddress: self.shieldedAddress },
    );
    expect(selfShield.title).toBe("Shield Tokens");
    expect(selfShield.rows.some((r) => r.label === "Destination" && r.value === "Your shielded pool")).toBe(true);

    // C-1: Shield to external recipient MUST show warning + full recipient address
    const extShield = summarizeDappRequest(
      "shield",
      { denom: "uerth", amount: "5000000", recipient: attacker.shieldedAddress },
      { activeShieldedAddress: self.shieldedAddress },
    );
    expect(extShield.title).toBe("Shield to External Address");
    expect(extShield.rows.some((r) => r.label === "Warning")).toBe(true);
    expect(
      extShield.rows.some((r) => r.label === "Recipient" && r.value === attacker.shieldedAddress),
    ).toBe(true);

    // C-1: Reject invalid shield recipient, zero amount, or shielded-only denom
    expect(() =>
      validateDappWriteParams("shield", { denom: "uerth", amount: "5000000", recipient: "not-erthz" }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("shield", { denom: "uerth", amount: "0" }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("shield", { denom: "uanml", amount: "1000" }),
    ).toThrow();

    // C-2: executeContract MUST validate and surface EVERY attached public fund coin
    const execSummary = summarizeDappRequest("executeContract", {
      contract: self.address,
      msg: { deposit: {} },
      funds: [
        { denom: "uerth", amount: "12500000" },
        { denom: "ibc/1234", amount: "3000000" },
      ],
    });
    expect(execSummary.rows.some((r) => r.label === "Attached Public Funds #1" && r.value.includes("12.5 ERTH"))).toBe(true);
    expect(execSummary.rows.some((r) => r.label === "Attached Public Funds #2" && r.value.includes("IBC/1234"))).toBe(true);

    // C-2: Reject malformed funds (negative, zero, bad denom, non-array, combined with privateDeposit)
    expect(() =>
      validateDappWriteParams("executeContract", {
        contract: self.address,
        msg: { deposit: {} },
        funds: [{ denom: "uerth", amount: "0" }],
      }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("executeContract", {
        contract: self.address,
        msg: { deposit: {} },
        funds: [{ denom: "uerth", amount: "-5" }],
      }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("executeContract", {
        contract: self.address,
        msg: { deposit: {} },
        funds: "not-an-array",
      }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("executeContract", {
        contract: self.address,
        msg: { deposit: {} },
        funds: [{ denom: "uerth", amount: "1000" }],
        privateDeposit: { denom: "uanml", amount: "1000" },
      }),
    ).toThrow();
  });

  it("H-1: encodes MsgAddLiquidity and MsgRemoveLiquidity coins as Coin messages and omits pc/ct for public pools", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const addBytes = encodeMsgAddLiquidity({
      creator: keys.address,
      poolId: 2,
      amountA: { denom: "uerth", amount: "1000000" },
      amountB: { denom: "ibc/abcd", amount: "500000" },
      minShares: "1",
    });
    // Must contain nested Coin denom strings inside length-delimited field 3 (0x1a) and field 4 (0x22)
    const addStr = new TextDecoder().decode(addBytes);
    expect(addStr).toContain("uerth");
    expect(addStr).toContain("ibc/abcd");

    // Non-shielded pool RemoveLiquidity omits field 4 (pc) and field 5 (ciphertext)
    const remPublic = encodeMsgRemoveLiquidity({
      creator: keys.address,
      poolId: 2,
      shares: { denom: "dexlp/2", amount: "500000" },
    });
    expect(new TextDecoder().decode(remPublic)).toContain("dexlp/2");

    // Shielded-only pool (ANML) RemoveLiquidity includes pc (32B) and ciphertext (177B)
    const remShielded = encodeMsgRemoveLiquidity({
      creator: keys.address,
      poolId: 1,
      shares: { denom: "dexlp/1", amount: "500000" },
      pc: new Uint8Array(32).fill(1),
      ciphertext: new Uint8Array(177).fill(2),
    });
    expect(remShielded.length).toBeGreaterThan(remPublic.length + 200);
  });

  it("H-3: preserves explicit 0n bounds while mapping omitted/null bounds to NO_BOUND", () => {
    expect(resolveOptionalBound(undefined)).toBe(NO_BOUND);
    expect(resolveOptionalBound(null)).toBe(NO_BOUND);
    expect(resolveOptionalBound("")).toBe(NO_BOUND);
    expect(resolveOptionalBound(0)).toBe(0n);
    expect(resolveOptionalBound("0")).toBe(0n);
    expect(resolveOptionalBound(0n)).toBe(0n);
    expect(resolveOptionalBound(1_798_000_000)).toBe(1_798_000_000n);

    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC);
    const parsed = validateExecuteContractPrivateParams({
      contract: keys.address,
      msg: { test: {} },
      membershipProofs: [
        {
          appScopeB64: "em9v",
          signalB64: "c2ln",
          maxPredecessor: 0,
        },
      ],
    });
    expect(parsed.membershipProofs?.[0].maxActivation).toBeUndefined();
    expect(parsed.membershipProofs?.[0].maxPredecessor).toBe(0n);
  });

  it("M-3: PoseidonMerkleTree zeroing guard never inflates tree size for out-of-range indices", () => {
    const tree = new PoseidonMerkleTree();
    tree.appendLeaves([11n, 22n]);
    expect(tree.size).toBe(2);
    // Simulate guarded /identity/zeroed loop with an index ahead of local tree
    const indices = [0, 5, 100];
    for (const idx of indices) {
      if (idx >= 0 && idx < tree.size) tree.setLeaf(idx, 0n);
    }
    expect(tree.size).toBe(2);
    expect(tree.getLeaf(0)).toBe(0n);
    expect(tree.getLeaf(1)).toBe(22n);
  });

  it("R3-M1: mergeKnownDenomsFromResponses indexes shielded assets, singular DEX pools, and dexlp denoms", () => {
    const denoms = mergeKnownDenomsFromResponses(
      {
        assets: [{ denom: "ibc/111111" }, { denom: "uatom" }],
      },
      {
        pool: [
          { pool_id: "1", reserve_token: { denom: "uanml" } },
          { pool_id: 2, reserve_token: { denom: "ibc/222222" } },
        ],
      },
    );
    expect(denoms.get(frToHex(assetId("uerth")))).toBe("uerth");
    expect(denoms.get(frToHex(assetId("uanml")))).toBe("uanml");
    expect(denoms.get(frToHex(assetId("ibc/111111")))).toBe("ibc/111111");
    expect(denoms.get(frToHex(assetId("uatom")))).toBe("uatom");
    expect(denoms.get(frToHex(assetId("ibc/222222")))).toBe("ibc/222222");
    expect(denoms.get(frToHex(assetId("dexlp/1")))).toBe("dexlp/1");
    expect(denoms.get(frToHex(assetId("dexlp/2")))).toBe("dexlp/2");
  });

  it("R3-M2: validates and summarizes send, swap, addLiquidity, bindHandle, and other write actions consistently", () => {
    const keys = deriveKeysFromMnemonic(ABANDON_MNEMONIC, 0);

    // send: unshield displays full public recipient and clear Unshield title
    const unshield = summarizeDappRequest("send", {
      recipient: keys.address,
      denom: "uerth",
      amount: "2500000",
      mode: "shielded",
    });
    expect(unshield.title).toBe("Unshield to Public Address");
    expect(unshield.rows.some((r) => r.label === "Recipient" && r.value === keys.address)).toBe(true);
    expect(() =>
      validateDappWriteParams("send", { recipient: "invalid", denom: "uerth", amount: "1000" }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("send", { recipient: keys.address, denom: "uanml", amount: "1000", mode: "shielded" }),
    ).toThrow();

    // swap: mode="public" with non-uanml denomOut executes & summarizes as Shielded Swap
    const swapNonAnml = summarizeDappRequest("swap", {
      denomIn: "uerth",
      amountIn: "1000000",
      denomOut: "ibc/abcd",
      mode: "public",
    });
    expect(swapNonAnml.title).toBe("Shielded Swap");
    expect(swapNonAnml.isPrivate).toBe(true);

    const swapBuyAnml = summarizeDappRequest("swap", {
      denomIn: "uerth",
      amountIn: "1000000",
      denomOut: "uanml",
      mode: "public",
    });
    expect(swapBuyAnml.title).toBe("Public Swap (Buy ANML)");
    expect(swapBuyAnml.isPrivate).toBe(false);
    expect(() =>
      validateDappWriteParams("swap", { denomIn: "uerth", denomOut: "uerth", amountIn: "1000" }),
    ).toThrow();

    // addLiquidity: displays both actual denoms and Min LP Shares, rejects shielded-only uanml
    const addLp = summarizeDappRequest("addLiquidity", {
      poolId: 2,
      amountA: "5000000",
      amountB: "2500000",
      denomA: "uerth",
      denomB: "ibc/usdc",
      minShares: "100000",
    });
    expect(addLp.rows.some((r) => r.label === "ERTH" && r.value.includes("5 ERTH"))).toBe(true);
    expect(addLp.rows.some((r) => r.label === "IBC/USDC" && r.value.includes("2.5 IBC/USDC"))).toBe(true);
    expect(addLp.rows.some((r) => r.label === "Min LP Shares")).toBe(true);
    expect(() =>
      validateDappWriteParams("addLiquidity", {
        poolId: 1,
        amountA: "1000",
        amountB: "1000",
        denomA: "uerth",
        denomB: "uanml",
      }),
    ).toThrow();

    // bindHandle: normalizes "@", renders "Release Handle" for "@" or whitespace, validates format
    const releaseViaAt = summarizeDappRequest("bindHandle", { handle: "  @  " });
    expect(releaseViaAt.title).toBe("Release Handle");
    const claimAlice = summarizeDappRequest("bindHandle", { handle: " @Alice-99 " });
    expect(claimAlice.title).toBe("Claim @alice-99");
    expect(() => validateDappWriteParams("bindHandle", { handle: "-bad" })).toThrow();
    expect(() => validateDappWriteParams("bindHandle", { handle: "ab" })).toThrow();

    // setCaretaker / voteProposal / claimAnml validation
    expect(() =>
      validateDappWriteParams("setCaretaker", { percentages: [{ optionId: 1, percent: 60 }] }),
    ).toThrow();
    expect(() =>
      validateDappWriteParams("voteProposal", { proposalId: 1, option: 3 }),
    ).toThrow();
    expect(() => validateDappWriteParams("claimAnml", { days: 8 })).toThrow();
  });
});
