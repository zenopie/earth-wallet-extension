// Chrome MV3 Offscreen Document entry point: hosts Barretenberg WASM UltraHonk proving
// so heavy ZK computations run reliably outside the ephemeral service worker.

import type { CompiledCircuit, InputMap } from "@noir-lang/noir_js";
import { bytesToHex } from "../crypto/fr";
import { CircuitKind, EarthLocalProver } from "../prover/localProver";

const prover = new EarthLocalProver(async (kind: CircuitKind) => {
  const url = chrome.runtime.getURL(`circuits/${kind}.json`);
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Failed to load circuit ${kind}: HTTP ${res.status}`);
  return (await res.json()) as CompiledCircuit;
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.target !== "offscreen-prover") return false;
  if (message.type === "PROVE_CIRCUIT") {
    const { kind, inputs } = message.payload as { kind: CircuitKind; inputs: InputMap };
    prover
      .prove(kind, inputs)
      .then((res) => {
        sendResponse({
          ok: true,
          proofHex: bytesToHex(res.proof),
          publicInputs: res.publicInputs,
          elapsedMs: res.elapsedMs,
        });
      })
      .catch((err) => {
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) });
      });
    return true;
  }
  return false;
});
