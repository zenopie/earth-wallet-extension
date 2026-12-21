// Local UltraHonk ZK prover for Earth Network privacy circuits.
// Uses @noir-lang/noir_js@1.0.0-beta.22 and @aztec/bb.js@5.0.0 with Poseidon2 UltraZKFlavor
// (exact 14,656-byte proof bodies verified by earth-3's zk/ultrahonk).

import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir, type CompiledCircuit, type InputMap } from "@noir-lang/noir_js";

export type CircuitKind = "action" | "claim" | "membership" | "stake" | "vote";

export const EXPECTED_PROOF_BYTES = 14_656;

export interface ProveResult {
  proof: Uint8Array;
  publicInputs: string[];
  elapsedMs: number;
}

export class EarthLocalProver {
  private bbPromise: Promise<Barretenberg> | null = null;
  private manifestLoader: (kind: CircuitKind) => Promise<CompiledCircuit>;
  private cache = new Map<CircuitKind, { noir: Noir; backend: UltraHonkBackend }>();

  constructor(manifestLoader: (kind: CircuitKind) => Promise<CompiledCircuit>) {
    this.manifestLoader = manifestLoader;
  }

  private async getApi(): Promise<Barretenberg> {
    if (!this.bbPromise) {
      // Single-threaded WASM works reliably in Chrome MV3 Offscreen Documents
      // without requiring cross-origin isolation (COOP/COEP).
      this.bbPromise = Barretenberg.new({ threads: 1 });
    }
    return this.bbPromise;
  }

  private async load(kind: CircuitKind): Promise<{ noir: Noir; backend: UltraHonkBackend }> {
    const hit = this.cache.get(kind);
    if (hit) return hit;
    const [api, circuit] = await Promise.all([this.getApi(), this.manifestLoader(kind)]);
    const noir = new Noir(circuit);
    const backend = new UltraHonkBackend(circuit.bytecode, api);
    const entry = { noir, backend };
    this.cache.set(kind, entry);
    return entry;
  }

  async prove(kind: CircuitKind, inputs: InputMap): Promise<ProveResult> {
    const t0 = performance.now();
    const { noir, backend } = await this.load(kind);
    const { witness } = await noir.execute(inputs);
    const { proof, publicInputs } = await backend.generateProof(witness, {
      verifierTarget: "noir-recursive",
    });
    if (proof.length !== EXPECTED_PROOF_BYTES) {
      throw new Error(
        `Unexpected ${kind} proof length: got ${proof.length}, expected ${EXPECTED_PROOF_BYTES}`,
      );
    }
    return {
      proof,
      publicInputs,
      elapsedMs: Math.round(performance.now() - t0),
    };
  }

  async verify(kind: CircuitKind, proof: Uint8Array, publicInputs: string[]): Promise<boolean> {
    const { backend } = await this.load(kind);
    return backend.verifyProof({ proof, publicInputs }, { verifierTarget: "noir-recursive" });
  }

  async destroy(): Promise<void> {
    if (this.bbPromise) {
      const api = await this.bbPromise;
      await api.destroy();
      this.bbPromise = null;
      this.cache.clear();
    }
  }
}
