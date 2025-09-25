# Bug Report Template

## Summary
- **Title:** Merkle proof length mismatch lets unapproved verifying keys through
- **Severity:** High
- **Impact:** Missing constraints let a prover skip Merkle membership checks for selected shard verifying keys, so recursive proofs can attest to arbitrary programs while still committing to the trusted vk root.
- **Likelihood:** High – a malicious prover just omits entries from the witness vectors; no cryptanalysis or heavy computation is required.

## Description
`SP1MerkleProofVerifier::verify` (see `crates/recursion/circuit/src/machine/vkey_proof.rs:70-83`) zips the witness-provided Merkle proofs and values with the expected digests:

```rust
for ((proof, value), expected_value) in
    vk_merkle_proofs.into_iter().zip(values).zip(digests)
{
    verify::<C, SC>(builder, proof.path, proof.index, value, root);
    if value_assertions {
        SC::assert_digest_eq(builder, expected_value, value);
    }
}
```

Because the code uses ordinary iterator `zip`, the loop stops at the shortest iterator. The circuit never enforces that `vk_merkle_proofs.len()` (or `values.len()`) matches `digests.len()`.

Both `SP1CompressWithVKeyVerifier::verify` (`crates/recursion/circuit/src/machine/compress.rs:185-211`) and `SP1DeferredVerifier::verify` (`crates/recursion/circuit/src/machine/deferred.rs:117-139`) call this helper with:

- `digests`: hashes derived from each `(vk, proof)` pair in `vks_and_proofs` (length **n**), and
- `vk_merkle_data`: witness-controlled vectors for the Merkle proofs and leaf values.

A malicious prover can therefore supply **n** shard proofs (so the recursion logic uses all verifying keys) but provide only **m < n** Merkle proofs in `vk_merkle_data`. The loop above runs **m** times and never checks membership for the remaining `n - m` verifying keys. No later constraint detects the missing entries: the circuit still verifies the shard proofs, propagates `vk_root` from the witness, and commits it to the public values. Consequently, shard proofs for verifying keys that are not in the trusted Merkle tree are accepted.

This breaks the intended “allowed verifying key” enforcement. An attacker can craft recursive proofs for arbitrary programs, omit the Merkle witness for that program, and still obtain a proof that verifies against the honest vk root on-chain.

## Proof of Concept
1. Pick a legitimate recursion program that the vk allowlist already contains and generate a valid shard proof for it. Also generate a proof for an unapproved (malicious) recursion program with its own verifying key.
2. Construct `vks_and_proofs` to include both `(vk_approved, proof_approved)` and `(vk_malicious, proof_malicious)` so the recursion verifier uses both proofs.
3. When populating `SP1MerkleProofWitnessVariable`, include Merkle proofs and leaf values only for the approved verifying key (set the vectors’ length to 1) but still set `root` to the honest vk Merkle root.
4. Because `SP1MerkleProofVerifier::verify` iterates only once, it enforces membership for the approved key and silently skips the malicious one. The recursion circuit accepts since each shard proof is internally consistent with its `vk`.
5. The final recursive proof now commits to the trusted `vk_root` yet attests to execution under a verifying key that is not part of the allowlist, breaking soundness.

## Recommended Mitigation
Enforce that all three collections have identical lengths before iterating. For example:

- Add host-side assertions (`assert_eq!(vk_merkle_proofs.len(), digests.len())` and similarly for `values`) so any mismatch panics during circuit construction, or
- Iterate over indices (`for (i, expected) in digests.iter().enumerate()`) and explicitly fetch the corresponding proof/value while asserting they exist.

Additionally, consider range-checking or padding strategies (e.g., fixed-size arrays with boolean activity flags) if dynamic lengths must remain prover-controlled. The key requirement is that every `(vk, proof)` pair used by the recursion logic must be forced to supply and validate a matching Merkle path.

## Additional Notes
- The issue manifests regardless of the `value_assertions` flag: the missing iteration prevents both the membership check and the digest equality for trailing elements.
- Prior audits (`audits/kalos.md`, `audits/sp1-v4.md`) do not cover this gap.
- Fixing the problem in the shared helper automatically protects both the compress and deferred recursion machines.
