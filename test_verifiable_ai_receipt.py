#!/usr/bin/env python3
"""Unit tests for verifiable_ai_receipt.py — determinism, tamper detection & Merkle proofs."""

import dataclasses
import unittest

import verifiable_ai_receipt as vai


class TestVerifiableAiReceipt(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = b"unit-test-worker-secret-32-bytes!"
        self.payload = vai.InferencePayload(
            job_id="nos-job-000001",
            worker_id="nosana-node-01",
            model_id="llama-3.3-70b-q4km",
            model_weights_sha256="a" * 64,
            prompt="Audit governance proposal #42",
            output="No quorum bypass detected.",
            decoding_params={"temperature": 0.0, "seed": 7},
            gpu_class="NVIDIA-RTX-4090-24GB",
            prompt_tokens=12,
            completion_tokens=6,
            latency_ms=184.5,
            timestamp_utc="2026-12-06T13:04:00Z",
            nonce="nonce-0001",
        )

    def test_determinism_key_order(self) -> None:
        p2 = dataclasses.replace(self.payload, decoding_params={"seed": 7, "temperature": 0.0})
        r1 = vai.build_receipt(self.payload, self.secret)
        r2 = vai.build_receipt(p2, self.secret)
        self.assertEqual(r1.receipt_digest, r2.receipt_digest)
        self.assertEqual(r1.signature_hex, r2.signature_hex)

    def test_valid_verification(self) -> None:
        r = vai.build_receipt(self.payload, self.secret)
        ok, reason = vai.verify_receipt(
            r, self.secret, self.payload.prompt, self.payload.output, self.payload.decoding_params
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

    def test_tamper_detection(self) -> None:
        r = vai.build_receipt(self.payload, self.secret)
        self.assertEqual(vai.verify_receipt(r, self.secret, raw_output="No quorum bypass detected!"), (False, "output_hash_mismatch"))
        self.assertEqual(vai.verify_receipt(r, self.secret, raw_prompt="Audit governance proposal #43"), (False, "prompt_hash_mismatch"))
        self.assertEqual(vai.verify_receipt(r, self.secret, raw_params={"temperature": 0.1, "seed": 7}), (False, "params_hash_mismatch"))
        self.assertEqual(vai.verify_receipt(r, b"wrong-secret"), (False, "signature_mismatch"))
        tampered = dataclasses.replace(r, completion_tokens=99)
        self.assertEqual(vai.verify_receipt(tampered, self.secret), (False, "digest_mismatch"))

    def test_merkle_batch_odd_and_even(self) -> None:
        for count in (1, 2, 3, 7, 16, 33):
            leaves = [vai.sha256_hex(f"leaf-{i}".encode()) for i in range(count)]
            tree = vai.MerkleBatch(leaves)
            for i, leaf in enumerate(leaves):
                proof = tree.prove(i)
                self.assertTrue(vai.MerkleBatch.verify_proof(leaf, proof, tree.root_hex))
                # Flip 1 hex nibble -> proof must fail
                bad = ("0" if leaf[0] != "0" else "1") + leaf[1:]
                self.assertFalse(vai.MerkleBatch.verify_proof(bad, proof, tree.root_hex))

    def test_storage_batch_amortization_monotonic(self) -> None:
        costs = vai.compute_storage_and_anchor_costs(822)["batch_economics"]
        per_receipt = [c["cost_per_receipt_usd"] for c in costs]
        for a, b in zip(per_receipt, per_receipt[1:]):
            self.assertGreaterEqual(a, b)

    def test_piecewise_arweave_monotonic_vs_anchors(self) -> None:
        snap = vai.LIVE_ARWEAVE_SNAPSHOT
        ar_1k = snap["winston_per_1kib"] / vai.WINSTON_PER_AR
        ar_1m = snap["winston_per_1mib"] / vai.WINSTON_PER_AR
        ar_1g = snap["winston_per_1gib"] / vai.WINSTON_PER_AR
        self.assertAlmostEqual(vai.interpolate_arweave_ar(1024), ar_1k, places=12)
        self.assertAlmostEqual(vai.interpolate_arweave_ar(1024 ** 2), ar_1m, places=12)
        self.assertAlmostEqual(vai.interpolate_arweave_ar(1024 ** 3), ar_1g, places=12)
        # Sub-1-MiB bundle (e.g. N=1,000 * 822 B + 256 B = 822,256 B) MUST cost <= 1 MiB anchor
        sub_1m = vai.compute_storage_and_anchor_costs(822)["batch_economics"]
        for row in sub_1m:
            if row["bundle_bytes"] < 1024 ** 2:
                self.assertLess(row["arweave_cost_ar"], ar_1m)
        # Strictly non-decreasing across arbitrary sizes
        sizes = [0, 512, 1024, 10_000, 500_000, 822_256, 1024 ** 2, 10_000_000, 1024 ** 3]
        vals = [vai.interpolate_arweave_ar(s) for s in sizes]
        for a, b in zip(vals, vals[1:]):
            self.assertLessEqual(a, b)


if __name__ == "__main__":
    unittest.main(verbosity=2)
