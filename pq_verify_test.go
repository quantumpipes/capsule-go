// Copyright 2026 Quantum Pipes Technologies, LLC
// SPDX-License-Identifier: Apache-2.0

package capsule_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	capsule "github.com/quantumpipes/capsule-go"
)

type hybridGoldenFixture struct {
	Version             string         `json:"version"`
	Ed25519PublicKeyHex string         `json:"ed25519_public_key_hex"`
	MLDSA65PublicKeyHex string         `json:"mldsa65_public_key_hex"`
	CanonicalJSON       string         `json:"canonical_json"`
	SHA3Hash            string         `json:"sha3_256_hash"`
	Capsule             map[string]any `json:"capsule"`
}

func loadHybridGolden(t *testing.T) hybridGoldenFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/hybrid_golden.json")
	if err != nil {
		t.Fatalf("read hybrid golden fixture: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var f hybridGoldenFixture
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("decode hybrid golden fixture: %v", err)
	}
	return f
}

func TestHybridGolden_ExtractAndVerify(t *testing.T) {
	f := loadHybridGolden(t)
	edPub, err := hex.DecodeString(f.Ed25519PublicKeyHex)
	if err != nil {
		t.Fatalf("decode Ed25519 pubkey: %v", err)
	}
	pqPub, err := hex.DecodeString(f.MLDSA65PublicKeyHex)
	if err != nil {
		t.Fatalf("decode ML-DSA-65 pubkey: %v", err)
	}

	sc := capsule.ExtractSealed(f.Capsule)
	if sc.SignatureAlg != capsule.AlgHybrid {
		t.Fatalf("expected alg %q, got %q", capsule.AlgHybrid, sc.SignatureAlg)
	}
	if sc.SignaturePQ == "" {
		t.Fatal("expected SignaturePQ to be extracted")
	}
	if _, ok := sc.Content["alg"]; !ok {
		t.Fatal("expected signed alg commitment to remain inside Content")
	}

	canonical, err := capsule.CanonicalizeStrict(sc.Content)
	if err != nil {
		t.Fatalf("CanonicalizeStrict failed: %v", err)
	}
	if canonical != f.CanonicalJSON {
		t.Fatalf("canonical JSON mismatch\nwant: %s\ngot:  %s", f.CanonicalJSON, canonical)
	}
	if gotHash := capsule.Hash(canonical); gotHash != f.SHA3Hash {
		t.Fatalf("SHA3-256 mismatch: want %s, got %s", f.SHA3Hash, gotHash)
	}

	errs := capsule.VerifyChainHybridSignatures([]capsule.SealedCapsule{sc}, edPub, pqPub)
	if len(errs) != 0 {
		t.Fatalf("expected valid hybrid golden vector to pass, got %v", errs)
	}
}

func TestHybridGolden_RejectsStrippedOrTamperedPQ(t *testing.T) {
	f := loadHybridGolden(t)
	edPub, _ := hex.DecodeString(f.Ed25519PublicKeyHex)
	pqPub, _ := hex.DecodeString(f.MLDSA65PublicKeyHex)

	// Stripped signature_pq must fail.
	stripped := capsule.ExtractSealed(f.Capsule)
	stripped.SignaturePQ = ""
	if errs := capsule.VerifyChainHybridSignatures([]capsule.SealedCapsule{stripped}, edPub, pqPub); len(errs) == 0 {
		t.Error("expected stripped signature_pq to fail VerifyChainHybridSignatures")
	}

	// Single flipped byte in signature_pq must fail.
	flipped := capsule.ExtractSealed(f.Capsule)
	rawSig, err := hex.DecodeString(flipped.SignaturePQ)
	if err != nil {
		t.Fatalf("decode signature_pq: %v", err)
	}
	rawSig[0] ^= 0x01
	flipped.SignaturePQ = hex.EncodeToString(rawSig)
	if errs := capsule.VerifyChainHybridSignatures([]capsule.SealedCapsule{flipped}, edPub, pqPub); len(errs) == 0 {
		t.Error("expected flipped signature_pq byte to fail VerifyChainHybridSignatures")
	}

	// Truncated ML-DSA-65 public key must fail.
	valid := capsule.ExtractSealed(f.Capsule)
	if errs := capsule.VerifyChainHybridSignatures([]capsule.SealedCapsule{valid}, edPub, pqPub[:32]); len(errs) == 0 {
		t.Error("expected truncated ML-DSA-65 public key to fail VerifyChainHybridSignatures")
	}

	// Downgrading alg inside Content must break hash verification.
	downgraded := capsule.ExtractSealed(f.Capsule)
	downgraded.Content["alg"] = capsule.AlgClassical
	downgraded.SignatureAlg = capsule.AlgClassical
	downgraded.SignaturePQ = ""
	if errs := capsule.VerifyChainHybridSignatures([]capsule.SealedCapsule{downgraded}, edPub, pqPub); len(errs) == 0 {
		t.Error("expected downgraded alg to fail verification")
	}

	// Classical-only verifier must refuse a hybrid envelope.
	resolver := func(string) string { return f.Ed25519PublicKeyHex }
	if errs := capsule.VerifyChainSignatures([]capsule.SealedCapsule{valid}, resolver); len(errs) == 0 {
		t.Error("expected VerifyChainSignatures to reject hybrid Ed25519+ML-DSA-65 envelope")
	}
}
