// Copyright 2026 Quantum Pipes Technologies, LLC
// SPDX-License-Identifier: Apache-2.0

package capsule

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	// AlgClassical identifies an Ed25519-only capsule envelope.
	AlgClassical = "Ed25519"
	// AlgHybrid identifies a dual-signed Ed25519 + ML-DSA-65 capsule envelope.
	AlgHybrid = "Ed25519+ML-DSA-65"
)

// SealFields are the metadata keys added during sealing.
// They are excluded from canonical content. The "alg" commitment is intentionally
// kept inside Content so tampering with the declared algorithm breaks the hash.
var SealFields = []string{"hash", "signature", "signature_pq", "signed_at", "signed_by"}

// SealedCapsule holds a capsule's content (seal fields removed) alongside
// the seal metadata needed for verification.
type SealedCapsule struct {
	Index        int
	Content      map[string]any
	Hash         string
	Signature    string // Hex-encoded 64-byte Ed25519 signature
	SignaturePQ  string // Hex-encoded 3,309-byte FIPS 204 ML-DSA-65 signature
	SignedAt     string // ISO-8601 UTC timestamp
	SignedBy     string // Key fingerprint (qp_key_<32hex>)
	SignatureAlg string // "Ed25519+ML-DSA-65" or "Ed25519"
}

// VerifyOptions configures hybrid or classical chain signature verification.
type VerifyOptions struct {
	Ed25519PublicKey []byte // 32 bytes (required)
	MLDSA65PublicKey []byte // 1,952 bytes (required when RequirePQ is true)
	RequirePQ        bool   // Default true in VerifyChainHybridSignatures
}

// ExtractSealed splits a raw capsule map into content and seal metadata.
// The returned SealedCapsule.Content has all seal fields removed while retaining
// the signed "alg" commitment for hash verification.
func ExtractSealed(raw map[string]any) SealedCapsule {
	content := make(map[string]any, len(raw))
	for k, v := range raw {
		content[k] = v
	}

	sc := SealedCapsule{}
	if h, ok := content["hash"].(string); ok {
		sc.Hash = h
	}
	if s, ok := content["signature"].(string); ok {
		sc.Signature = s
	}
	if spq, ok := content["signature_pq"].(string); ok {
		sc.SignaturePQ = spq
	}
	if sa, ok := content["signed_at"].(string); ok {
		sc.SignedAt = sa
	}
	if sb, ok := content["signed_by"].(string); ok {
		sc.SignedBy = sb
	}
	if alg, ok := content["alg"].(string); ok {
		sc.SignatureAlg = alg
	} else if alg, ok := content["signature_alg"].(string); ok {
		sc.SignatureAlg = alg
	}

	for _, f := range SealFields {
		delete(content, f)
	}
	sc.Content = content
	return sc
}

// VerifyPQSignature verifies a hex-encoded FIPS 204 ML-DSA-65 signature over a
// capsule's SHA3-256 hex digest using Cloudflare CIRCL.
func VerifyPQSignature(hashHex, signaturePQHex string, mldsa65Pub []byte) error {
	if len(mldsa65Pub) != mldsa65.PublicKeySize {
		return fmt.Errorf("invalid ML-DSA-65 public key length: got %d, want %d", len(mldsa65Pub), mldsa65.PublicKeySize)
	}
	if signaturePQHex == "" {
		return fmt.Errorf("missing ML-DSA-65 signature")
	}
	sigBytes, err := hex.DecodeString(signaturePQHex)
	if err != nil {
		return fmt.Errorf("malformed ML-DSA-65 signature hex: %w", err)
	}
	if len(sigBytes) != mldsa65.SignatureSize {
		return fmt.Errorf("invalid ML-DSA-65 signature length: got %d, want %d", len(sigBytes), mldsa65.SignatureSize)
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(mldsa65Pub); err != nil {
		return fmt.Errorf("invalid ML-DSA-65 public key bytes: %w", err)
	}
	if !mldsa65.Verify(&pk, []byte(hashHex), nil, sigBytes) {
		return fmt.Errorf("ML-DSA-65 signature verification failed")
	}
	return nil
}

// VerifyChainStructural checks sequence continuity and hash linkage (CPS Section 7.5 level 1).
func VerifyChainStructural(capsules []SealedCapsule) []error {
	if len(capsules) == 0 {
		return nil
	}

	var errs []error

	seq0, ok := getSequence(capsules[0].Content)
	if !ok {
		errs = append(errs, fmt.Errorf("capsule 0: missing or invalid sequence"))
	} else if seq0 != 0 {
		errs = append(errs, fmt.Errorf("capsule 0: sequence is %d, expected 0", seq0))
	}

	ph0, _ := getPreviousHash(capsules[0].Content)
	if ph0 != "" {
		errs = append(errs, fmt.Errorf("capsule 0: genesis must have null previous_hash"))
	}

	for i := 1; i < len(capsules); i++ {
		seq, ok := getSequence(capsules[i].Content)
		if !ok {
			errs = append(errs, fmt.Errorf("capsule %d: missing or invalid sequence", i))
			continue
		}
		if seq != int64(i) {
			errs = append(errs, fmt.Errorf("capsule %d: sequence is %d, expected %d", i, seq, i))
		}

		ph, _ := getPreviousHash(capsules[i].Content)
		if ph != capsules[i-1].Hash {
			errs = append(errs, fmt.Errorf("capsule %d: previous_hash does not match hash of capsule %d", i, i-1))
		}
	}

	return errs
}

// VerifyChainFull performs structural verification plus strict canonical JSON
// SHA3-256 recomputation for each capsule (CPS Section 7.5 level 2).
func VerifyChainFull(capsules []SealedCapsule) []error {
	errs := VerifyChainStructural(capsules)

	for i, c := range capsules {
		canonical, err := CanonicalizeStrict(c.Content)
		if err != nil {
			errs = append(errs, fmt.Errorf("capsule %d: canonicalization failed: %w", i, err))
			continue
		}
		if Hash(canonical) != c.Hash {
			errs = append(errs, fmt.Errorf("capsule %d: recomputed hash does not match stored hash", i))
		}
	}

	return errs
}

// VerifyChainSignatures performs full verification plus Ed25519 signature
// checks using the provided public key resolver. Capsules declaring ML-DSA-65
// are rejected here because classical-only verification must not downgrade a
// hybrid envelope.
func VerifyChainSignatures(capsules []SealedCapsule, resolveKey func(fingerprint string) string) []error {
	errs := VerifyChainFull(capsules)

	for i, c := range capsules {
		if strings.Contains(c.SignatureAlg, "ML-DSA-65") {
			errs = append(errs, fmt.Errorf("capsule %d: hybrid alg %q requires VerifyChainHybridSignatures", i, c.SignatureAlg))
			continue
		}
		if c.SignatureAlg == AlgClassical && c.SignaturePQ != "" {
			errs = append(errs, fmt.Errorf("capsule %d: ML-DSA-65 signature present under classical alg", i))
			continue
		}
		if c.Signature == "" {
			errs = append(errs, fmt.Errorf("capsule %d: missing signature", i))
			continue
		}
		pubHex := resolveKey(c.SignedBy)
		if pubHex == "" {
			errs = append(errs, fmt.Errorf("capsule %d: no public key for fingerprint %q", i, c.SignedBy))
			continue
		}
		if !VerifySignature(c.Hash, c.Signature, pubHex) {
			errs = append(errs, fmt.Errorf("capsule %d: Ed25519 signature verification failed", i))
		}
	}

	return errs
}

// VerifyChainHybridSignatures verifies structural linkage, strict canonical hashes,
// Ed25519 signatures, and FIPS 204 ML-DSA-65 signatures for every capsule in the chain.
func VerifyChainHybridSignatures(capsules []SealedCapsule, ed25519Pub, mldsa65Pub []byte) []error {
	return VerifyChainWithOptions(capsules, VerifyOptions{
		Ed25519PublicKey: ed25519Pub,
		MLDSA65PublicKey: mldsa65Pub,
		RequirePQ:        true,
	})
}

// VerifyChainWithOptions verifies a capsule chain according to opts.
// When opts.RequirePQ is true, every capsule must carry valid Ed25519 and ML-DSA-65
// signatures over the same SHA3-256 hex digest.
func VerifyChainWithOptions(capsules []SealedCapsule, opts VerifyOptions) []error {
	errs := VerifyChainFull(capsules)

	if len(opts.Ed25519PublicKey) != ed25519.PublicKeySize {
		return append(errs, fmt.Errorf("invalid Ed25519 public key length: got %d, want %d", len(opts.Ed25519PublicKey), ed25519.PublicKeySize))
	}

	var pqPub mldsa65.PublicKey
	pqReady := false
	if opts.RequirePQ {
		if len(opts.MLDSA65PublicKey) != mldsa65.PublicKeySize {
			return append(errs, fmt.Errorf("invalid ML-DSA-65 public key length: got %d, want %d", len(opts.MLDSA65PublicKey), mldsa65.PublicKeySize))
		}
		if err := pqPub.UnmarshalBinary(opts.MLDSA65PublicKey); err != nil {
			return append(errs, fmt.Errorf("invalid ML-DSA-65 public key bytes: %w", err))
		}
		pqReady = true
	}

	edPubHex := hex.EncodeToString(opts.Ed25519PublicKey)
	for i, c := range capsules {
		if c.SignatureAlg != "" && c.SignatureAlg != AlgClassical && c.SignatureAlg != AlgHybrid {
			errs = append(errs, fmt.Errorf("capsule %d: unsupported algorithm %q", i, c.SignatureAlg))
			continue
		}
		if c.SignatureAlg == AlgClassical && c.SignaturePQ != "" {
			errs = append(errs, fmt.Errorf("capsule %d: ML-DSA-65 signature present under classical alg", i))
			continue
		}
		if c.Signature == "" {
			errs = append(errs, fmt.Errorf("capsule %d: missing signature", i))
			continue
		}
		if !VerifySignature(c.Hash, c.Signature, edPubHex) {
			errs = append(errs, fmt.Errorf("capsule %d: Ed25519 signature verification failed", i))
			continue
		}

		needPQ := opts.RequirePQ || strings.Contains(c.SignatureAlg, "ML-DSA-65")
		if needPQ {
			if c.SignatureAlg == AlgClassical {
				errs = append(errs, fmt.Errorf("capsule %d: classical alg rejected when RequirePQ is true", i))
				continue
			}
			if !pqReady {
				if err := VerifyPQSignature(c.Hash, c.SignaturePQ, opts.MLDSA65PublicKey); err != nil {
					errs = append(errs, fmt.Errorf("capsule %d: %w", i, err))
				}
				continue
			}
			if c.SignaturePQ == "" {
				errs = append(errs, fmt.Errorf("capsule %d: missing ML-DSA-65 signature", i))
				continue
			}
			sigBytes, err := hex.DecodeString(c.SignaturePQ)
			if err != nil {
				errs = append(errs, fmt.Errorf("capsule %d: malformed ML-DSA-65 signature hex: %w", i, err))
				continue
			}
			if len(sigBytes) != mldsa65.SignatureSize {
				errs = append(errs, fmt.Errorf("capsule %d: invalid ML-DSA-65 signature length: got %d, want %d", i, len(sigBytes), mldsa65.SignatureSize))
				continue
			}
			if !mldsa65.Verify(&pqPub, []byte(c.Hash), nil, sigBytes) {
				errs = append(errs, fmt.Errorf("capsule %d: ML-DSA-65 signature verification failed", i))
			}
		}
	}

	return errs
}

func getSequence(content map[string]any) (int64, bool) {
	v, ok := content["sequence"]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

func getPreviousHash(content map[string]any) (string, bool) {
	v, ok := content["previous_hash"]
	if !ok {
		return "", false
	}
	if v == nil {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}
