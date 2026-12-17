// Copyright 2026 The Update Framework Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License
//
// SPDX-License-Identifier: Apache-2.0
//

package tlog

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
)

// rekor-v2 (sigstore/rekor-tiles with hashedrekord v0.0.2 entries).
type kindRekorV2 struct{}

// rekorSchemeInfo holds the constants of one ECDSA submitter scheme.
type rekorSchemeInfo struct {
	algorithm  string      // data.algorithm
	keyDetails string      // verifier.keyDetails
	hash       crypto.Hash // hash function for E
}

var rekorSchemes = map[string]rekorSchemeInfo{
	SubmitterSchemeECDSAP384: {algorithm: "SHA2_384", keyDetails: "PKIX_ECDSA_P384_SHA_384", hash: crypto.SHA384},
	SubmitterSchemeECDSAP256: {algorithm: "SHA2_256", keyDetails: "PKIX_ECDSA_P256_SHA_256", hash: crypto.SHA256},
	SubmitterSchemeECDSAP521: {algorithm: "SHA2_512", keyDetails: "PKIX_ECDSA_P521_SHA_512", hash: crypto.SHA512},
}

func (kindRekorV2) Name() string { return KindRekorV2 }

func (kindRekorV2) AllowedLogTypes() map[byte]bool {
	return map[byte]bool{SigTypeEd25519Note: true, SigTypeEd25519Cosign: true, SigTypeMLDSA44Cosign: true}
}

// CheckOrigin: the key name is the log's origin, which the vkey structure
// already carries, so there is no further rule.
func (kindRekorV2) CheckOrigin(vkeys []*VKey) error { return nil }

// rekorEntryDigest returns E for the scheme: the statement hashed with the
// scheme's hash function.
func rekorEntryDigest(statement []byte, info rekorSchemeInfo) []byte {
	h := info.hash.New()
	h.Write(statement)
	return h.Sum(nil)
}

// rekorBody builds the hashedrekord v0.0.2 entry body B. The object is
// fixed, so a hand-serialised template is exact RFC 8785: every member
// name is ASCII and already in lexicographic order, and the values are
// fixed constants and standard base64, none of which need escaping.
func rekorBody(algorithm, keyDetails, digestB64, signatureB64, spkiB64 string) ([]byte, error) {
	for _, v := range []string{algorithm, keyDetails, digestB64, signatureB64, spkiB64} {
		if !isPrintableASCII(v) {
			return nil, fmt.Errorf("rekor body value %q is not printable ASCII", v)
		}
	}
	body := `{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{` +
		`"data":{"algorithm":"` + algorithm + `","digest":"` + digestB64 + `"},` +
		`"signature":{"content":"` + signatureB64 + `",` +
		`"verifier":{"keyDetails":"` + keyDetails + `",` +
		`"publicKey":{"rawBytes":"` + spkiB64 + `"}}}}}}`
	return []byte(body), nil
}

// RekorV2Request returns the JSON body of a rekor v2 create-entry request
// (hashedRekordRequestV002, per rekor-tiles CLIENTS.md) for entry: the
// entry digest E under the submitter key's scheme, the entry's signature
// (Extra) and the SPKI from the entry's submitter key.
func RekorV2Request(entry *Entry) ([]byte, error) {
	if entry == nil || entry.SubmitterKey == nil {
		return nil, errors.New("rekor-v2: the entry has no submitter key")
	}
	sk, err := NewSubmitterKey(entry.SubmitterKey)
	if err != nil {
		return nil, fmt.Errorf("rekor-v2: %w", err)
	}
	info, ok := rekorSchemes[sk.scheme]
	if !ok || sk.ecdsaPub == nil {
		return nil, fmt.Errorf("rekor-v2: key with scheme %q is not a rekor-v2 submitter key", sk.scheme)
	}
	e := rekorEntryDigest(entry.Statement, info)
	return rekorRequestBody(info.keyDetails,
		encodeCanonicalBase64(e), encodeCanonicalBase64(entry.Extra), encodeCanonicalBase64(sk.ecdsaSPKI))
}

// rekorRequestBody builds the hashedRekordRequestV002 body. As with
// rekorBody, the object is fixed, so a hand-serialised template is exact:
// the values are printable-ASCII constants and standard base64.
func rekorRequestBody(keyDetails, digestB64, signatureB64, spkiB64 string) ([]byte, error) {
	for _, v := range []string{keyDetails, digestB64, signatureB64, spkiB64} {
		if !isPrintableASCII(v) {
			return nil, fmt.Errorf("rekor request value %q is not printable ASCII", v)
		}
	}
	body := `{"hashedRekordRequestV002":{"digest":"` + digestB64 + `",` +
		`"signature":{"content":"` + signatureB64 + `",` +
		`"verifier":{"keyDetails":"` + keyDetails + `",` +
		`"publicKey":{"rawBytes":"` + spkiB64 + `"}}}}}`
	return []byte(body), nil
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

func (kindRekorV2) VerifyLeaf(statement, extra []byte, submitters []*SubmitterKey) ([]byte, error) {
	if len(extra) == 0 {
		return nil, errors.New("rekor-v2: the proof has no extra line")
	}
	for _, sk := range submitters {
		info, ok := rekorSchemes[sk.scheme]
		if !ok || sk.ecdsaPub == nil {
			continue
		}
		e := rekorEntryDigest(statement, info)
		// The extra line carries the DER-encoded ECDSA signature with E as
		// the message hash.
		if !ecdsa.VerifyASN1(sk.ecdsaPub, e, extra) {
			continue
		}
		body, err := rekorBody(info.algorithm, info.keyDetails,
			encodeCanonicalBase64(e), encodeCanonicalBase64(extra), encodeCanonicalBase64(sk.ecdsaSPKI))
		if err != nil {
			return nil, err
		}
		return LeafHash(body), nil
	}
	return nil, errors.New("rekor-v2: no submitter key's signature verifies")
}

func (kindRekorV2) BuildEntry(statement []byte, key *SubmitterKey, signer crypto.Signer) (*Entry, error) {
	info, ok := rekorSchemes[key.scheme]
	if !ok || key.ecdsaPub == nil {
		return nil, fmt.Errorf("rekor-v2: key with scheme %q is not a rekor-v2 submitter key", key.scheme)
	}
	e := rekorEntryDigest(statement, info)
	// ECDSA signs the digest E as the message hash, DER encoded.
	sig, err := signer.Sign(rand.Reader, e, info.hash)
	if err != nil {
		return nil, fmt.Errorf("rekor-v2: signing: %w", err)
	}
	body, err := rekorBody(info.algorithm, info.keyDetails,
		encodeCanonicalBase64(e), encodeCanonicalBase64(sig), encodeCanonicalBase64(key.ecdsaSPKI))
	if err != nil {
		return nil, err
	}
	return &Entry{
		Kind:         KindRekorV2,
		Statement:    statement,
		EntryID:      e,
		LeafHash:     LeafHash(body),
		Extra:        sig,
		Signature:    sig,
		SubmitterKey: key.Key,
	}, nil
}
