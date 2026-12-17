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
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func kindTestStatement(t *testing.T) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte("kind test file"))
	statement, err := BuildStatement("snapshot.json", 3, digest[:])
	if err != nil {
		t.Fatalf("BuildStatement: %v", err)
	}
	return statement
}

func TestRekorV2BodyBytes(t *testing.T) {
	// Fixed key and statement: the body bytes are checked against the
	// expected serialisation built here by hand.
	digest := sha256.Sum256([]byte("rekor body test"))
	statement, err := BuildStatement("targets/a.json", 9, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	e := sha256.Sum256(statement)
	sig := bytes.Repeat([]byte{0xAB}, 7) // not a real signature, only bytes
	spkider := []byte("spki der bytes")
	spkiB64 := base64.StdEncoding.EncodeToString(spkider)
	sigB64 := base64.StdEncoding.EncodeToString(sig)

	body, err := rekorBody("SHA2_256", "PKIX_ECDSA_P256_SHA_256", base64.StdEncoding.EncodeToString(e[:]), sigB64, spkiB64)
	if err != nil {
		t.Fatalf("rekorBody: %v", err)
	}
	// The digest is standard base64 with padding, like every angle-bracket
	// value of the TAP's entry body.
	want := `{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":` +
		`{"data":{"algorithm":"SHA2_256","digest":"` + base64.StdEncoding.EncodeToString(e[:]) + `"},` +
		`"signature":{"content":"` + sigB64 + `",` +
		`"verifier":{"keyDetails":"PKIX_ECDSA_P256_SHA_256",` +
		`"publicKey":{"rawBytes":"` + spkiB64 + `"}}}}}}`
	if string(body) != want {
		t.Errorf("body =\n%s\nwant\n%s", body, want)
	}
	// The leaf hash is SHA-256(0x00 || body).
	sum := sha256.Sum256(append([]byte{0}, body...))
	if got := LeafHash(body); !bytes.Equal(got, sum[:]) {
		t.Errorf("LeafHash = %x, want %x", got, sum[:])
	}
	// A value with a non-printable ASCII byte is rejected rather than
	// silently embedded in JSON.
	if _, err := rekorBody("SHA2_256\n", "PKIX_ECDSA_P256_SHA_256", "", "", ""); err == nil {
		t.Errorf("non-printable algorithm accepted")
	}
}

func TestRekorV2RoundTrip(t *testing.T) {
	statement := kindTestStatement(t)
	key, priv := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	entry, err := kindRekorV2{}.BuildEntry(statement, sk, priv)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	// E is SHA-384 of the statement.
	h := crypto.SHA384.New()
	h.Write(statement)
	if !bytes.Equal(entry.EntryID, h.Sum(nil)) {
		t.Errorf("EntryID = %x, want SHA-384(statement) %x", entry.EntryID, h.Sum(nil))
	}
	leaf, err := kindRekorV2{}.VerifyLeaf(statement, entry.Extra, []*SubmitterKey{sk})
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	if !bytes.Equal(leaf, entry.LeafHash) {
		t.Errorf("VerifyLeaf = %x, want %x", leaf, entry.LeafHash)
	}
	// The wrong statement does not verify.
	if _, err := (kindRekorV2{}).VerifyLeaf([]byte("other"), entry.Extra, []*SubmitterKey{sk}); err == nil {
		t.Errorf("signature over another statement was accepted")
	}
	// A tampered signature does not verify.
	bad := append([]byte{}, entry.Extra...)
	bad[len(bad)-1] ^= 1
	if _, err := (kindRekorV2{}).VerifyLeaf(statement, bad, []*SubmitterKey{sk}); err == nil {
		t.Errorf("tampered signature was accepted")
	}
}

func TestSigsumV1OriginRule(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	origin := "sigsum.org/v1/tree/" + hex.EncodeToString(sum[:])
	vk := parseTestVKey(t, origin, SigTypeEd25519Note, pub)
	if err := (kindSigsumV1{}).CheckOrigin([]*VKey{vk}); err != nil {
		t.Errorf("correct origin rejected: %v", err)
	}
	wrong := parseTestVKey(t, "sigsum.org/v1/tree/"+hex.EncodeToString(make([]byte, 32)), SigTypeEd25519Note, pub)
	if err := (kindSigsumV1{}).CheckOrigin([]*VKey{wrong}); err == nil {
		t.Errorf("wrong origin accepted")
	}
}

func TestSigsumV1RoundTrip(t *testing.T) {
	statement := kindTestStatement(t)
	key, priv := newEd25519Submitter(t)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	entry, err := kindSigsumV1{}.BuildEntry(statement, sk, priv)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	// E is SHA-256(statement), checksum is SHA-256(E).
	e := sha256.Sum256(statement)
	checksum := sha256.Sum256(e[:])
	if !bytes.Equal(entry.EntryID, checksum[:]) {
		t.Errorf("EntryID = %x, want %x", entry.EntryID, checksum[:])
	}
	// The message is the prefix, 0x00 and the checksum.
	_, msg := sigsumLeafMessage(statement)
	wantMsg := append([]byte("sigsum.org/v1/tree-leaf"), 0x00)
	wantMsg = append(wantMsg, checksum[:]...)
	if !bytes.Equal(msg, wantMsg) {
		t.Errorf("message = %x, want %x", msg, wantMsg)
	}
	// Leaf: SHA-256(0x00 || checksum || signature || key_hash).
	keyHash := sha256.Sum256(keyBytesOfHex(t, key))
	leafInput := append([]byte{0x00}, checksum[:]...)
	leafInput = append(leafInput, entry.Extra...)
	leafInput = append(leafInput, keyHash[:]...)
	leafSum := sha256.Sum256(leafInput)
	if !bytes.Equal(entry.LeafHash, leafSum[:]) {
		t.Errorf("leaf hash = %x, want %x", entry.LeafHash, leafSum[:])
	}
	leaf, err := kindSigsumV1{}.VerifyLeaf(statement, entry.Extra, []*SubmitterKey{sk})
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	if !bytes.Equal(leaf, entry.LeafHash) {
		t.Errorf("VerifyLeaf = %x, want %x", leaf, entry.LeafHash)
	}
	// A 63-byte extra line is rejected before any signature check.
	if _, err := (kindSigsumV1{}).VerifyLeaf(statement, entry.Extra[:63], []*SubmitterKey{sk}); err == nil {
		t.Errorf("short extra accepted")
	}
}

// keyBytesOfHex decodes the key's hex public key.
func keyBytesOfHex(t *testing.T, key *metadata.Key) []byte {
	t.Helper()
	b, err := hex.DecodeString(key.Value.PublicKey)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func TestIdleafDraftRoundTrip(t *testing.T) {
	statement := kindTestStatement(t)
	key, priv := newMLDSASubmitter(t)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	entry, err := kindIdleafDraft{}.BuildEntry(statement, sk, priv)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	// owner_hash is SHA-256(0x06 || owner); prefix is
	// 0x01 || owner_hash || SHA-256(E); Entry ID is SHA-256(E).
	owner := sk.owner
	ownerHash := sha256.Sum256(append([]byte{0x06}, owner...))
	e := sha256.Sum256(statement)
	eSum := sha256.Sum256(e[:])
	prefix := append([]byte{0x01}, ownerHash[:]...)
	prefix = append(prefix, eSum[:]...)
	if !bytes.Equal(entry.EntryID, eSum[:]) {
		t.Errorf("EntryID = %x, want SHA-256(E)", entry.EntryID)
	}
	// The message is the prefix, 0x00 and the prefix.
	wantMsg := append([]byte("c2sp.org/idleaf-tlog"), 0x00)
	wantMsg = append(wantMsg, prefix...)
	// The signature verifies over the message.
	if err := mldsa.Verify(sk.mldsaPub, wantMsg, entry.Extra, nil); err != nil {
		t.Errorf("signature does not verify over the message: %v", err)
	}
	// Leaf: prefix || SHA-256(signature), hashed.
	sigSum := sha256.Sum256(entry.Extra)
	leaf := append(append([]byte{}, prefix...), sigSum[:]...)
	leafSum := sha256.Sum256(append([]byte{0x00}, leaf...))
	if !bytes.Equal(entry.LeafHash, leafSum[:]) {
		t.Errorf("leaf hash = %x, want %x", entry.LeafHash, leafSum[:])
	}
	leaf2, err := kindIdleafDraft{}.VerifyLeaf(statement, entry.Extra, []*SubmitterKey{sk})
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	if !bytes.Equal(leaf2, entry.LeafHash) {
		t.Errorf("VerifyLeaf = %x, want %x", leaf2, entry.LeafHash)
	}
	// A 2419-byte extra line is rejected.
	if _, err := (kindIdleafDraft{}).VerifyLeaf(statement, entry.Extra[:2419], []*SubmitterKey{sk}); err == nil {
		t.Errorf("short extra accepted")
	}
}

func TestKindFirstVerifyWins(t *testing.T) {
	statement := kindTestStatement(t)
	// Two P-384 submitter keys, both supported; the entry is signed by the
	// second one, so the first key's check fails and the second verifies.
	key1, _ := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	key2, priv2 := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	sk1, err := NewSubmitterKey(key1)
	if err != nil {
		t.Fatal(err)
	}
	sk2, err := NewSubmitterKey(key2)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := kindRekorV2{}.BuildEntry(statement, sk2, priv2)
	if err != nil {
		t.Fatal(err)
	}
	// Only the second key is listed: verification succeeds.
	leaf, err := kindRekorV2{}.VerifyLeaf(statement, entry.Extra, []*SubmitterKey{sk1, sk2})
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	if !bytes.Equal(leaf, entry.LeafHash) {
		t.Errorf("leaf = %x, want %x", leaf, entry.LeafHash)
	}
	// The leaf hash equals the one built from the second key's SPKI.
	info := rekorSchemes[SubmitterSchemeECDSAP384]
	e := rekorEntryDigest(statement, info)
	body, err := rekorBody(info.algorithm, info.keyDetails, base64.StdEncoding.EncodeToString(e),
		base64.StdEncoding.EncodeToString(entry.Extra), base64.StdEncoding.EncodeToString(sk2.ecdsaSPKI))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(leaf, LeafHash(body)) {
		t.Errorf("leaf does not match the second key's body")
	}
}

func TestKindVerifyLeafRejectsUnknownSchemes(t *testing.T) {
	statement := kindTestStatement(t)
	// An ed25519 submitter takes no part in rekor-v2 verification.
	key, _ := newEd25519Submitter(t)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (kindRekorV2{}).VerifyLeaf(statement, make([]byte, 64), []*SubmitterKey{sk}); err == nil {
		t.Errorf("ed25519 key accepted for rekor-v2")
	}
	// An ECDSA key takes no part in sigsum verification.
	ecKey, _ := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	ecSK, err := NewSubmitterKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (kindSigsumV1{}).VerifyLeaf(statement, make([]byte, 64), []*SubmitterKey{ecSK}); err == nil {
		t.Errorf("ecdsa key accepted for sigsum-v1")
	}
}

func TestKindByName(t *testing.T) {
	for _, name := range []string{KindRekorV2, KindSigsumV1, KindIdleafDraft} {
		kind, ok := KindByName(name)
		if !ok {
			t.Errorf("%s not found", name)
			continue
		}
		if kind.Name() != name {
			t.Errorf("Name() = %s, want %s", kind.Name(), name)
		}
	}
	if _, ok := KindByName("log-v9"); ok {
		t.Errorf("unknown kind found")
	}
	// The kind's allowed log types.
	if !reflect.DeepEqual(kindRekorV2{}.AllowedLogTypes(), map[byte]bool{SigTypeEd25519Note: true, SigTypeEd25519Cosign: true, SigTypeMLDSA44Cosign: true}) {
		t.Errorf("rekor-v2 allowed types = %v", kindRekorV2{}.AllowedLogTypes())
	}
	if !reflect.DeepEqual(kindSigsumV1{}.AllowedLogTypes(), map[byte]bool{SigTypeEd25519Note: true}) {
		t.Errorf("sigsum-v1 allowed types = %v", kindSigsumV1{}.AllowedLogTypes())
	}
	if !reflect.DeepEqual(kindIdleafDraft{}.AllowedLogTypes(), map[byte]bool{SigTypeEd25519Note: true, SigTypeEd25519Cosign: true, SigTypeMLDSA44Cosign: true}) {
		t.Errorf("idleaf-draft allowed types = %v", kindIdleafDraft{}.AllowedLogTypes())
	}
}

// rekorLiveCaptureBody is the canonicalizedBody of the frozen rekor v2
// live capture (log2025-1.rekor.sigstore.dev, 2026-12-17, spliced verbatim
// from /tmp/opencode/tlog-live-vectors.txt). A real entry body the log
// accepted, so rekorBody must reproduce its bytes exactly.
const rekorLiveCaptureBody = "eyJhcGlWZXJzaW9uIjoiMC4wLjIiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJoYXNoZWRSZWtvcmRWMDAyIjp7ImRhdGEiOnsiYWxnb3JpdGhtIjoiU0hBMl8yNTYiLCJkaWdlc3QiOiJLSVo1MUxKYWhnbHpNSUoyZzhzeVlKS3FnVzlyYVZkUUsrN1FTd203TndZPSJ9LCJzaWduYXR1cmUiOnsiY29udGVudCI6Ik1FWUNJUURhanNqZXVMYWNadlJyNlBlTWNzUms3YUhrR2trS0ExWEF2YXc2OVhQRGZBSWhBTDk1TC8xT001VGhhQUZZNXVuQjBtQUU5dXorcFMwaWZZMHM1V0hCU205ciIsInZlcmlmaWVyIjp7ImtleURldGFpbHMiOiJQS0lYX0VDRFNBX1AyNTZfU0hBXzI1NiIsInB1YmxpY0tleSI6eyJyYXdCeXRlcyI6Ik1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRVV6Ly9kWXJHNVRUaGpEdGRHc3BGeDcrbEswY1pPWjV2S1IvOHUvL1NmTWVEb0ZKVXlGYXVWYkZxbGk1aG15SDJSZEhrcHZ6VG1hNktyMG5mekdzeGhnPT0ifX19fX19"

// rekorLiveCaptureSPKI is the capture's log key as SPKI base64, and
// rekorLiveCaptureKeyID the note key ID the capture pins for it.
const (
	rekorLiveCaptureSPKI  = "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244="
	rekorLiveCaptureKeyID = 0xcf119915
)

// TestRekorV2BodyPinnedToLiveCapture checks that rekorBody reproduces the
// body bytes of a real production entry: the values are read out of the
// frozen capture and the output must equal the captured body byte for
// byte. The capture's log key must also produce the key ID the capture
// pins, so the note line of a live proof names the same signer.
func TestRekorV2BodyPinnedToLiveCapture(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(rekorLiveCaptureBody)
	if err != nil {
		t.Fatalf("decoding the capture body: %v", err)
	}
	var parsed struct {
		Spec struct {
			HashedRekordV002 struct {
				Data struct {
					Algorithm string `json:"algorithm"`
					Digest    string `json:"digest"`
				} `json:"data"`
				Signature struct {
					Content  string `json:"content"`
					Verifier struct {
						KeyDetails string `json:"keyDetails"`
						PublicKey  struct {
							RawBytes string `json:"rawBytes"`
						} `json:"publicKey"`
					} `json:"verifier"`
				} `json:"signature"`
			} `json:"hashedRekordV002"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parsing the capture body: %v", err)
	}
	spec := parsed.Spec.HashedRekordV002
	body, err := rekorBody(spec.Data.Algorithm, spec.Signature.Verifier.KeyDetails,
		spec.Data.Digest, spec.Signature.Content, spec.Signature.Verifier.PublicKey.RawBytes)
	if err != nil {
		t.Fatalf("rekorBody: %v", err)
	}
	if !bytes.Equal(body, raw) {
		t.Errorf("rekorBody output differs from the captured body:\ngot  %s\nwant %s", body, raw)
	}

	spki, err := base64.StdEncoding.DecodeString(rekorLiveCaptureSPKI)
	if err != nil {
		t.Fatalf("decoding the capture SPKI: %v", err)
	}
	key := spki[len(spki)-ed25519KeySize:]
	if id := ComputeKeyID("log2025-1.rekor.sigstore.dev", SigTypeEd25519Note, key); id != rekorLiveCaptureKeyID {
		t.Errorf("key ID = %08x, want %08x", id, rekorLiveCaptureKeyID)
	}
}

// TestRekorV2RequestP521RoundTrip checks the create-entry request for a
// P-521 submitter: the request carries the scheme's keyDetails, the
// SHA-512 entry digest, the DER signature and the SPKI, and the leaf the
// entry builds is the leaf VerifyLeaf recomputes from the request values.
func TestRekorV2RequestP521RoundTrip(t *testing.T) {
	statement := kindTestStatement(t)
	key, priv := newECDSASubmitter(t, elliptic.P521(), SubmitterSchemeECDSAP521)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	entry, err := kindRekorV2{}.BuildEntry(statement, sk, priv)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	request, err := RekorV2Request(entry)
	if err != nil {
		t.Fatalf("RekorV2Request: %v", err)
	}
	e := crypto.SHA512.New()
	e.Write(statement)
	want := `{"hashedRekordRequestV002":{"digest":"` + encodeCanonicalBase64(e.Sum(nil)) + `",` +
		`"signature":{"content":"` + encodeCanonicalBase64(entry.Extra) + `",` +
		`"verifier":{"keyDetails":"PKIX_ECDSA_P521_SHA_512",` +
		`"publicKey":{"rawBytes":"` + encodeCanonicalBase64(sk.ecdsaSPKI) + `"}}}}}`
	if string(request) != want {
		t.Errorf("request =\n%s\nwant\n%s", request, want)
	}
	// VerifyLeaf rebuilds the body from the submitter key and must reach
	// the same leaf hash the entry carries.
	leaf, err := kindRekorV2{}.VerifyLeaf(statement, entry.Extra, []*SubmitterKey{sk})
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	if !bytes.Equal(leaf, entry.LeafHash) {
		t.Errorf("VerifyLeaf = %x, want %x", leaf, entry.LeafHash)
	}
}

// TestIdleafRequestBodyBytes pins the IdentityRequestV001 body bytes: the
// fixed shape is hand-serialised, so the emitted JSON is checked against
// the expected serialisation built here by hand.
func TestIdleafRequestBodyBytes(t *testing.T) {
	statement := kindTestStatement(t)
	key, priv := newMLDSASubmitter(t)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	entry, err := kindIdleafDraft{}.BuildEntry(statement, sk, priv)
	if err != nil {
		t.Fatalf("BuildEntry: %v", err)
	}
	request, err := IdleafRequest(entry)
	if err != nil {
		t.Fatalf("IdleafRequest: %v", err)
	}
	e := sha256.Sum256(statement)
	want := `{"message":"` + encodeCanonicalBase64(e[:]) + `",` +
		`"publicKey":{"algorithm":"ML_DSA_44",` +
		`"publicKey":"` + encodeCanonicalBase64(sk.owner) + `",` +
		`"signature":"` + encodeCanonicalBase64(entry.Extra) + `"}}`
	if string(request) != want {
		t.Errorf("request =\n%s\nwant\n%s", request, want)
	}
}

// TestIdleafRejectsNonIdleafKey checks that a rekor-v2 submitter key is
// refused by every idleaf-draft entry path instead of being used.
func TestIdleafRejectsNonIdleafKey(t *testing.T) {
	statement := kindTestStatement(t)
	key, priv := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	sk, err := NewSubmitterKey(key)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	if _, err := (kindIdleafDraft{}).BuildEntry(statement, sk, priv); err == nil {
		t.Error("BuildEntry accepted an ECDSA submitter key")
	}
	entry := &Entry{Statement: statement, Extra: make([]byte, mldsa44SigSize), SubmitterKey: key}
	if _, err := IdleafRequest(entry); err == nil {
		t.Error("IdleafRequest accepted an ECDSA submitter key")
	}
	if _, err := (kindIdleafDraft{}).VerifyLeaf(statement, entry.Extra, []*SubmitterKey{sk}); err == nil {
		t.Error("VerifyLeaf accepted an ECDSA submitter key")
	}
}
