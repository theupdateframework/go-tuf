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

package rekorlog

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog/memlog"
)

// vkeyString builds a verifier key string for tests.
func vkeyString(name string, sigType byte, keyData []byte) string {
	keyID := tlog.ComputeKeyID(name, sigType, keyData)
	data := append([]byte{sigType}, keyData...)
	return fmt.Sprintf("%s+%08x+%s", name, keyID, base64.StdEncoding.EncodeToString(data))
}

const (
	testOrigin  = "rekor.test.example"
	testWitness = "witness.test.example"
)

const testFileContents = "logged file contents for the fake rekor"

// fakeRekor is a rekor v2 create-entry endpoint over a memlog tree: the
// HTTP and JSON layers are under test, memlog is the crypto truth. It
// answers in the real response shape (logIndex as a JSON string, base64
// hashes, the signed note as the envelope member).
type fakeRekor struct {
	t       *testing.T
	log     *memlog.Log
	logPub  ed25519.PublicKey
	logPriv ed25519.PrivateKey
	witPub  ed25519.PublicKey

	indexAsNumber bool
	wrongOrigin   bool
	withExtension bool
	failStatus    int
	failBody      string

	mu       sync.Mutex
	requests int
	lastCT   string
}

func newFakeRekor(t *testing.T) (*fakeRekor, *httptest.Server) {
	t.Helper()
	logPub, logPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	witPub, witPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ml, err := memlog.New(memlog.Options{
		Kind:    tlog.KindRekorV2,
		LogKeys: []memlog.Key{{Vkey: vkeyString(testOrigin, tlog.SigTypeEd25519Note, logPub), Signer: logPriv}},
		Witnesses: []memlog.Witness{
			{Name: testWitness, Keys: []memlog.Key{{Vkey: vkeyString(testWitness, tlog.SigTypeEd25519Cosign, witPub), Signer: witPriv}}},
		},
		WitnessThreshold: 1,
	})
	if err != nil {
		t.Fatalf("memlog.New: %v", err)
	}
	f := &fakeRekor{t: t, log: ml, logPub: logPub, logPriv: logPriv, witPub: witPub}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

// fakeCanonicalBody rebuilds the hashedrekord v0.0.2 entry body from the
// request, byte-for-byte as the kind table does, so the leaf hash the fake
// computes matches the one a verifier recomputes from the submitter key.
func fakeCanonicalBody(algorithm, keyDetails, digestB64, signatureB64, spkiB64 string) string {
	return `{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{` +
		`"data":{"algorithm":"` + algorithm + `","digest":"` + digestB64 + `"},` +
		`"signature":{"content":"` + signatureB64 + `",` +
		`"verifier":{"keyDetails":"` + keyDetails + `",` +
		`"publicKey":{"rawBytes":"` + spkiB64 + `"}}}}}}`
}

var fakeAlgorithms = map[string]string{
	"PKIX_ECDSA_P256_SHA_256": "SHA2_256",
	"PKIX_ECDSA_P384_SHA_384": "SHA2_384",
	"PKIX_ECDSA_P521_SHA_512": "SHA2_512",
}

type fakeRekorRequest struct {
	HashedRekordRequestV002 struct {
		Digest    string `json:"digest"`
		Signature struct {
			Content  string `json:"content"`
			Verifier struct {
				KeyDetails string `json:"keyDetails"`
				PublicKey  struct {
					RawBytes string `json:"rawBytes"`
				} `json:"publicKey"`
			} `json:"verifier"`
		} `json:"signature"`
	} `json:"hashedRekordRequestV002"`
}

func (f *fakeRekor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != submitPath {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	f.requests++
	f.lastCT = r.Header.Get("Content-Type")
	failStatus, failBody := f.failStatus, f.failBody
	f.mu.Unlock()
	if failStatus != 0 {
		w.WriteHeader(failStatus)
		fmt.Fprint(w, failBody)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	var req fakeRekorRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	// Verify the entry signature against the SPKI, as the log does.
	digest, err := base64.StdEncoding.DecodeString(req.HashedRekordRequestV002.Digest)
	if err != nil {
		http.Error(w, "bad digest", http.StatusBadRequest)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.HashedRekordRequestV002.Signature.Content)
	if err != nil {
		http.Error(w, "bad signature", http.StatusBadRequest)
		return
	}
	spki, err := base64.StdEncoding.DecodeString(req.HashedRekordRequestV002.Signature.Verifier.PublicKey.RawBytes)
	if err != nil {
		http.Error(w, "bad public key", http.StatusBadRequest)
		return
	}
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		http.Error(w, "bad public key", http.StatusBadRequest)
		return
	}
	ecdsaPub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || !ecdsa.VerifyASN1(ecdsaPub, digest, sig) {
		http.Error(w, "signature does not verify", http.StatusBadRequest)
		return
	}
	keyDetails := req.HashedRekordRequestV002.Signature.Verifier.KeyDetails
	algorithm, ok := fakeAlgorithms[keyDetails]
	if !ok {
		http.Error(w, "unsupported keyDetails", http.StatusBadRequest)
		return
	}
	canonical := fakeCanonicalBody(algorithm, keyDetails,
		req.HashedRekordRequestV002.Digest,
		req.HashedRekordRequestV002.Signature.Content,
		req.HashedRekordRequestV002.Signature.Verifier.PublicKey.RawBytes)
	proof, err := f.log.Submit(context.Background(), &tlog.Entry{
		Kind:     tlog.KindRekorV2,
		LeafHash: tlog.LeafHash([]byte(canonical)),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	envelope := string(tlog.BuildSignedNote(p.Note.Text, p.Note.Sigs))
	if f.wrongOrigin || f.withExtension {
		envelope = f.modifiedEnvelope(p)
	}
	f.reply(w, p, envelope, canonical)
}

// modifiedEnvelope rebuilds the checkpoint text with the wrong origin, or
// with an extension line, keeping the log's signature line shape.
func (f *fakeRekor) modifiedEnvelope(p *tlog.Proof) string {
	cp := p.Checkpoint
	text := tlog.BuildCheckpointText("wrong.example.com", cp.Size, cp.RootHash)
	if !f.wrongOrigin {
		text = tlog.BuildCheckpointText(cp.Origin, cp.Size, cp.RootHash) + "x-tuf-example extension\n"
	}
	var logSig tlog.NoteSig
	for _, sig := range p.Note.Sigs {
		if sig.Name == cp.Origin {
			logSig = sig
		}
	}
	sig, err := f.logPriv.Sign(nil, []byte(text), crypto.Hash(0))
	if err != nil {
		f.t.Fatalf("signing: %v", err)
	}
	logSig.Body = sig
	return string(tlog.BuildSignedNote(text, []tlog.NoteSig{logSig}))
}

// reply writes the TransparencyLogEntry JSON in the live response shape.
func (f *fakeRekor) reply(w http.ResponseWriter, p *tlog.Proof, envelope, canonical string) {
	var index any = strconv.FormatUint(p.Index, 10)
	if f.indexAsNumber {
		index = p.Index
	}
	hashes := make([]string, 0, len(p.Path))
	for _, h := range p.Path {
		hashes = append(hashes, base64.StdEncoding.EncodeToString(h))
	}
	resp := map[string]any{
		"logIndex": index,
		"logId":    map[string]string{"keyId": "AAECAwQ="},
		"kindVersion": map[string]string{
			"kind":    "hashedrekord",
			"version": "0.0.2",
		},
		"integratedTime":   "0",
		"inclusionPromise": nil,
		"inclusionProof": map[string]any{
			"logIndex": index,
			"rootHash": base64.StdEncoding.EncodeToString(p.Checkpoint.RootHash),
			"treeSize": strconv.FormatUint(p.Checkpoint.Size, 10),
			"hashes":   hashes,
			"checkpoint": map[string]string{
				"envelope": envelope,
			},
		},
		"canonicalizedBody": base64.StdEncoding.EncodeToString([]byte(canonical)),
	}
	data, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(data)
}

// rekorTestRoot builds a root whose transparency_log field lists the fake's
// log key, its witness and the given submitter.
func rekorTestRoot(logPub, witPub ed25519.PublicKey, submitter *metadata.Key) *metadata.RootType {
	enabled := true
	threshold := int64(1)
	return &metadata.RootType{
		Type:               "root",
		SpecVersion:        "1.0",
		ConsistentSnapshot: true,
		Version:            1,
		Expires:            time.Now().Add(24 * time.Hour).Round(0).UTC(),
		Keys:               map[string]*metadata.Key{},
		Roles:              map[string]*metadata.Role{},
		TransparencyLog: &metadata.TransparencyLog{
			Enabled: &enabled,
			Logs: []metadata.Log{{
				Kind:  tlog.KindRekorV2,
				Vkeys: []string{vkeyString(testOrigin, tlog.SigTypeEd25519Note, logPub)},
				Witnesses: []metadata.Witness{
					{Name: testWitness, Vkeys: []string{vkeyString(testWitness, tlog.SigTypeEd25519Cosign, witPub)}},
				},
				WitnessThreshold: &threshold,
			}},
			Submitters: []*metadata.Key{submitter},
		},
	}
}

// newRekorSubmitter wires a submitter with a fresh ECDSA P-256 key to the
// fake at srv, through a configuration built from the root field. It also
// returns the submitter's metadata key, so a test can rebuild the root.
func newRekorSubmitter(t *testing.T, srv *httptest.Server, logPub, witPub ed25519.PublicKey) (*tlog.Submitter, *metadata.Key) {
	t.Helper()
	subPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	subKey, err := metadata.KeyFromPublicKey(subPriv.Public())
	if err != nil {
		t.Fatalf("KeyFromPublicKey: %v", err)
	}
	cfg, err := tlog.NewConfig(rekorTestRoot(logPub, witPub, subKey))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	lg, err := New(Options{BaseURL: srv.URL, Origin: testOrigin})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sub, err := tlog.NewSubmitter(cfg, lg, subKey, subPriv)
	if err != nil {
		t.Fatalf("NewSubmitter: %v", err)
	}
	return sub, subKey
}

func findProof(files map[string][]byte) []byte {
	for name, data := range files {
		if strings.HasSuffix(name, ".tlog-proof") {
			return data
		}
	}
	return nil
}

// TestRekorLogFileHappyPath runs the full repository direction against the
// fake: the request, the response parse, and the proof the existing
// verifier accepts unchanged.
func TestRekorLogFileHappyPath(t *testing.T) {
	f, srv := newFakeRekor(t)
	sub, subKey := newRekorSubmitter(t, srv, f.logPub, f.witPub)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	if ct := f.lastCT; ct != "application/json" {
		t.Errorf("request Content-Type = %q, want application/json", ct)
	}
	proof := findProof(files)
	if proof == nil {
		t.Fatal("LogFile returned no proof file")
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Checkpoint.Origin != testOrigin {
		t.Errorf("proof origin = %q, want %q", p.Checkpoint.Origin, testOrigin)
	}
	if len(p.Checkpoint.Extensions) != 0 {
		t.Errorf("proof checkpoint has %d extension lines", len(p.Checkpoint.Extensions))
	}
	if len(p.Extra) == 0 {
		t.Error("proof has no extra line")
	}
	if len(p.Note.Sigs) != 2 {
		t.Errorf("note has %d signature lines, want 2 (log and witness)", len(p.Note.Sigs))
	}
	// A fresh verifier over the same configuration accepts the proof.
	digest := sha256.Sum256([]byte(testFileContents))
	statement, err := tlog.BuildStatement("snapshot.json", 1, digest[:])
	if err != nil {
		t.Fatalf("BuildStatement: %v", err)
	}
	cfg, err := tlog.NewConfig(rekorTestRoot(f.logPub, f.witPub, subKey))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if err := tlog.NewVerifier(cfg).Verify(statement, "snapshot.json", 1, digest[:], proof); err != nil {
		t.Errorf("fresh verifier rejected the proof: %v", err)
	}
}

func TestRekorSubmitNon2xx(t *testing.T) {
	f, srv := newFakeRekor(t)
	f.failStatus = http.StatusServiceUnavailable
	f.failBody = "backend unavailable"
	sub, _ := newRekorSubmitter(t, srv, f.logPub, f.witPub)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile succeeded against a failing log")
	}
	for _, want := range []string{"503", "backend unavailable"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestRekorSubmitWrongOriginEnvelope(t *testing.T) {
	f, srv := newFakeRekor(t)
	f.wrongOrigin = true
	sub, _ := newRekorSubmitter(t, srv, f.logPub, f.witPub)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile accepted a checkpoint for another origin")
	}
	if !strings.Contains(err.Error(), "origin") {
		t.Errorf("error %q does not name the origin mismatch", err)
	}
}

func TestRekorSubmitEnvelopeWithExtension(t *testing.T) {
	f, srv := newFakeRekor(t)
	f.withExtension = true
	sub, _ := newRekorSubmitter(t, srv, f.logPub, f.witPub)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile accepted a checkpoint with extension lines")
	}
	if !strings.Contains(err.Error(), "extension") {
		t.Errorf("error %q does not name the extension lines", err)
	}
}

// TestRekorSubmitNumberLogIndex covers protojson's string encoding and the
// plain-number shape some rekor deployments emit.
func TestRekorSubmitNumberLogIndex(t *testing.T) {
	f, srv := newFakeRekor(t)
	f.indexAsNumber = true
	sub, _ := newRekorSubmitter(t, srv, f.logPub, f.witPub)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	if findProof(files) == nil {
		t.Fatal("LogFile returned no proof file")
	}
}

// fakeIdentity is a rekor serve-identity endpoint: it answers with a C2SP
// tlog-proof built over a memlog tree.
type fakeIdentity struct {
	withExtra bool
}

func newFakeIdentity(t *testing.T, withExtra bool) *httptest.Server {
	t.Helper()
	logPub, logPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ml, err := memlog.New(memlog.Options{
		Kind:    tlog.KindIdleafDraft,
		LogKeys: []memlog.Key{{Vkey: vkeyString(testOrigin, tlog.SigTypeEd25519Note, logPub), Signer: logPriv}},
	})
	if err != nil {
		t.Fatalf("memlog.New: %v", err)
	}
	handler := &fakeIdentity{withExtra: withExtra}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.serve(t, ml, w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *fakeIdentity) serve(t *testing.T, ml *memlog.Log, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != submitPath {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	var req struct {
		Message   string `json:"message"`
		PublicKey struct {
			PublicKey string `json:"publicKey"`
			Algorithm string `json:"algorithm"`
			Signature string `json:"signature"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad request body", http.StatusBadRequest)
		return
	}
	if req.PublicKey.Algorithm != "ML_DSA_44" {
		http.Error(w, "unsupported algorithm", http.StatusBadRequest)
		return
	}
	e, err := base64.StdEncoding.DecodeString(req.Message)
	if err != nil {
		http.Error(w, "bad message", http.StatusBadRequest)
		return
	}
	owner, err := base64.StdEncoding.DecodeString(req.PublicKey.PublicKey)
	if err != nil {
		http.Error(w, "bad public key", http.StatusBadRequest)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.PublicKey.Signature)
	if err != nil {
		http.Error(w, "bad signature", http.StatusBadRequest)
		return
	}
	// Verify the ML-DSA-44 signature over the idleaf message, as the log
	// does, then compute the leaf the idleaf-tlog format defines.
	oh := sha256.Sum256(append([]byte{0x06}, owner...))
	es := sha256.Sum256(e)
	prefix := append([]byte{0x01}, oh[:]...)
	prefix = append(prefix, es[:]...)
	msg := append([]byte("c2sp.org/idleaf-tlog"), 0x00)
	msg = append(msg, prefix...)
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), owner)
	if err != nil {
		http.Error(w, "bad key", http.StatusBadRequest)
		return
	}
	if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
		http.Error(w, "signature does not verify", http.StatusBadRequest)
		return
	}
	sigSum := sha256.Sum256(sig)
	leaf := append(append([]byte{}, prefix...), sigSum[:]...)
	proof, err := ml.Submit(context.Background(), &tlog.Entry{
		Kind:     tlog.KindIdleafDraft,
		LeafHash: tlog.LeafHash(leaf),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if f.withExtra {
		// Claims were present: the proof carries an extra line with
		// name-value pairs, which is not the submitter signature.
		header := "c2sp.org/tlog-proof@v1\n"
		rest := strings.TrimPrefix(string(proof), header)
		proof = []byte(header + "extra " +
			base64.StdEncoding.EncodeToString([]byte("identity:foo@bar.com\nissuer:https://fakeoidc")) + "\n" + rest)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(proof)
}

// idleafTestKey generates an ML-DSA-44 key pair and its TUF submitter key.
func idleafTestKey(t *testing.T) (crypto.Signer, *metadata.Key) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.Public().(*mldsa.PublicKey))
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	key := &metadata.Key{
		Type:   tlog.SubmitterTypeIdleafMLDSA,
		Scheme: tlog.SubmitterSchemeIdleafMLDSA44,
		Value:  metadata.KeyVal{PublicKey: string(pemKey)},
	}
	return priv, key
}

func testStatement(t *testing.T, path string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(testFileContents))
	statement, err := tlog.BuildStatement(path, 1, digest[:])
	if err != nil {
		t.Fatalf("BuildStatement: %v", err)
	}
	return statement
}

// testIdleafEntry signs a statement with an ML-DSA-44 key, the same way the
// kind table's BuildEntry does, so the fake's leaf recomputation matches.
func testIdleafEntry(t *testing.T, signer crypto.Signer, key *metadata.Key, statement []byte) *tlog.Entry {
	t.Helper()
	block, _ := pem.Decode([]byte(key.Value.PublicKey))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	owner := pub.(*mldsa.PublicKey).Bytes()
	oh := sha256.Sum256(append([]byte{0x06}, owner...))
	e := sha256.Sum256(statement)
	es := sha256.Sum256(e[:])
	prefix := append([]byte{0x01}, oh[:]...)
	prefix = append(prefix, es[:]...)
	msg := append([]byte("c2sp.org/idleaf-tlog"), 0x00)
	msg = append(msg, prefix...)
	sig, err := signer.Sign(rand.Reader, msg, nil)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	sigSum := sha256.Sum256(sig)
	return &tlog.Entry{
		Kind:         tlog.KindIdleafDraft,
		Statement:    statement,
		EntryID:      es[:],
		LeafHash:     tlog.LeafHash(append(append([]byte{}, prefix...), sigSum[:]...)),
		Extra:        sig,
		Signature:    sig,
		SubmitterKey: key,
	}
}

// TestIdentitySubmitInjectsExtra submits through NewIdentity against a
// proof with no extra line and checks the signature is injected as extra.
func TestIdentitySubmitInjectsExtra(t *testing.T) {
	srv := newFakeIdentity(t, false)
	signer, key := idleafTestKey(t)
	entry := testIdleafEntry(t, signer, key, testStatement(t, "snapshot.json"))
	lg, err := NewIdentity(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	proof, err := lg.Submit(context.Background(), entry)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if !bytes.Equal(p.Extra, entry.Extra) {
		t.Errorf("extra line is %d bytes, want the entry's %d-byte signature", len(p.Extra), len(entry.Extra))
	}
	if p.Checkpoint.Origin != testOrigin {
		t.Errorf("proof origin = %q, want %q", p.Checkpoint.Origin, testOrigin)
	}
}

// TestIdentitySubmitKeepsExtra checks a proof that already has an extra
// line is returned unchanged.
func TestIdentitySubmitKeepsExtra(t *testing.T) {
	srv := newFakeIdentity(t, true)
	signer, key := idleafTestKey(t)
	entry := testIdleafEntry(t, signer, key, testStatement(t, "snapshot.json"))
	lg, err := NewIdentity(Options{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	proof, err := lg.Submit(context.Background(), entry)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if bytes.Equal(p.Extra, entry.Extra) {
		t.Error("the served extra line was replaced")
	}
	if string(p.Extra) != "identity:foo@bar.com\nissuer:https://fakeoidc" {
		t.Errorf("extra line is %q, want the served claims", p.Extra)
	}
}

// TestRekorV2RequestShape checks the request body the kind export builds:
// the digest, signature and SPKI of the entry, under the scheme's names.
func TestRekorV2RequestShape(t *testing.T) {
	subPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	subKey, err := metadata.KeyFromPublicKey(subPriv.Public())
	if err != nil {
		t.Fatalf("KeyFromPublicKey: %v", err)
	}
	statement := testStatement(t, "snapshot.json")
	e := sha256.Sum256(statement)
	sig, err := ecdsa.SignASN1(rand.Reader, subPriv, e[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	entry := &tlog.Entry{
		Kind:         tlog.KindRekorV2,
		Statement:    statement,
		Extra:        sig,
		SubmitterKey: subKey,
	}
	body, err := tlog.RekorV2Request(entry)
	if err != nil {
		t.Fatalf("RekorV2Request: %v", err)
	}
	var req fakeRekorRequest
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatalf("the request body does not parse: %v", err)
	}
	spec := req.HashedRekordRequestV002
	if spec.Digest != base64.StdEncoding.EncodeToString(e[:]) {
		t.Errorf("digest is %q, want the base64 entry digest", spec.Digest)
	}
	if spec.Signature.Content != base64.StdEncoding.EncodeToString(sig) {
		t.Error("signature content is not the entry's signature")
	}
	if spec.Signature.Verifier.KeyDetails != "PKIX_ECDSA_P256_SHA_256" {
		t.Errorf("keyDetails = %q", spec.Signature.Verifier.KeyDetails)
	}
	block, _ := pem.Decode([]byte(subKey.Value.PublicKey))
	if spec.Signature.Verifier.PublicKey.RawBytes != base64.StdEncoding.EncodeToString(block.Bytes) {
		t.Error("rawBytes is not the submitter key's SPKI")
	}
	// A key of another kind is rejected.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edKey, err := metadata.KeyFromPublicKey(edPriv.Public())
	if err != nil {
		t.Fatalf("KeyFromPublicKey: %v", err)
	}
	_, err = tlog.RekorV2Request(&tlog.Entry{Statement: statement, SubmitterKey: edKey})
	if err == nil {
		t.Error("RekorV2Request accepted an ed25519 submitter key")
	}
	_, err = tlog.RekorV2Request(&tlog.Entry{Statement: statement})
	if err == nil {
		t.Error("RekorV2Request accepted an entry with no submitter key")
	}
}
