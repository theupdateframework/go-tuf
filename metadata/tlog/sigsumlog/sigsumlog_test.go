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

package sigsumlog

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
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

const testFileContents = "logged file contents for the fake sigsum log"

// fakeWitness is one witness of the fake log.
type fakeWitness struct {
	name string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

// fakeSigsum is a sigsum log protocol v1 endpoint over a memlog tree: the
// key=value wire format is under test, memlog is the crypto truth. Its
// tree-head and cosignature bytes are exactly what a real log emits,
// because memlog signs the note text sigsum signs and cosignatures over
// the five lines a sigsum cosigner signs. add-leaf answers 202 then 200;
// get-tree-head serves the committed head (once, the previous head, for
// the 404 retry test); get-inclusion-proof answers 404 until the leaf is
// in the requested tree size.
type fakeSigsum struct {
	t         *testing.T
	mem       *memlog.Log
	origin    string
	logPub    ed25519.PublicKey
	logPriv   ed25519.PrivateKey
	witnesses []fakeWitness

	srv *httptest.Server

	mu           sync.Mutex
	heads        []*tlog.Proof          // committed heads, in order
	leafProofs   map[string]*tlog.Proof // leaf hash hex -> proof at its size
	addCounts    map[string]int
	staleNext    bool // serve the previous head once
	badSig       bool // corrupt the served tree-head signature
	rateLimited  bool
	dropCosigs   bool // serve tree heads with no cosignature lines
	failTreeHead int  // answer this many tree-head requests with 503 first
	noCommit     bool // never commit an add-leaf: always answer 202
	treeHeads    int
	lastAddBody  string
	lastHeadBody string
}

func newFakeSigsum(t *testing.T, witnesses int) *fakeSigsum {
	t.Helper()
	logPub, logPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sum := sha256.Sum256(logPub)
	origin := treeNamePrefix + hex.EncodeToString(sum[:])
	f := &fakeSigsum{
		t:          t,
		origin:     origin,
		logPub:     logPub,
		logPriv:    logPriv,
		leafProofs: map[string]*tlog.Proof{},
		addCounts:  map[string]int{},
	}
	var memWitnesses []memlog.Witness
	for i := 0; i < witnesses; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		name := fmt.Sprintf("witness%d.test.example", i+1)
		f.witnesses = append(f.witnesses, fakeWitness{name: name, pub: pub, priv: priv})
		memWitnesses = append(memWitnesses, memlog.Witness{
			Name: name,
			Keys: []memlog.Key{{Vkey: vkeyString(name, tlog.SigTypeEd25519Cosign, pub), Signer: priv}},
		})
	}
	threshold := 0
	if witnesses > 0 {
		threshold = witnesses
	}
	f.mem, err = memlog.New(memlog.Options{
		Kind:             tlog.KindSigsumV1,
		LogKeys:          []memlog.Key{{Vkey: vkeyString(origin, tlog.SigTypeEd25519Note, logPub), Signer: logPriv}},
		Witnesses:        memWitnesses,
		WitnessThreshold: threshold,
	})
	if err != nil {
		t.Fatalf("memlog.New: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-leaf", f.handleAddLeaf)
	mux.HandleFunc("GET /get-tree-head", f.handleTreeHead)
	mux.HandleFunc("GET /get-inclusion-proof/", f.handleInclusionProof)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	f.srv = srv
	return f
}

// commitDummy pre-adds an unrelated leaf, so the tree is not empty and
// heads grow beyond size 1.
func (f *fakeSigsum) commitDummy() {
	f.t.Helper()
	leaf := make([]byte, 32)
	if _, err := rand.Read(leaf); err != nil {
		f.t.Fatalf("rand.Read: %v", err)
	}
	if err := f.commit(leaf); err != nil {
		f.t.Fatalf("commitDummy: %v", err)
	}
}

// commit appends a leaf to the tree and records its proof.
func (f *fakeSigsum) commit(leafHash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hex.EncodeToString(leafHash)
	if _, ok := f.leafProofs[key]; ok {
		return nil
	}
	proof, err := f.mem.Submit(context.Background(), &tlog.Entry{Kind: tlog.KindSigsumV1, LeafHash: leafHash})
	if err != nil {
		return err
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		return err
	}
	f.heads = append(f.heads, p)
	f.leafProofs[key] = p
	return nil
}

// computeLeafHash applies the TAP's sigsum-v1 formula to the wire values.
func computeLeafHash(checksum, sig, pub []byte) []byte {
	keyHash := sha256.Sum256(pub)
	leaf := append(append(append([]byte{0x00}, checksum...), sig...), keyHash[:]...)
	sum := sha256.Sum256(leaf)
	return sum[:]
}

func (f *fakeSigsum) handleAddLeaf(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read failed", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.lastAddBody = string(body)
	rateLimited := f.rateLimited
	f.mu.Unlock()
	if rateLimited {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprint(w, "quota exceeded")
		return
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			http.Error(w, "bad line", http.StatusBadRequest)
			return
		}
		fields[k] = v
	}
	message, err1 := hex.DecodeString(fields["message"])
	sig, err2 := hex.DecodeString(fields["signature"])
	pub, err3 := hex.DecodeString(fields["public_key"])
	if err1 != nil || err2 != nil || err3 != nil || len(message) != sha256.Size ||
		len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		http.Error(w, "bad fields", http.StatusBadRequest)
		return
	}
	checksum := sha256.Sum256(message)
	leafMsg := append([]byte("sigsum.org/v1/tree-leaf"), 0x00)
	leafMsg = append(leafMsg, checksum[:]...)
	if !ed25519.Verify(pub, leafMsg, sig) {
		http.Error(w, "bad leaf signature", http.StatusForbidden)
		return
	}
	key := hex.EncodeToString(message)
	f.mu.Lock()
	f.addCounts[key]++
	count := f.addCounts[key]
	noCommit := f.noCommit
	f.mu.Unlock()
	if noCommit || count < 2 {
		// Accepted but not committed: the log will include the leaf in a
		// later tree head.
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprint(w, "accepted")
		return
	}
	if err := f.commit(computeLeafHash(checksum[:], sig, pub)); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "committed")
}

func (f *fakeSigsum) lastHeadLocked() *tlog.Proof {
	if len(f.heads) == 0 {
		return nil
	}
	return f.heads[len(f.heads)-1]
}

func (f *fakeSigsum) handleTreeHead(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	if f.failTreeHead > 0 {
		f.failTreeHead--
		f.treeHeads++
		f.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprint(w, "temporarily unavailable")
		return
	}
	f.treeHeads++
	head := f.lastHeadLocked()
	staleNext, staleHead := f.staleNext, len(f.heads) >= 2
	dropCosigs := f.dropCosigs
	badSig := f.badSig
	if staleNext && staleHead {
		head = f.heads[len(f.heads)-2]
		f.staleNext = false
	}
	f.mu.Unlock()
	if head == nil {
		http.Error(w, "no tree head", http.StatusNotFound)
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "size=%d\n", head.Checkpoint.Size)
	b.WriteString("root_hash=" + hex.EncodeToString(head.Checkpoint.RootHash) + "\n")
	sig := append([]byte{}, f.headSignature(head)...)
	if badSig {
		sig[0] ^= 0xff
	}
	b.WriteString("signature=" + hex.EncodeToString(sig) + "\n")
	if !dropCosigs {
		for _, line := range f.cosigLines(head) {
			b.WriteString("cosignature=" + line + "\n")
		}
	}
	f.mu.Lock()
	f.lastHeadBody = b.String()
	f.mu.Unlock()
	_, _ = w.Write([]byte(b.String()))
}

// headSignature returns the log's 64-byte tree-head signature: the body of
// the note's 0x01 line, which is over the checkpoint text sigsum signs.
func (f *fakeSigsum) headSignature(head *tlog.Proof) []byte {
	for _, sig := range head.Note.Sigs {
		if sig.Name == f.origin {
			return sig.Body
		}
	}
	f.t.Fatalf("the memlog note has no log line for %q", f.origin)
	return nil
}

// cosigLines renders the witness cosignatures of a head in the wire form:
// "<hex SHA-256(key)> <decimal timestamp> <hex signature>".
func (f *fakeSigsum) cosigLines(head *tlog.Proof) []string {
	var lines []string
	for _, sig := range head.Note.Sigs {
		if sig.Name == f.origin {
			continue
		}
		for _, wit := range f.witnesses {
			if wit.name != sig.Name {
				continue
			}
			if len(sig.Body) != 8+ed25519.SignatureSize {
				f.t.Fatalf("witness %q cosignature body is %d bytes", wit.name, len(sig.Body))
			}
			keyHash := sha256.Sum256(wit.pub)
			lines = append(lines, hex.EncodeToString(keyHash[:])+" "+
				strconv.FormatInt(int64(binary.BigEndian.Uint64(sig.Body[:8])), 10)+" "+
				hex.EncodeToString(sig.Body[8:]))
		}
	}
	return lines
}

func (f *fakeSigsum) handleInclusionProof(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/get-inclusion-proof/")
	sizeText, hashText, ok := strings.Cut(rest, "/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	size, err := strconv.ParseUint(sizeText, 10, 64)
	if err != nil {
		http.Error(w, "bad size", http.StatusBadRequest)
		return
	}
	leafHash, err := hex.DecodeString(hashText)
	if err != nil || len(leafHash) != sha256.Size {
		http.Error(w, "bad leaf hash", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	proof := f.leafProofs[hex.EncodeToString(leafHash)]
	f.mu.Unlock()
	// 404 while the leaf is not in a tree of the requested size.
	if proof == nil || proof.Checkpoint.Size != size {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "not found")
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "leaf_index=%d\n", proof.Index)
	for _, h := range proof.Path {
		b.WriteString("node_hash=" + hex.EncodeToString(h) + "\n")
	}
	_, _ = w.Write([]byte(b.String()))
}

// sigsumTestRoot builds a root whose transparency_log field lists the fake's
// log key, the listed witnesses and the given submitter.
func sigsumTestRoot(logPub ed25519.PublicKey, listed []fakeWitness, threshold int64,
	submitter *metadata.Key) *metadata.RootType {
	enabled := true
	log := metadata.Log{
		Kind:             tlog.KindSigsumV1,
		Vkeys:            []string{vkeyString(logOriginOf(logPub), tlog.SigTypeEd25519Note, logPub)},
		Witnesses:        []metadata.Witness{},
		WitnessThreshold: &threshold,
	}
	for _, wit := range listed {
		log.Witnesses = append(log.Witnesses, metadata.Witness{
			Name:  wit.name,
			Vkeys: []string{vkeyString(wit.name, tlog.SigTypeEd25519Cosign, wit.pub)},
		})
	}
	return &metadata.RootType{
		Type:               "root",
		SpecVersion:        "1.0",
		ConsistentSnapshot: true,
		Version:            1,
		Expires:            time.Now().Add(24 * time.Hour).Round(0).UTC(),
		Keys:               map[string]*metadata.Key{},
		Roles:              map[string]*metadata.Role{},
		TransparencyLog: &metadata.TransparencyLog{
			Enabled:    &enabled,
			Logs:       []metadata.Log{log},
			Submitters: []*metadata.Key{submitter},
		},
	}
}

func logOriginOf(logPub ed25519.PublicKey) string {
	sum := sha256.Sum256(logPub)
	return treeNamePrefix + hex.EncodeToString(sum[:])
}

// newSigsumSubmitter wires a submitter with a fresh Ed25519 key to the fake
// through a configuration listing the log key and the listed witnesses.
func newSigsumSubmitter(t *testing.T, f *fakeSigsum, listed []fakeWitness, threshold int64) (*tlog.Submitter, *metadata.Key) {
	t.Helper()
	lg := newSigsumLog(t, f, listed)
	return newSigsumSubmitterWithLog(t, f, listed, threshold, lg)
}

// newSigsumLog builds the log client for the fake with a short poll
// interval, without a submitter around it.
func newSigsumLog(t *testing.T, f *fakeSigsum, listed []fakeWitness) *Log {
	t.Helper()
	var opts []Witness
	for _, wit := range listed {
		opts = append(opts, Witness{Name: wit.name, Key: wit.pub})
	}
	lg, err := New(Options{
		BaseURL:      f.srv.URL,
		LogKey:       f.logPub,
		Witnesses:    opts,
		PollInterval: 10 * time.Millisecond,
		Deadline:     250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return lg
}

// newSigsumSubmitterWithLog is newSigsumSubmitter with the log chosen by
// the caller, so a test can wrap it.
func newSigsumSubmitterWithLog(t *testing.T, f *fakeSigsum, listed []fakeWitness, threshold int64, lg tlog.Log) (*tlog.Submitter, *metadata.Key) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	subKey, err := metadata.KeyFromPublicKey(pub)
	if err != nil {
		t.Fatalf("KeyFromPublicKey: %v", err)
	}
	cfg, err := tlog.NewConfig(sigsumTestRoot(f.logPub, listed, threshold, subKey))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	sub, err := tlog.NewSubmitter(cfg, lg, subKey, priv)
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

// TestSigsumLogFileHappyPath runs the full repository direction against the
// fake: the 202-then-200 add-leaf, the tree-head polling, the cosignature
// conversion and a proof the existing verifier accepts unchanged.
func TestSigsumLogFileHappyPath(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.commitDummy()
	sub, subKey := newSigsumSubmitter(t, f, f.witnesses, 2)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	if strings.Contains(f.lastAddBody, "&") {
		t.Errorf("add-leaf body joins fields with &: %q", f.lastAddBody)
	}
	proof := findProof(files)
	if proof == nil {
		t.Fatal("LogFile returned no proof file")
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Checkpoint.Origin != f.origin {
		t.Errorf("proof origin = %q, want %q", p.Checkpoint.Origin, f.origin)
	}
	if p.Checkpoint.Size != 2 {
		t.Errorf("proof checkpoint size = %d, want 2", p.Checkpoint.Size)
	}
	if len(p.Path) == 0 {
		t.Error("proof has an empty path for a tree of size 2")
	}
	if len(p.Note.Sigs) != 4 {
		t.Errorf("note has %d signature lines, want 4 (log and 3 witnesses)", len(p.Note.Sigs))
	}
	// The cosignature bodies are timestamp || signature, and the note text
	// is the sigsum note text.
	for _, sig := range p.Note.Sigs {
		if sig.Name == f.origin {
			if len(sig.Body) != ed25519.SignatureSize {
				t.Errorf("log line body is %d bytes, want 64", len(sig.Body))
			}
			continue
		}
		if len(sig.Body) != 8+ed25519.SignatureSize {
			t.Errorf("witness %q body is %d bytes, want 72", sig.Name, len(sig.Body))
		}
	}
	// A fresh verifier over the same configuration accepts the proof.
	digest := sha256.Sum256([]byte(testFileContents))
	statement, err := tlog.BuildStatement("snapshot.json", 1, digest[:])
	if err != nil {
		t.Fatalf("BuildStatement: %v", err)
	}
	cfg, err := tlog.NewConfig(sigsumTestRoot(f.logPub, f.witnesses, 2, subKey))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if err := tlog.NewVerifier(cfg).Verify(statement, "snapshot.json", 1, digest[:], proof); err != nil {
		t.Errorf("fresh verifier rejected the proof: %v", err)
	}
}

// TestSigsumBadTreeHeadSignature checks a corrupt tree-head signature is
// rejected rather than turned into a proof.
func TestSigsumBadTreeHeadSignature(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.commitDummy()
	f.badSig = true
	sub, _ := newSigsumSubmitter(t, f, f.witnesses, 2)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile accepted an unverifiable tree head")
	}
	if !strings.Contains(err.Error(), "tree head signature") {
		t.Errorf("error %q does not name the tree-head signature", err)
	}
}

// TestSigsumInclusionRetryAfter404 serves a stale tree head once, so the
// first get-inclusion-proof request hits 404 and the client retries with a
// newer head.
func TestSigsumInclusionRetryAfter404(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.commitDummy()
	f.commitDummy()
	f.staleNext = true
	sub, _ := newSigsumSubmitter(t, f, f.witnesses, 2)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	if findProof(files) == nil {
		t.Fatal("LogFile returned no proof file")
	}
	if f.treeHeads < 2 {
		t.Errorf("the client took %d tree heads, want at least 2", f.treeHeads)
	}
}

// TestSigsumWitnessConversionDropsUnmapped lists two of the fake's three
// witnesses and checks the third cosignature is dropped from the note.
func TestSigsumWitnessConversionDropsUnmapped(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.commitDummy()
	sub, _ := newSigsumSubmitter(t, f, f.witnesses[:2], 2)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	proof := findProof(files)
	if proof == nil {
		t.Fatal("LogFile returned no proof file")
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if got := strings.Count(f.lastHeadBody, "cosignature="); got != 3 {
		t.Errorf("the log served %d cosignature lines, want 3", got)
	}
	if len(p.Note.Sigs) != 3 {
		t.Fatalf("note has %d signature lines, want 3 (log and 2 listed witnesses)", len(p.Note.Sigs))
	}
	names := map[string]bool{}
	for _, sig := range p.Note.Sigs {
		names[sig.Name] = true
	}
	if names[f.witnesses[2].name] {
		t.Errorf("the unlisted witness %q cosignature was not dropped", f.witnesses[2].name)
	}
	for _, wit := range f.witnesses[:2] {
		if !names[wit.name] {
			t.Errorf("the listed witness %q has no cosignature line", wit.name)
		}
	}
}

// TestSigsumSizeOneLocalInclusion checks a single-leaf tree: the leaf is
// included at index 0 with an empty path, checked locally.
func TestSigsumSizeOneLocalInclusion(t *testing.T) {
	f := newFakeSigsum(t, 3)
	sub, _ := newSigsumSubmitter(t, f, f.witnesses, 2)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	proof := findProof(files)
	if proof == nil {
		t.Fatal("LogFile returned no proof file")
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Checkpoint.Size != 1 {
		t.Errorf("proof checkpoint size = %d, want 1", p.Checkpoint.Size)
	}
	if p.Index != 0 {
		t.Errorf("proof index = %d, want 0", p.Index)
	}
	if len(p.Path) != 0 {
		t.Errorf("proof path has %d hashes, want 0", len(p.Path))
	}
}

// TestSigsumRateLimited checks the 429 answer is an error naming rate
// limiting.
func TestSigsumRateLimited(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.rateLimited = true
	sub, _ := newSigsumSubmitter(t, f, f.witnesses, 2)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile succeeded against a rate-limiting log")
	}
	if !strings.Contains(err.Error(), "429") || !strings.Contains(err.Error(), "rate-limited") {
		t.Errorf("error %q does not name rate limiting", err)
	}
}

// captureLog records what the wrapped Log returned, so a test can inspect
// the proof LogFile went on to reject.
type captureLog struct {
	tlog.Log
	proof []byte
	err   error
}

func (c *captureLog) Submit(ctx context.Context, entry *tlog.Entry) ([]byte, error) {
	c.proof, c.err = c.Log.Submit(ctx, entry)
	return c.proof, c.err
}

// clockAfterAddLeaf returns a clock that reports base for the calls before
// the n-th and base+jump from the n-th on. The Submit flow calls now() at
// entry and once per add-leaf retry, so a jump on the third call lets the
// leaf commit and then expires the deadline inside the poll loop.
func clockAfterAddLeaf(base time.Time, jump time.Duration) func() time.Time {
	calls := 0
	return func() time.Time {
		calls++
		if calls < 3 {
			return base
		}
		return base.Add(jump)
	}
}

// TestSigsumDeadlineExpiryWithLeafIncluded checks the deadline semantics:
// with the leaf in a tree head but no witness cosignature ever served, the
// log returns the held proof at the deadline, and LogFile rejects it
// because the witness threshold is unmet.
func TestSigsumDeadlineExpiryWithLeafIncluded(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.commitDummy()
	f.dropCosigs = true
	lg := newSigsumLog(t, f, f.witnesses)
	lg.now = clockAfterAddLeaf(time.Now(), time.Hour)
	cap := &captureLog{Log: lg}
	sub, _ := newSigsumSubmitterWithLog(t, f, f.witnesses, 2, cap)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile accepted a proof whose witness threshold is unmet")
	}
	if cap.err != nil {
		t.Fatalf("the log returned an error instead of the held proof: %v", cap.err)
	}
	p, err := tlog.ParseProof(cap.proof)
	if err != nil {
		t.Fatalf("the held proof does not parse: %v", err)
	}
	if len(p.Note.Sigs) != 1 {
		t.Errorf("held proof has %d signature lines, want 1 (the log's)", len(p.Note.Sigs))
	}
}

// TestSigsumDeadlineExpiryUncommitted checks that a log which accepts but
// never commits the leaf ends in an error at the deadline.
func TestSigsumDeadlineExpiryUncommitted(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.noCommit = true
	lg := newSigsumLog(t, f, f.witnesses)
	lg.now = clockAfterAddLeaf(time.Now(), time.Hour)
	sub, _ := newSigsumSubmitterWithLog(t, f, f.witnesses, 2, lg)
	_, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err == nil {
		t.Fatal("LogFile succeeded against a log that never commits the leaf")
	}
	if !strings.Contains(err.Error(), "did not commit the leaf") {
		t.Errorf("error %q does not name the uncommitted leaf", err)
	}
}

// TestSigsumTransientErrorDuringPolling checks the poll loop survives
// failing get-tree-head answers while the deadline has not passed.
func TestSigsumTransientErrorDuringPolling(t *testing.T) {
	f := newFakeSigsum(t, 3)
	f.commitDummy()
	f.failTreeHead = 2
	sub, _ := newSigsumSubmitter(t, f, f.witnesses, 2)
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte(testFileContents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	if findProof(files) == nil {
		t.Fatal("LogFile returned no proof file")
	}
	if f.treeHeads < 3 {
		t.Errorf("the client took %d tree heads, want at least 3 (2 failed, 1 good)", f.treeHeads)
	}
}

// TestParseTreeHeadStrictness covers the response grammar: a missing size,
// duplicate cosignature key hashes and non-canonical decimals are errors.
func TestParseTreeHeadStrictness(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sum := sha256.Sum256(pub)
	keyHash := hex.EncodeToString(sum[:])
	sig := hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	root := hex.EncodeToString(make([]byte, sha256.Size))
	valid := "size=5\nroot_hash=" + root + "\nsignature=" + sig +
		"\ncosignature=" + keyHash + " 1700000000 " + sig + "\n"
	if _, err := parseTreeHead([]byte(valid)); err != nil {
		t.Fatalf("valid tree head rejected: %v", err)
	}
	tests := []struct {
		name string
		body string
	}{
		{"no size", "root_hash=" + root + "\nsignature=" + sig + "\n"},
		{"size 0 not allowed to be implicit, empty", "size=\nroot_hash=" + root + "\nsignature=" + sig + "\n"},
		{"size with leading zero", "size=05\nroot_hash=" + root + "\nsignature=" + sig + "\n"},
		{"size with sign", "size=+5\nroot_hash=" + root + "\nsignature=" + sig + "\n"},
		{"size above 2^63-1", "size=9223372036854775808\nroot_hash=" + root + "\nsignature=" + sig + "\n"},
		{"duplicate cosignature key hash", valid + "cosignature=" + keyHash + " 1700000001 " + sig + "\n"},
		{"timestamp with leading zero", "size=5\nroot_hash=" + root + "\nsignature=" + sig + "\ncosignature=" + keyHash + " 01 " + sig + "\n"},
		{"timestamp with sign", "size=5\nroot_hash=" + root + "\nsignature=" + sig + "\ncosignature=" + keyHash + " +1 " + sig + "\n"},
	}
	for _, tc := range tests {
		if _, err := parseTreeHead([]byte(tc.body)); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}
