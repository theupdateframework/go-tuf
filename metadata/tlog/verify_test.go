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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// verifierFixture holds everything one verification test needs: a config,
// the matching signers, and a way to sign the submitter extra line.
type verifierFixture struct {
	cfg      *Config
	kind     Kind
	origin   string
	logKeys  []tKey
	witKeys  []tKey
	submitKs []*SubmitterKey

	// signExtra signs the statement with the submitter key per the kind.
	signExtra func(t *testing.T, statement []byte) []byte
}

// newVerifierFixture builds a one-log configuration of the given kind with
// one log key (0x01), one witness (0x04, threshold 1) and one submitter.
func newVerifierFixture(t *testing.T, kindName string) *verifierFixture {
	t.Helper()
	kind := mustKind(t, kindName)
	f := &verifierFixture{kind: kind}
	var field *metadata.TransparencyLog
	var submitter *metadata.Key
	switch kindName {
	case KindRekorV2:
		known := newRekorTestField(t)
		f.origin, f.logKeys, f.witKeys = known.origin, []tKey{known.logKey}, []tKey{known.witness}
		submitter = known.submitter
		priv := known.submitterKey
		f.signExtra = func(t *testing.T, statement []byte) []byte {
			t.Helper()
			info := rekorSchemes[SubmitterSchemeECDSAP384]
			e := rekorEntryDigest(statement, info)
			sig, err := priv.Sign(rand.Reader, e, info.hash)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			return sig
		}
	case KindSigsumV1:
		logPub, logPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(logPub)
		f.origin = "sigsum.org/v1/tree/" + hex.EncodeToString(sum[:])
		f.logKeys = []tKey{{name: f.origin, sigType: SigTypeEd25519Note, pub: logPub, signer: logPriv}}
		witKey := newEd25519TKey(t, witnessName, SigTypeEd25519Cosign)
		f.witKeys = []tKey{witKey}
		var subPriv ed25519.PrivateKey
		submitter, subPriv = newEd25519Submitter(t)
		f.signExtra = func(t *testing.T, statement []byte) []byte {
			t.Helper()
			_, msg := sigsumLeafMessage(statement)
			sig, err := subPriv.Sign(rand.Reader, msg, crypto.Hash(0))
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			return sig
		}
	case KindIdleafDraft:
		logPub, logPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.origin = "pq-log.example.org"
		f.logKeys = []tKey{{name: f.origin, sigType: SigTypeEd25519Note, pub: logPub, signer: logPriv}}
		f.witKeys = []tKey{newEd25519TKey(t, witnessName, SigTypeEd25519Cosign)}
		var subPriv *mldsa.PrivateKey
		submitter, subPriv = newMLDSASubmitter(t)
		// owner is set below, from the configuration's parsed key.
		var owner []byte
		f.signExtra = func(t *testing.T, statement []byte) []byte {
			t.Helper()
			_, prefix := idleafPrefix(owner, statement)
			sig, err := subPriv.Sign(rand.Reader, idleafMessage(prefix), nil)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			return sig
		}
		defer func() { owner = f.cfg.submitters[0].owner }()
	default:
		t.Fatalf("unknown kind %s", kindName)
	}
	field = &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             kindName,
			Vkeys:            vkeyTexts(f.logKeys),
			Witnesses:        []metadata.Witness{{Name: witnessName, Vkeys: vkeyTexts(f.witKeys)}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{submitter},
	}
	cfg, err := NewConfig(newRoot(field, nil))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	f.cfg = cfg
	f.submitKs = append(f.submitKs, cfg.submitters...)
	return f
}

func mustKind(t *testing.T, name string) Kind {
	t.Helper()
	kind, ok := KindByName(name)
	if !ok {
		t.Fatalf("kind %s not supported", name)
	}
	return kind
}

func vkeyTexts(keys []tKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.vkeyText())
	}
	return out
}

// buildFixtureProof signs the statement and returns the proof bytes the
// configuration accepts, as memlog would produce them.
func buildFixtureProof(t *testing.T, f *verifierFixture, statement []byte) []byte {
	t.Helper()
	extra := f.signExtra(t, statement)
	leaf, err := f.kind.VerifyLeaf(statement, extra, f.submitKs)
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	tree := NewTree()
	index := tree.Append(leaf)
	note := mustSignCheckpointNote(t, f.logKeys, f.witKeys, f.origin, tree.Size(), tree.RootHash(), time.Now().Unix())
	return BuildProof(extra, index, tree.InclusionProof(index), BuildSignedNote(note.Text, note.Sigs))
}

func TestVerifierHappyPathPerKind(t *testing.T) {
	for _, kindName := range []string{KindRekorV2, KindSigsumV1, KindIdleafDraft} {
		t.Run(kindName, func(t *testing.T) {
			f := newVerifierFixture(t, kindName)
			statement := verifierStatement(t, "happy path file", 4)
			proof := buildFixtureProof(t, f, statement)
			v := NewVerifier(f.cfg)
			if err := v.Verify(statement, "snapshot.json", 4, digestOf(statement), proof); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
}

func TestVerifierStep3UnparseableProof(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	broken := append([]byte{}, proof...)
	broken[0] ^= 1
	v := NewVerifier(f.cfg)
	err := v.Verify(statement, "snapshot.json", 1, digestOf(statement), broken)
	if err == nil || !strings.Contains(err.Error(), "step 3") {
		t.Errorf("error = %v, want a step 3 failure", err)
	}
}

func TestVerifierStep4UnknownOrigin(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	parsed, err := ParseProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	// A checkpoint from another log: the origin is not listed.
	cp := *parsed.Checkpoint
	cp.Origin = "other.example.com"
	text := BuildCheckpointText(cp.Origin, cp.Size, cp.RootHash)
	badProof := BuildProof(parsed.Extra, parsed.Index, parsed.Path, BuildSignedNote(text, parsed.Note.Sigs))
	v := NewVerifier(f.cfg)
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), badProof)
	if err == nil || !strings.Contains(err.Error(), "step 4") || !strings.Contains(err.Error(), "other.example.com") {
		t.Errorf("error = %v, want a step 4 failure naming the origin", err)
	}
}

func TestVerifierStep4UnsupportedKind(t *testing.T) {
	// The origin belongs to a log of a kind this client does not support.
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	originField := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             "log-v9",
			Vkeys:            vkeyTexts(f.logKeys),
			Witnesses:        []metadata.Witness{{Name: witnessName, Vkeys: vkeyTexts(f.witKeys)}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{{Type: "ed25519", Scheme: "ed25519", Value: metadata.KeyVal{PublicKey: "abc"}}},
	}
	cfg, err := NewConfig(newRoot(originField, nil))
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(cfg)
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), proof)
	if err == nil || !strings.Contains(err.Error(), "step 4") {
		t.Errorf("error = %v, want a step 4 failure", err)
	}
}

func TestVerifierStep4NoLogSignature(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	parsed, err := ParseProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	// Drop the log signature line: keep only the witness cosignature.
	var witnessSigs []NoteSig
	for _, sig := range parsed.Note.Sigs {
		if sig.Name != f.origin {
			witnessSigs = append(witnessSigs, sig)
		}
	}
	if len(witnessSigs) == 0 {
		t.Fatal("test bug: no witness signature found")
	}
	badProof := BuildProof(parsed.Extra, parsed.Index, parsed.Path, BuildSignedNote(parsed.Note.Text, witnessSigs))
	v := NewVerifier(f.cfg)
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), badProof)
	if err == nil || !strings.Contains(err.Error(), "step 4") {
		t.Errorf("error = %v, want a step 4 failure", err)
	}
}

func TestVerifierStep4TamperedLogSignature(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	parsed, err := ParseProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	sigs := append([]NoteSig{}, parsed.Note.Sigs...)
	for i := range sigs {
		if sigs[i].Name == f.origin {
			sigs[i].Body = append([]byte{}, sigs[i].Body...)
			sigs[i].Body[len(sigs[i].Body)-1] ^= 1
		}
	}
	badProof := BuildProof(parsed.Extra, parsed.Index, parsed.Path, BuildSignedNote(parsed.Note.Text, sigs))
	v := NewVerifier(f.cfg)
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), badProof)
	if err == nil || !strings.Contains(err.Error(), "step 4") {
		t.Errorf("error = %v, want a step 4 failure", err)
	}
}

func TestVerifierStep5ThresholdUnmet(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	parsed, err := ParseProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	// Drop the witness cosignature: keep only the log signature.
	var logSigs []NoteSig
	for _, sig := range parsed.Note.Sigs {
		if sig.Name == f.origin {
			logSigs = append(logSigs, sig)
		}
	}
	if len(logSigs) == 0 {
		t.Fatal("test bug: no log signature found")
	}
	badProof := BuildProof(parsed.Extra, parsed.Index, parsed.Path, BuildSignedNote(parsed.Note.Text, logSigs))
	v := NewVerifier(f.cfg)
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), badProof)
	if err == nil || !strings.Contains(err.Error(), "step 5") {
		t.Errorf("error = %v, want a step 5 failure", err)
	}
}

func TestVerifierStep6BadExtra(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	parsed, err := ParseProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	// A signature by another key: no supported submitter key verifies it,
	// so the leaf hash cannot be computed.
	otherPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	info := rekorSchemes[SubmitterSchemeECDSAP384]
	e := rekorEntryDigest(statement, info)
	otherExtra, err := otherPriv.Sign(rand.Reader, e, info.hash)
	if err != nil {
		t.Fatal(err)
	}
	badProof := BuildProof(otherExtra, parsed.Index, parsed.Path,
		BuildSignedNote(parsed.Note.Text, parsed.Note.Sigs))
	v := NewVerifier(f.cfg)
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), badProof)
	if err == nil || !strings.Contains(err.Error(), "step 6") {
		t.Errorf("error = %v, want a step 6 failure", err)
	}
}

func TestVerifierStep6WrongStatement(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	proof := buildFixtureProof(t, f, statement)
	// Verify the proof against a statement for another file.
	other := verifierStatement(t, "a different file", 1)
	v := NewVerifier(f.cfg)
	err := v.Verify(other, "targets/other.json", 1, digestOf(other), proof)
	if err == nil || !strings.Contains(err.Error(), "step 6") {
		t.Errorf("error = %v, want a step 6 failure", err)
	}
}

func TestVerifierStep7TamperedInclusion(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	// A two-leaf tree, so the proof has a path element to flip.
	extra := f.signExtra(t, statement)
	leaf, err := f.kind.VerifyLeaf(statement, extra, f.submitKs)
	if err != nil {
		t.Fatal(err)
	}
	tree := NewTree()
	index := tree.Append(leaf)
	tree.Append(LeafHash([]byte("a second entry")))
	path := tree.InclusionProof(index)
	if len(path) == 0 {
		t.Fatal("test bug: empty path")
	}
	note := mustSignCheckpointNote(t, f.logKeys, f.witKeys, f.origin, tree.Size(), tree.RootHash(), time.Now().Unix())
	goodProof := BuildProof(extra, index, path, BuildSignedNote(note.Text, note.Sigs))
	v := NewVerifier(f.cfg)
	if err := v.Verify(statement, "snapshot.json", 1, digestOf(statement), goodProof); err != nil {
		t.Fatalf("the unmodified proof must verify: %v", err)
	}
	flipped := append([]byte{}, path[len(path)-1]...)
	flipped[0] ^= 1
	path[len(path)-1] = flipped
	badProof := BuildProof(extra, index, path, BuildSignedNote(note.Text, note.Sigs))
	err = v.Verify(statement, "snapshot.json", 1, digestOf(statement), badProof)
	if err == nil || !strings.Contains(err.Error(), "step 7") {
		t.Errorf("error = %v, want a step 7 failure", err)
	}
}

func TestVerifierStep7WrongRootHash(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	digest := digestOf(statement)
	// Build a proof whose checkpoint commits to a different tree root:
	// every signature is valid, but inclusion fails.
	extra := f.signExtra(t, statement)
	leaf, err := f.kind.VerifyLeaf(statement, extra, f.submitKs)
	if err != nil {
		t.Fatal(err)
	}
	tree := NewTree()
	index := tree.Append(leaf)
	bogusRoot := append([]byte{}, tree.RootHash()...)
	bogusRoot[0] ^= 1
	note := mustSignCheckpointNote(t, f.logKeys, f.witKeys, f.origin, tree.Size(), bogusRoot, time.Now().Unix())
	proof := BuildProof(extra, index, tree.InclusionProof(index), BuildSignedNote(note.Text, note.Sigs))
	v := NewVerifier(f.cfg)
	err = v.Verify(statement, "snapshot.json", 1, digest, proof)
	if err == nil || !strings.Contains(err.Error(), "step 7") {
		t.Errorf("error = %v, want a step 7 failure", err)
	}
}

func TestVerifierRejectsFutureCosignature(t *testing.T) {
	f := newVerifierFixture(t, KindRekorV2)
	statement := verifierStatement(t, "verifier test file", 1)
	digest := digestOf(statement)
	extra := f.signExtra(t, statement)
	leaf, err := f.kind.VerifyLeaf(statement, extra, f.submitKs)
	if err != nil {
		t.Fatal(err)
	}
	tree := NewTree()
	index := tree.Append(leaf)
	future := time.Now().Add(365 * 24 * time.Hour).Unix()
	note := mustSignCheckpointNote(t, f.logKeys, f.witKeys, f.origin, tree.Size(), tree.RootHash(), future)
	proof := BuildProof(extra, index, tree.InclusionProof(index), BuildSignedNote(note.Text, note.Sigs))

	v := NewVerifier(f.cfg)
	if err := v.Verify(statement, "snapshot.json", 1, digest, proof); err != nil {
		// Without the option the proof verifies: the timestamp is only
		// rejected when configured.
		t.Errorf("without the option: %v", err)
	}
	v2 := NewVerifier(f.cfg)
	v2.rejectFuture = true
	v2.allowance = 5 * time.Minute
	err = v2.Verify(statement, "snapshot.json", 1, digest, proof)
	// The future cosignature stops the witness from counting, so with a
	// threshold of 1 the proof fails at step 5.
	if err == nil || !errors.Is(err, ErrNotLogged) {
		t.Errorf("error = %v, want ErrNotLogged", err)
	}
}

func TestVerifierDisabledConfig(t *testing.T) {
	cfg := &Config{}
	if err := NewVerifier(cfg).Verify(nil, "p", 1, nil, nil); err == nil {
		t.Errorf("a disabled config accepted a proof")
	}
}

func verifierStatement(t *testing.T, file string, version int64) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(file))
	statement, err := BuildStatement("snapshot.json", version, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return statement
}

func digestOf(statement []byte) []byte {
	sum := sha256.Sum256(statement)
	return sum[:]
}
