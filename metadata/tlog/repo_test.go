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
	"context"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestProofName(t *testing.T) {
	name := ProofName(bytes.Repeat([]byte{0xAB}, 32))
	if name != "tlog/"+strings.Repeat("ab", 32)+".tlog-proof" {
		t.Errorf("ProofName = %s", name)
	}
}

func TestStatementName(t *testing.T) {
	name := StatementName([]byte{0x01, 0x02})
	if name != "tlog/0102.tlog-statement" {
		t.Errorf("StatementName = %s", name)
	}
}

func TestSignatureName(t *testing.T) {
	sig := bytes.Repeat([]byte{0xCD}, 10)
	name := SignatureName(sig)
	sum := sha256.Sum256(sig)
	if name != "tlog/"+mustHexInverse(sum[:])+".tlog-signature" {
		t.Errorf("SignatureName = %s", name)
	}
}

func TestCopyName(t *testing.T) {
	digest := bytes.Repeat([]byte{0xEF}, 32)
	if got := CopyName(digest, "json"); got != "tlog/"+mustHexInverse(digest)+".json" {
		t.Errorf("CopyName = %s", got)
	}
}

// fakeLog is a minimal Log: it appends the entry's leaf hash to a tree and
// signs the checkpoint with the keys of a test field.
type fakeLog struct {
	kindName string
	f        *testField
	tree     *Tree
}

func (l *fakeLog) Kind() string   { return l.kindName }
func (l *fakeLog) Origin() string { return l.f.origin }

func (l *fakeLog) Submit(_ context.Context, entry *Entry) ([]byte, error) {
	index := l.tree.Append(entry.LeafHash)
	note, err := signCheckpointNote([]tKey{l.f.logKey}, []tKey{l.f.witness}, l.f.origin, l.tree.Size(), l.tree.RootHash(), time.Now().Unix())
	if err != nil {
		return nil, err
	}
	return BuildProof(entry.Extra, index, l.tree.InclusionProof(index), BuildSignedNote(note.Text, note.Sigs)), nil
}

// brokenLog always errors, to exercise the submitter's own check first.
type brokenLog struct {
	f *testField
}

func (l *brokenLog) Kind() string   { return KindRekorV2 }
func (l *brokenLog) Origin() string { return l.f.origin }
func (l *brokenLog) Submit(_ context.Context, _ *Entry) ([]byte, error) {
	return nil, errors.New("broken log")
}

func TestSubmitterLogFile(t *testing.T) {
	f := newRekorTestField(t)
	cfg, err := NewConfig(f.root)
	if err != nil {
		t.Fatal(err)
	}
	log := &fakeLog{kindName: KindRekorV2, f: f, tree: NewTree()}
	sub, err := NewSubmitter(cfg, log, f.submitter, f.submitterKey)
	if err != nil {
		t.Fatalf("NewSubmitter: %v", err)
	}
	file := []byte("repository metadata file")
	files, err := sub.LogFile(context.Background(), "snapshot.json", 7, file)
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	digest := sha256.Sum256(file)
	if copy, ok := files[CopyName(digest[:], "json")]; !ok {
		t.Errorf("no copy at tlog/HEX(D).json")
	} else if !bytes.Equal(copy, file) {
		t.Errorf("the copy is not the file")
	}
	statement, err := BuildStatement("snapshot.json", 7, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	proof, ok := files[ProofName(StatementDigest(statement))]
	if !ok {
		t.Fatalf("no proof at %s, files: %v", ProofName(StatementDigest(statement)), mapKeys(files))
	}
	// The returned proof verifies against the configuration, so it is safe
	// to publish.
	v := NewVerifier(cfg)
	if err := v.Verify(statement, "snapshot.json", 7, digest[:], proof); err != nil {
		t.Errorf("the returned proof does not verify: %v", err)
	}
	// A rekor-v2 entry needs no signature file.
	for name := range files {
		if strings.HasSuffix(name, ".tlog-signature") {
			t.Errorf("unexpected signature file %s for rekor-v2", name)
		}
	}
}

func TestSubmitterLogFileIdleafNeedsSignatureFile(t *testing.T) {
	// An idleaf-draft entry's leaf holds only SHA-256(signature), so the
	// signature file must be published with it.
	f := &testField{origin: "pq-log.example.org"}
	f.logKey = newEd25519TKey(t, f.origin, SigTypeEd25519Note)
	f.witness = newEd25519TKey(t, witnessName, SigTypeEd25519Cosign)
	var mldsaPriv *mldsa.PrivateKey
	f.submitter, mldsaPriv = newMLDSASubmitter(t)
	f.root = newRoot(&metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             KindIdleafDraft,
			Vkeys:            []string{f.logKey.vkeyText()},
			Witnesses:        []metadata.Witness{{Name: witnessName, Vkeys: []string{f.witness.vkeyText()}}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{f.submitter},
	}, nil)
	cfg, err := NewConfig(f.root)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewSubmitter(cfg, &fakeLog{kindName: KindIdleafDraft, f: f, tree: NewTree()}, f.submitter, mldsaPriv)
	if err != nil {
		t.Fatalf("NewSubmitter: %v", err)
	}
	files, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte("idleaf file"))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	found := false
	for name := range files {
		if strings.HasSuffix(name, ".tlog-signature") {
			found = true
		}
	}
	if !found {
		t.Errorf("no signature file published for idleaf-draft, files: %v", mapKeys(files))
	}
}

func TestSubmitterRejectsForeignKey(t *testing.T) {
	f := newRekorTestField(t)
	cfg, err := NewConfig(f.root)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	if _, err := NewSubmitter(cfg, &fakeLog{kindName: KindRekorV2, f: f}, other, nil); err == nil {
		t.Errorf("a key that is not a submitter of the configuration was accepted")
	}
	if _, err := NewSubmitter(cfg, nil, f.submitter, f.submitterKey); err == nil {
		t.Errorf("a nil log was accepted")
	}
	// A key of a keytype the configuration does not support as a submitter.
	foreignKind := &metadata.Key{Type: "rsa", Scheme: "rsassa-pss-sha256"}
	if _, err := NewSubmitter(cfg, &fakeLog{kindName: KindRekorV2, f: f}, foreignKind, nil); err == nil {
		t.Errorf("an rsa key was accepted")
	}
}

func TestSubmitterLogFileBrokenLog(t *testing.T) {
	f := newRekorTestField(t)
	cfg, err := NewConfig(f.root)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewSubmitter(cfg, &brokenLog{f: f}, f.submitter, f.submitterKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.LogFile(context.Background(), "snapshot.json", 1, []byte("x")); err == nil {
		t.Errorf("a failed submission was accepted for publishing")
	}
}

func TestValidateDelegations(t *testing.T) {
	targets := func(name string, prefix string) *metadata.Metadata[metadata.TargetsType] {
		m := &metadata.Metadata[metadata.TargetsType]{
			Signed: metadata.TargetsType{Type: metadata.TARGETS, Version: 1},
		}
		if name != "" || prefix != "" {
			d := &metadata.Delegations{}
			if name != "" {
				d.Roles = []metadata.DelegatedRole{{Name: name}}
			}
			if prefix != "" {
				d.SuccinctRoles = &metadata.SuccinctRoles{NamePrefix: prefix}
			}
			m.Signed.Delegations = d
		}
		return m
	}
	cases := map[string]struct {
		name   string
		prefix string
		ok     bool
	}{
		"no delegations":     {"", "", true},
		"normal role":        {"bin", "", true},
		"role tlog/":         {"tlog/x", "", false},
		"role equals top":    {"snapshot", "", false},
		"prefix tlog/":       {"", "tlog/", false},
		"prefix under tlog/": {"", "tlog/sub", false},
		"normal prefix":      {"", "bin", true},
	}
	for label, tc := range cases {
		err := ValidateDelegations(targets(tc.name, tc.prefix))
		if tc.ok && err != nil {
			t.Errorf("%s: %v", label, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	if err := ValidateDelegations(nil); err != nil {
		t.Errorf("nil metadata: %v", err)
	}
}

func mapKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
