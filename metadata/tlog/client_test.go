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
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// clientFixture is a rekor test field plus a fetcher that serves the proof
// for one statement from a map.
type clientFixture struct {
	f         *testField
	statement []byte
	digest    []byte
	file      []byte
	proofs    map[string][]byte
	fetched   int
}

func newClientFixture(t *testing.T, path string, version int64) *clientFixture {
	t.Helper()
	cf := &clientFixture{f: newRekorTestField(t)}
	cf.file = []byte("client fixture metadata file")
	sum := sha256.Sum256(cf.file)
	cf.digest = sum[:]
	statement, err := BuildStatement(path, version, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	cf.statement = statement
	proof := buildTestFieldProof(t, cf.f, statement)
	sum2 := sha256.Sum256(statement)
	cf.proofs = map[string][]byte{ProofName(sum2[:]): proof}
	return cf
}

// buildTestFieldProof signs a statement with the test field's keys.
func buildTestFieldProof(t *testing.T, f *testField, statement []byte) []byte {
	t.Helper()
	info := rekorSchemes[SubmitterSchemeECDSAP384]
	e := rekorEntryDigest(statement, info)
	extra, err := f.submitterKey.Sign(nil, e, info.hash)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	kind := mustKind(t, KindRekorV2)
	subSK, err := NewSubmitterKey(f.submitter)
	if err != nil {
		t.Fatalf("NewSubmitterKey: %v", err)
	}
	leaf, err := kind.VerifyLeaf(statement, extra, []*SubmitterKey{subSK})
	if err != nil {
		t.Fatalf("VerifyLeaf: %v", err)
	}
	tree := NewTree()
	index := tree.Append(leaf)
	note := mustSignCheckpointNote(t, []tKey{f.logKey}, []tKey{f.witness}, f.origin, tree.Size(), tree.RootHash(), timeNowUnix())
	return BuildProof(extra, index, tree.InclusionProof(index), BuildSignedNote(note.Text, note.Sigs))
}

func timeNowUnix() int64 { return time.Now().Unix() }

func (cf *clientFixture) fetcher(t *testing.T) ProofFetcher {
	t.Helper()
	return func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
		cf.fetched++
		proof, ok := cf.proofs[name]
		if !ok {
			return nil, errors.New("no such proof: " + name)
		}
		if int64(len(proof)) > maxBytes {
			return nil, errors.New("proof too large")
		}
		return proof, nil
	}
}

func TestNewClientNilArguments(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	if _, err := NewClient(nil, cf.fetcher(t), nil); err == nil {
		t.Errorf("nil root accepted")
	}
	if _, err := NewClient(cf.f.root, nil, nil); err == nil {
		t.Errorf("nil fetcher accepted")
	}
}

func TestClientVerifyFileHappyPath(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	c, err := NewClient(cf.f.root, cf.fetcher(t), nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if !c.Enabled() {
		t.Fatal("client not enabled")
	}
	if c.TrustedRootErr() != nil {
		t.Fatalf("TrustedRootErr: %v", c.TrustedRootErr())
	}
	proof, err := c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if proof == nil {
		t.Errorf("VerifyFile returned no proof to store")
	}
	// The statement digest names the file that was fetched.
	sum := sha256.Sum256(cf.statement)
	if _, ok := cf.proofs[ProofName(sum[:])]; !ok {
		t.Errorf("the fetcher was not asked for tlog/HEX(S).tlog-proof")
	}
}

func TestClientVerifyFileDisabled(t *testing.T) {
	// A root without the field: VerifyFile returns (nil, nil) and fetches
	// nothing.
	root := &metadata.RootType{Type: metadata.ROOT, Version: 1}
	c, err := NewClient(root, func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
		t.Errorf("the fetcher was called while logging is disabled")
		return nil, errors.New("unreachable")
	}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.Enabled() {
		t.Errorf("enabled without a field")
	}
	proof, err := c.VerifyFile(context.Background(), "snapshot.json", 1, []byte("x"))
	if err != nil {
		t.Errorf("VerifyFile: %v", err)
	}
	if proof != nil {
		t.Errorf("VerifyFile returned a proof")
	}
}

func TestClientCarriesInvalidField(t *testing.T) {
	root := rootFromJSON(t, `"not an object"`)
	c, err := NewClient(root, func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
		t.Errorf("the fetcher was called while the field is invalid")
		return nil, errors.New("unreachable")
	}, nil)
	if err != nil {
		t.Fatalf("NewClient must not fail on an invalid field: %v", err)
	}
	if c.Enabled() {
		t.Errorf("Enabled is true while the field is invalid")
	}
	if c.TrustedRootErr() == nil || !errors.Is(c.TrustedRootErr(), ErrInvalidField) {
		t.Errorf("TrustedRootErr = %v, want ErrInvalidField", c.TrustedRootErr())
	}
	proof, err := c.VerifyFile(context.Background(), "snapshot.json", 1, []byte("x"))
	if proof != nil {
		t.Errorf("VerifyFile returned a proof")
	}
	if err == nil || !errors.Is(err, ErrInvalidField) {
		t.Errorf("VerifyFile error = %v, want the carried error", err)
	}
}

func TestClientStoredProofUsedFirst(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	var storeReads int
	stored := func(_ context.Context, name string) ([]byte, bool) {
		storeReads++
		proof, ok := cf.proofs[name]
		return proof, ok
	}
	c, err := NewClient(cf.f.root, func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
		t.Errorf("the fetcher was called although the stored proof verifies")
		return nil, errors.New("unreachable")
	}, stored)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if _, err := c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file); err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if storeReads == 0 {
		t.Errorf("the store was not consulted")
	}
}

func TestClientRetriesFetchWhenStoredProofFails(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	// A stored proof from another file: step 3 to 7 fail, so the client
	// retries from the fetcher, which serves the right proof.
	staleSum := sha256.Sum256([]byte("stale statement"))
	staleStatement, err := BuildStatement("snapshot.json", 0, staleSum[:])
	if err != nil {
		t.Fatal(err)
	}
	storedProof := buildTestFieldProof(t, cf.f, staleStatement)
	stored := func(_ context.Context, name string) ([]byte, bool) {
		return storedProof, true
	}
	c, err := NewClient(cf.f.root, cf.fetcher(t), stored)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	proof, err := c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if string(proof) != string(cf.proofs[proofNameOf(t, cf.statement)]) {
		t.Errorf("the fetched proof was not returned")
	}
	if cf.fetched != 1 {
		t.Errorf("fetched %d times, want 1", cf.fetched)
	}
}

func proofNameOf(t *testing.T, statement []byte) string {
	t.Helper()
	sum := sha256.Sum256(statement)
	return ProofName(sum[:])
}

func TestClientFetchError(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	c, err := NewClient(cf.f.root, func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
		return nil, errors.New("network down")
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file)
	if err == nil || !errors.Is(err, ErrNotLogged) || !strings.Contains(err.Error(), "network down") {
		t.Errorf("error = %v, want ErrNotLogged with the fetch error", err)
	}
}

func TestClientWrongProofFails(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	// Serve only a proof for another statement.
	other := newClientFixture(t, "other.json", 1)
	cf.proofs = other.proofs
	c, err := NewClient(cf.f.root, cf.fetcher(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file); err == nil {
		t.Errorf("a proof for another statement was accepted")
	}
}

func TestClientWithProofMaxBytes(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	var gotMax int64
	c, err := NewClient(cf.f.root, func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
		gotMax = maxBytes
		return nil, errors.New("stop")
	}, nil, WithProofMaxBytes(1024))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file); err == nil {
		t.Fatal("VerifyFile succeeded with a failing fetcher")
	}
	if gotMax != 1024 {
		t.Errorf("fetcher saw maxBytes %d, want 1024", gotMax)
	}
}

func TestClientWithRejectFutureCosignatures(t *testing.T) {
	// A proof whose witness cosignature is a year in the future verifies
	// by default and fails under the option.
	cf := newClientFixture(t, "snapshot.json", 1)
	statement := cf.statement
	info := rekorSchemes[SubmitterSchemeECDSAP384]
	e := rekorEntryDigest(statement, info)
	extra, err := cf.f.submitterKey.Sign(nil, e, info.hash)
	if err != nil {
		t.Fatal(err)
	}
	kind := mustKind(t, KindRekorV2)
	subSK, err := NewSubmitterKey(cf.f.submitter)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := kind.VerifyLeaf(statement, extra, []*SubmitterKey{subSK})
	if err != nil {
		t.Fatal(err)
	}
	tree := NewTree()
	index := tree.Append(leaf)
	futureNote := signCheckpointNoteAt(t, cf.f, tree.Size(), tree.RootHash(), timeNowUnix()+365*24*3600)
	futureProof := BuildProof(extra, index, tree.InclusionProof(index), BuildSignedNote(futureNote.Text, futureNote.Sigs))
	sum := sha256.Sum256(statement)
	name := ProofName(sum[:])
	cf.proofs[name] = futureProof

	c, err := NewClient(cf.f.root, cf.fetcher(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyFile(context.Background(), "snapshot.json", 1, cf.file); err != nil {
		t.Errorf("without the option: %v", err)
	}
	c2, err := NewClient(cf.f.root, cf.fetcher(t), nil, WithRejectFutureCosignatures(cosignatureFutureAllowance))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.VerifyFile(context.Background(), "snapshot.json", 1, cf.file); err == nil {
		t.Errorf("the option did not reject the future cosignature")
	}
}

// signCheckpointNoteAt signs with the field's keys at an explicit timestamp.
func signCheckpointNoteAt(t *testing.T, f *testField, size uint64, rootHash []byte, ts int64) *SignedNote {
	t.Helper()
	return mustSignCheckpointNote(t, []tKey{f.logKey}, []tKey{f.witness}, f.origin, size, rootHash, ts)
}

func TestClientCheckNewRoot(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	c, err := NewClient(cf.f.root, cf.fetcher(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("valid next root", func(t *testing.T) {
		next := newRekorTestField(t)
		if err := c.CheckNewRoot(cf.f.root, next.root); err != nil {
			t.Errorf("CheckNewRoot: %v", err)
		}
	})
	t.Run("removed field", func(t *testing.T) {
		stripped := *cf.f.root
		stripped.Version = 2
		stripped.TransparencyLog = nil
		err := c.CheckNewRoot(cf.f.root, &stripped)
		if err == nil || !errors.Is(err, ErrInvalidField) {
			t.Errorf("error = %v, want ErrInvalidField", err)
		}
	})
	t.Run("invalid field", func(t *testing.T) {
		broken := rootFromJSON(t, `{"enabled":true}`)
		broken.Version = 2
		err := c.CheckNewRoot(cf.f.root, broken)
		if err == nil || !errors.Is(err, ErrInvalidField) {
			t.Errorf("error = %v, want ErrInvalidField", err)
		}
	})
	t.Run("nil next", func(t *testing.T) {
		if err := c.CheckNewRoot(cf.f.root, nil); err == nil {
			t.Errorf("nil candidate root accepted")
		}
	})
}

func TestClientAdoptRoot(t *testing.T) {
	cf := newClientFixture(t, "snapshot.json", 1)
	c, err := NewClient(cf.f.root, cf.fetcher(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	next := newRekorTestField(t)
	if err := c.AdoptRoot(next.root); err != nil {
		t.Fatalf("AdoptRoot: %v", err)
	}
	if c.TrustedRootErr() != nil {
		t.Errorf("TrustedRootErr after adoption: %v", c.TrustedRootErr())
	}
	if !c.Enabled() {
		t.Errorf("not enabled after adoption")
	}
	// Adopting an invalid root errors and keeps the old configuration.
	broken := rootFromJSON(t, `"nope"`)
	if err := c.AdoptRoot(broken); !errors.Is(err, ErrInvalidField) {
		t.Errorf("error = %v, want ErrInvalidField", err)
	}
	if c.TrustedRootErr() != nil {
		t.Errorf("the carried error changed after a failed adoption")
	}
	// A root that disables logging switches the client off.
	off := &metadata.TransparencyLog{Enabled: boolPtr(false)}
	offRoot := newRoot(off, nil)
	if err := c.AdoptRoot(offRoot); err != nil {
		t.Fatalf("AdoptRoot: %v", err)
	}
	if c.Enabled() {
		t.Errorf("still enabled after adopting a disabled root")
	}
}
