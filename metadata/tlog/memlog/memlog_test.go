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

package memlog_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"crypto/x509"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog/memlog"
)

func ed25519MemKey(t *testing.T, name string, sigType byte) memlog.Key {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return memlog.Key{
		Vkey:   vkeyText(name, sigType, pub),
		Signer: priv,
	}
}

func mldsaMemKey(t *testing.T, name string) memlog.Key {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	pub := sk.Public().(*mldsa.PublicKey)
	return memlog.Key{
		Vkey:   vkeyText(name, tlog.SigTypeMLDSA44Cosign, pub.Bytes()),
		Signer: sk,
	}
}

func vkeyText(name string, sigType byte, pub []byte) string {
	return fmt.Sprintf("%s+%08x+%s", name, tlog.ComputeKeyID(name, sigType, pub),
		base64.StdEncoding.EncodeToString(append([]byte{sigType}, pub...)))
}

func pemSPKIMem(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func ecdsaMemSubmitter(t *testing.T, curve elliptic.Curve, scheme string) (*metadata.Key, crypto.Signer) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &metadata.Key{
		Type:   tlog.SubmitterKeyTypeECDSA,
		Scheme: scheme,
		Value:  metadata.KeyVal{PublicKey: pemSPKIMem(t, key.Public())},
	}, key
}

func ed25519MemSubmitter(t *testing.T) (*metadata.Key, crypto.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &metadata.Key{
		Type:   tlog.SubmitterKeyTypeEd25519,
		Scheme: tlog.SubmitterSchemeEd25519,
		Value:  metadata.KeyVal{PublicKey: hex.EncodeToString(pub)},
	}, priv
}

func mldsaMemSubmitter(t *testing.T) (*metadata.Key, crypto.Signer) {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return &metadata.Key{
		Type:   tlog.SubmitterTypeIdleafMLDSA,
		Scheme: tlog.SubmitterSchemeIdleafMLDSA44,
		Value:  metadata.KeyVal{PublicKey: pemSPKIMem(t, sk.Public())},
	}, sk
}

// ed25519MemKeyFrom builds a note-type key from a fixed key pair and name.
func ed25519MemKeyFrom(name string, pub ed25519.PublicKey, priv ed25519.PrivateKey) memlog.Key {
	return memlog.Key{
		Vkey:   vkeyText(name, tlog.SigTypeEd25519Note, pub),
		Signer: priv,
	}
}

// newMemlogCase builds a log of kindName and a root configuration over the
// same keys. The third result is the submitter key's signer.
func newMemlogCase(t *testing.T, kindName string) (*memlog.Log, *metadata.RootType, crypto.Signer) {
	t.Helper()
	var origin string
	var logKeys []memlog.Key
	var witName string
	var witKeys []memlog.Key
	var submitter *metadata.Key
	var submitSigner crypto.Signer
	switch kindName {
	case tlog.KindRekorV2:
		origin = "log2025-1.rekor.sigstore.dev"
		logKeys = []memlog.Key{ed25519MemKey(t, origin, tlog.SigTypeEd25519Note)}
		witName = "witness.example.org"
		witKeys = []memlog.Key{ed25519MemKey(t, witName, tlog.SigTypeEd25519Cosign)}
		submitter, submitSigner = ecdsaMemSubmitter(t, elliptic.P384(), tlog.SubmitterSchemeECDSAP384)
	case tlog.KindSigsumV1:
		// The origin is derived from the log key per the sigsum rule.
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(pub)
		origin = "sigsum.org/v1/tree/" + hex.EncodeToString(sum[:])
		logKeys = []memlog.Key{ed25519MemKeyFrom(origin, pub, priv)}
		witName = "witness.example.org"
		witKeys = []memlog.Key{ed25519MemKey(t, witName, tlog.SigTypeEd25519Cosign)}
		submitter, submitSigner = ed25519MemSubmitter(t)
	case tlog.KindIdleafDraft:
		origin = "pq-log.example.org"
		logKeys = []memlog.Key{ed25519MemKey(t, origin, tlog.SigTypeEd25519Note)}
		witName = "witness.example.org"
		witKeys = []memlog.Key{mldsaMemKey(t, witName)}
		submitter, submitSigner = mldsaMemSubmitter(t)
	default:
		t.Fatalf("unknown kind %s", kindName)
	}
	log, err := memlog.New(memlog.Options{
		Kind:             kindName,
		LogKeys:          logKeys,
		Witnesses:        []memlog.Witness{{Name: witName, Keys: witKeys}},
		WitnessThreshold: 1,
	})
	if err != nil {
		t.Fatalf("memlog.New: %v", err)
	}
	if log.Kind() != kindName || log.Origin() != origin {
		t.Errorf("log identifies as %s/%s, want %s/%s", log.Kind(), log.Origin(), kindName, origin)
	}
	root := buildRoot(kindName, logKeys, witName, witKeys, 1, submitter)
	return log, root, submitSigner
}

// buildRoot returns a root with one log over the given keys and submitter.
func buildRoot(kindName string, logKeys []memlog.Key, witName string, witKeys []memlog.Key,
	threshold int64, submitter *metadata.Key) *metadata.RootType {
	logVkeys := make([]string, 0, len(logKeys))
	for _, k := range logKeys {
		logVkeys = append(logVkeys, k.Vkey)
	}
	witVkeys := make([]string, 0, len(witKeys))
	for _, k := range witKeys {
		witVkeys = append(witVkeys, k.Vkey)
	}
	field := &metadata.TransparencyLog{
		Enabled: &[]bool{true}[0],
		Logs: []metadata.Log{{
			Kind:             kindName,
			Vkeys:            logVkeys,
			Witnesses:        []metadata.Witness{{Name: witName, Vkeys: witVkeys}},
			WitnessThreshold: &threshold,
		}},
		Submitters: []*metadata.Key{submitter},
	}
	return &metadata.RootType{
		Type:            metadata.ROOT,
		SpecVersion:     "1.0",
		Version:         1,
		Expires:         time.Now().Add(24 * time.Hour).UTC(),
		Keys:            map[string]*metadata.Key{},
		Roles:           map[string]*metadata.Role{},
		TransparencyLog: field,
	}
}

func TestMemlogSubmitVerifyAllKinds(t *testing.T) {
	for _, kindName := range []string{tlog.KindRekorV2, tlog.KindSigsumV1, tlog.KindIdleafDraft} {
		t.Run(kindName, func(t *testing.T) {
			log, root, submitSigner := newMemlogCase(t, kindName)
			cfg, err := tlog.NewConfig(root)
			if err != nil {
				t.Fatalf("NewConfig: %v", err)
			}
			if !cfg.Enabled() {
				t.Fatal("configuration is not enabled")
			}
			kind, ok := tlog.KindByName(kindName)
			if !ok {
				t.Fatal("kind not supported")
			}
			file := []byte("memlog test file")
			digest := sha256.Sum256(file)
			statement, err := tlog.BuildStatement("snapshot.json", 1, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			submitters := cfg.Submitters()
			if len(submitters) != 1 {
				t.Fatalf("got %d submitters, want 1", len(submitters))
			}
			entry, err := kind.BuildEntry(statement, &submitters[0], submitSigner)
			if err != nil {
				t.Fatalf("BuildEntry: %v", err)
			}
			proof, err := log.Submit(context.Background(), entry)
			if err != nil {
				t.Fatalf("Submit: %v", err)
			}
			v := tlog.NewVerifier(cfg)
			if err := v.Verify(statement, "snapshot.json", 1, digest[:], proof); err != nil {
				t.Errorf("Verify: %v", err)
			}
			// A second entry gets index 1 and verifies too.
			statement2, err := tlog.BuildStatement("targets/a.json", 2, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			entry2, err := kind.BuildEntry(statement2, &submitters[0], submitSigner)
			if err != nil {
				t.Fatal(err)
			}
			proof2, err := log.Submit(context.Background(), entry2)
			if err != nil {
				t.Fatalf("Submit second: %v", err)
			}
			p2, err := tlog.ParseProof(proof2)
			if err != nil {
				t.Fatal(err)
			}
			if p2.Index != 1 {
				t.Errorf("second entry index = %d, want 1", p2.Index)
			}
			if err := v.Verify(statement2, "targets/a.json", 2, digest[:], proof2); err != nil {
				t.Errorf("Verify second: %v", err)
			}
			if log.Size() != 2 {
				t.Errorf("Size = %d, want 2", log.Size())
			}
		})
	}
}

func TestMemlogRejectsBadEntries(t *testing.T) {
	log, _, _ := newMemlogCase(t, tlog.KindRekorV2)
	if _, err := log.Submit(context.Background(), &tlog.Entry{Kind: tlog.KindSigsumV1, LeafHash: make([]byte, 32)}); err == nil {
		t.Errorf("an entry of another kind was accepted")
	}
	if _, err := log.Submit(context.Background(), &tlog.Entry{Kind: tlog.KindRekorV2, LeafHash: make([]byte, 31)}); err == nil {
		t.Errorf("an entry with a short leaf hash was accepted")
	}
}

func TestMemlogChecksSubmitterEntry(t *testing.T) {
	log, root, submitSigner := newMemlogCase(t, tlog.KindRekorV2)
	cfg, err := tlog.NewConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	kind, ok := tlog.KindByName(tlog.KindRekorV2)
	if !ok {
		t.Fatal("kind not supported")
	}
	submitters := cfg.Submitters()
	file := []byte("checked entry")
	digest := sha256.Sum256(file)
	statement, err := tlog.BuildStatement("snapshot.json", 1, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	entry, err := kind.BuildEntry(statement, &submitters[0], submitSigner)
	if err != nil {
		t.Fatal(err)
	}
	// With the submitter key set, a consistent leaf hash is accepted.
	entry.SubmitterKey = submitters[0].Key
	if _, err := log.Submit(context.Background(), entry); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	// A tampered leaf hash is rejected.
	bad := append([]byte{}, entry.LeafHash...)
	bad[0] ^= 1
	entry.LeafHash = bad
	if _, err := log.Submit(context.Background(), entry); err == nil {
		t.Errorf("an entry with a wrong leaf hash was accepted")
	}
	// An entry signed by a key the log cannot verify is rejected.
	_, otherSigner := ecdsaMemSubmitter(t, elliptic.P384(), tlog.SubmitterSchemeECDSAP384)
	otherEntry, err := kind.BuildEntry(statement, &submitters[0], otherSigner)
	if err != nil {
		t.Fatal(err)
	}
	otherEntry.SubmitterKey = submitters[0].Key
	if _, err := log.Submit(context.Background(), otherEntry); err == nil {
		t.Errorf("an entry from an unknown submitter was accepted")
	}
}

func TestMemlogNewValidation(t *testing.T) {
	t.Run("unknown kind", func(t *testing.T) {
		lk := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		if _, err := memlog.New(memlog.Options{Kind: "log-v9", LogKeys: []memlog.Key{lk}}); err == nil {
			t.Errorf("unknown kind accepted")
		}
	})
	t.Run("no log keys", func(t *testing.T) {
		if _, err := memlog.New(memlog.Options{Kind: tlog.KindRekorV2}); err == nil {
			t.Errorf("no log keys accepted")
		}
	})
	t.Run("log keys do not share a name", func(t *testing.T) {
		a := ed25519MemKey(t, "origin-a.example.com", tlog.SigTypeEd25519Note)
		b := ed25519MemKey(t, "origin-b.example.com", tlog.SigTypeEd25519Note)
		_, err := memlog.New(memlog.Options{Kind: tlog.KindRekorV2, LogKeys: []memlog.Key{a, b}})
		if err == nil || !strings.Contains(err.Error(), "origin") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("witness key of the note type", func(t *testing.T) {
		lk := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		nk := ed25519MemKey(t, "witness.example.org", tlog.SigTypeEd25519Note)
		_, err := memlog.New(memlog.Options{
			Kind:    tlog.KindRekorV2,
			LogKeys: []memlog.Key{lk},
			Witnesses: []memlog.Witness{
				{Name: "witness.example.org", Keys: []memlog.Key{nk}},
			},
			WitnessThreshold: 1,
		})
		if err == nil || !strings.Contains(err.Error(), "cosignature") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("witness key with the wrong name", func(t *testing.T) {
		lk := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		wk := ed25519MemKey(t, "other.example.org", tlog.SigTypeEd25519Cosign)
		_, err := memlog.New(memlog.Options{
			Kind:    tlog.KindRekorV2,
			LogKeys: []memlog.Key{lk},
			Witnesses: []memlog.Witness{
				{Name: "witness.example.org", Keys: []memlog.Key{wk}},
			},
			WitnessThreshold: 1,
		})
		if err == nil || !strings.Contains(err.Error(), "name") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("threshold breaks the rule", func(t *testing.T) {
		lk := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		wk := ed25519MemKey(t, "witness.example.org", tlog.SigTypeEd25519Cosign)
		_, err := memlog.New(memlog.Options{
			Kind:    tlog.KindRekorV2,
			LogKeys: []memlog.Key{lk},
			Witnesses: []memlog.Witness{
				{Name: "witness.example.org", Keys: []memlog.Key{wk}},
			},
			WitnessThreshold: 2,
		})
		if err == nil || !strings.Contains(err.Error(), "threshold") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("signer does not match the vkey", func(t *testing.T) {
		lk := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		other := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		_, err := memlog.New(memlog.Options{Kind: tlog.KindRekorV2,
			LogKeys: []memlog.Key{{Vkey: lk.Vkey, Signer: other.Signer}}})
		if err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("witness without name or keys", func(t *testing.T) {
		lk := ed25519MemKey(t, "origin.example.com", tlog.SigTypeEd25519Note)
		if _, err := memlog.New(memlog.Options{
			Kind:             tlog.KindRekorV2,
			LogKeys:          []memlog.Key{lk},
			Witnesses:        []memlog.Witness{{Name: "", Keys: nil}},
			WitnessThreshold: 1,
		}); err == nil {
			t.Errorf("an empty witness was accepted")
		}
	})
}

func TestMemlogCosignatureTimestamps(t *testing.T) {
	// The cosignature body starts with the timestamp of the log's clock.
	ts := time.Unix(1700000000, 0)
	origin := "log2025-1.rekor.sigstore.dev"
	lk := ed25519MemKey(t, origin, tlog.SigTypeEd25519Note)
	witName := "witness.example.org"
	wk := ed25519MemKey(t, witName, tlog.SigTypeEd25519Cosign)
	log, err := memlog.New(memlog.Options{
		Kind:             tlog.KindRekorV2,
		LogKeys:          []memlog.Key{lk},
		Witnesses:        []memlog.Witness{{Name: witName, Keys: []memlog.Key{wk}}},
		WitnessThreshold: 1,
		Now:              func() time.Time { return ts },
	})
	if err != nil {
		t.Fatal(err)
	}
	submitter, submitSigner := ecdsaMemSubmitter(t, elliptic.P384(), tlog.SubmitterSchemeECDSAP384)
	root := buildRoot(tlog.KindRekorV2, []memlog.Key{lk}, witName, []memlog.Key{wk}, 1, submitter)
	cfg, err := tlog.NewConfig(root)
	if err != nil {
		t.Fatal(err)
	}
	kind, _ := tlog.KindByName(tlog.KindRekorV2)
	file := []byte("timestamp test")
	digest := sha256.Sum256(file)
	statement, err := tlog.BuildStatement("snapshot.json", 1, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	submitters := cfg.Submitters()
	entry, err := kind.BuildEntry(statement, &submitters[0], submitSigner)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := log.Submit(context.Background(), entry)
	if err != nil {
		t.Fatal(err)
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatal(err)
	}
	sawCosignature := false
	for _, sig := range p.Note.Sigs {
		if sig.Name == p.Checkpoint.Origin {
			continue // the 0x01 log signature has no timestamp
		}
		sawCosignature = true
		if len(sig.Body) < 8 {
			t.Fatalf("cosignature body %d bytes", len(sig.Body))
		}
		if got := binary.BigEndian.Uint64(sig.Body[:8]); got != uint64(ts.Unix()) {
			t.Errorf("cosignature timestamp = %d, want %d", got, ts.Unix())
		}
	}
	if !sawCosignature {
		t.Errorf("no cosignature line found")
	}
}

func TestMemlogEndToEndThroughClient(t *testing.T) {
	// The full loop: the repository builds and signs an entry, memlog
	// returns the proof, and a tlog.Client over the same configuration
	// verifies the file through a fetcher that serves the files.
	for _, kindName := range []string{tlog.KindRekorV2, tlog.KindSigsumV1, tlog.KindIdleafDraft} {
		t.Run(kindName, func(t *testing.T) {
			log, root, submitSigner := newMemlogCase(t, kindName)
			cfg, err := tlog.NewConfig(root)
			if err != nil {
				t.Fatal(err)
			}
			kind, _ := tlog.KindByName(kindName)
			submitters := cfg.Submitters()
			file := []byte("end-to-end file")
			digest := sha256.Sum256(file)
			statement, err := tlog.BuildStatement("snapshot.json", 3, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			entry, err := kind.BuildEntry(statement, &submitters[0], submitSigner)
			if err != nil {
				t.Fatal(err)
			}
			proof, err := log.Submit(context.Background(), entry)
			if err != nil {
				t.Fatalf("Submit: %v", err)
			}
			files := map[string][]byte{
				tlog.ProofName(tlog.StatementDigest(statement)): proof,
				tlog.CopyName(digest[:], "json"):                file,
			}
			c, err := tlog.NewClient(root, func(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
				proof, ok := files[name]
				if !ok {
					return nil, fmt.Errorf("no such file: %s", name)
				}
				return proof, nil
			}, nil)
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if !c.Enabled() {
				t.Fatal("client is not enabled")
			}
			if _, err := c.VerifyFile(context.Background(), "snapshot.json", 3, file); err != nil {
				t.Errorf("VerifyFile: %v", err)
			}
			// A file that was never logged fails with ErrNotLogged.
			other := []byte("a file no log holds")
			if _, err := c.VerifyFile(context.Background(), "targets/other.json", 1, other); !errors.Is(err, tlog.ErrNotLogged) {
				t.Errorf("unlogged file: error = %v, want ErrNotLogged", err)
			}
		})
	}
}
