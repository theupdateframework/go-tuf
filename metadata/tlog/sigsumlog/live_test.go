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
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// Live values for the barreleye test log and its three test witnesses,
// frozen from the sigsum services page and validated against the captured
// tree head in vector_test.go.
const (
	liveSigsumBaseURL = "https://test.sigsum.org/barreleye"
	liveSigsumLogKey  = "4644af2abd40f4895a003bca350f9d5912ab301a49c77f13e5b6d905c20a5fe6"
	liveNisseKey      = "1c25f8a44c635457e2e391d1efbca7d4c2951a0aef06225a881e46b98962ac6c"
	liveRgddKey       = "28c92a5a3a054d317c86fc2eeb6a7ab2054d6217100d0be67ded5b74323c5806"
	liveSmartitKey    = "f4855a0f46e8a3e23bb40faf260ee57ab8a18249fa402f2ca2d28a60e1a3130e"
	liveNisseName     = "poc.sigsum.org/nisse"
	liveRgddName      = "rgdd.se/poc-witness"
	liveSmartitName   = "witness1.smartit.nu/witness1"
)

// TestSigsumLive adds one leaf to the live barreleye log, waits for a
// committed tree head with 2-of-3 witness cosignatures, and runs the full
// Submit/LogFile verification through a config built from a root field
// with the real keys. Skipped unless TLOG_LIVE=1.
func TestSigsumLive(t *testing.T) {
	if os.Getenv("TLOG_LIVE") != "1" {
		t.Skip("set TLOG_LIVE=1 to run against the live log")
	}
	logKey, err := hex.DecodeString(liveSigsumLogKey)
	if err != nil {
		t.Fatalf("bad log key hex: %v", err)
	}
	var witnesses []Witness
	var listed []metadata.Witness
	liveWitnesses := []struct {
		name   string
		keyHex string
	}{
		{liveNisseName, liveNisseKey},
		{liveRgddName, liveRgddKey},
		{liveSmartitName, liveSmartitKey},
	}
	for _, w := range liveWitnesses {
		key, err := hex.DecodeString(w.keyHex)
		if err != nil {
			t.Fatalf("bad witness key hex: %v", err)
		}
		witnesses = append(witnesses, Witness{Name: w.name, Key: ed25519.PublicKey(key)})
		listed = append(listed, metadata.Witness{
			Name:  w.name,
			Vkeys: []string{vkeyString(w.name, tlog.SigTypeEd25519Cosign, key)},
		})
	}

	subPub, subPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	subKey, err := metadata.KeyFromPublicKey(subPub)
	if err != nil {
		t.Fatalf("KeyFromPublicKey: %v", err)
	}
	sum := sha256.Sum256(logKey)
	origin := treeNamePrefix + hex.EncodeToString(sum[:])
	enabled := true
	threshold := int64(2)
	root := &metadata.RootType{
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
				Kind:             tlog.KindSigsumV1,
				Vkeys:            []string{vkeyString(origin, tlog.SigTypeEd25519Note, logKey)},
				Witnesses:        listed,
				WitnessThreshold: &threshold,
			}},
			Submitters: []*metadata.Key{subKey},
		},
	}
	cfg, err := tlog.NewConfig(root)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	lg, err := New(Options{BaseURL: liveSigsumBaseURL, LogKey: ed25519.PublicKey(logKey), Witnesses: witnesses})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Logf("log origin %s", lg.Origin())
	sub, err := tlog.NewSubmitter(cfg, lg, subKey, subPriv)
	if err != nil {
		t.Fatalf("NewSubmitter: %v", err)
	}

	contents := fmt.Sprintf("go-tuf live sigsum test, %s", time.Now().UTC())
	name := fmt.Sprintf("live/snapshot-%d.json", time.Now().UnixNano())
	t.Logf("submitting %q to %s", name, liveSigsumBaseURL)
	start := time.Now()
	files, err := sub.LogFile(context.Background(), name, 1, []byte(contents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	t.Logf("the log committed and the witnesses cosigned in %s", time.Since(start).Round(time.Millisecond))
	var proof []byte
	for fn, data := range files {
		t.Logf("LogFile wrote %s (%d bytes)", fn, len(data))
		if strings.HasSuffix(fn, ".tlog-proof") {
			proof = data
		}
	}
	if proof == nil {
		t.Fatal("LogFile returned no proof file")
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Checkpoint.Origin != lg.Origin() {
		t.Errorf("proof origin = %q, want %q", p.Checkpoint.Origin, lg.Origin())
	}
	if len(p.Note.Sigs) < 1+int(threshold) {
		t.Errorf("note has %d signature lines, want at least %d (log and 2 witnesses)", len(p.Note.Sigs), 1+threshold)
	}
	// The extra line is the submitter's signature over the sigsum leaf
	// message for the statement a verifier rebuilds.
	digest := sha256.Sum256([]byte(contents))
	statement, err := tlog.BuildStatement(name, 1, digest[:])
	if err != nil {
		t.Fatalf("BuildStatement: %v", err)
	}
	e := sha256.Sum256(statement)
	checksum := sha256.Sum256(e[:])
	leafMsg := append([]byte("sigsum.org/v1/tree-leaf"), 0x00)
	leafMsg = append(leafMsg, checksum[:]...)
	if !ed25519.Verify(subPub, leafMsg, p.Extra) {
		t.Error("the proof's extra line is not the submitter's leaf signature")
	}
	t.Logf("entry at index %d in a tree of size %d, note carries %d signature lines",
		p.Index, p.Checkpoint.Size, len(p.Note.Sigs))
}
