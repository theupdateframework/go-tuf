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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// Live values for the production rekor v2 log, frozen from the trusted
// root: the log key's SPKI and its checkpoint origin.
const (
	liveRekorBaseURL = "https://log2025-1.rekor.sigstore.dev"
	liveRekorOrigin  = "log2025-1.rekor.sigstore.dev"
	liveRekorSPKI    = "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244="
)

// TestRekorLive submits one entry to the production log and runs the full
// Submit/LogFile verification through a config built from a root field
// with the real log key. Skipped unless TLOG_LIVE=1.
func TestRekorLive(t *testing.T) {
	if os.Getenv("TLOG_LIVE") != "1" {
		t.Skip("set TLOG_LIVE=1 to run against the live log")
	}
	spki, err := base64.StdEncoding.DecodeString(liveRekorSPKI)
	if err != nil {
		t.Fatalf("bad log SPKI: %v", err)
	}
	logKey := spki[len(spki)-32:]
	vkey := vkeyString(liveRekorOrigin, tlog.SigTypeEd25519Note, logKey)

	subPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	subKey, err := metadata.KeyFromPublicKey(subPriv.Public())
	if err != nil {
		t.Fatalf("KeyFromPublicKey: %v", err)
	}
	// Threshold 0 and an empty witness list: the production envelope's
	// witnesses hold keys this config does not list, and the verifier
	// ignores unknown signature lines.
	enabled := true
	threshold := int64(0)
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
				Kind:             tlog.KindRekorV2,
				Vkeys:            []string{vkey},
				Witnesses:        []metadata.Witness{},
				WitnessThreshold: &threshold,
			}},
			Submitters: []*metadata.Key{subKey},
		},
	}
	cfg, err := tlog.NewConfig(root)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	lg, err := New(Options{BaseURL: liveRekorBaseURL, Origin: liveRekorOrigin})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sub, err := tlog.NewSubmitter(cfg, lg, subKey, subPriv)
	if err != nil {
		t.Fatalf("NewSubmitter: %v", err)
	}

	contents := fmt.Sprintf("go-tuf live rekor test, %s", time.Now().UTC())
	name := fmt.Sprintf("live/snapshot-%d.json", time.Now().UnixNano())
	t.Logf("submitting %q to %s", name, liveRekorBaseURL)
	start := time.Now()
	files, err := sub.LogFile(context.Background(), name, 1, []byte(contents))
	if err != nil {
		t.Fatalf("LogFile: %v", err)
	}
	t.Logf("the log sequenced the entry in %s", time.Since(start).Round(time.Millisecond))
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
	if p.Checkpoint.Origin != liveRekorOrigin {
		t.Errorf("proof origin = %q, want %q", p.Checkpoint.Origin, liveRekorOrigin)
	}
	if len(p.Checkpoint.Extensions) != 0 {
		t.Errorf("proof checkpoint has %d extension lines", len(p.Checkpoint.Extensions))
	}
	if len(p.Note.Sigs) < 2 {
		t.Errorf("note has %d signature lines, want at least 2 (log and witnesses)", len(p.Note.Sigs))
	}
	t.Logf("entry at index %d in a tree of size %d, note carries %d signature lines",
		p.Index, p.Checkpoint.Size, len(p.Note.Sigs))
}
