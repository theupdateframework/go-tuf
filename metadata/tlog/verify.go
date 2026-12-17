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
	"fmt"
	"time"
)

// Verifier checks tlog-proofs against one validated configuration. Pure:
// bytes in, error out, no I/O.
type Verifier struct {
	cfg          *Config
	now          time.Time // fixed at construction, as the TAP's update start time
	rejectFuture bool
	allowance    time.Duration
}

// NewVerifier returns a verifier for cfg. The verifier takes the current
// time once, here, so that all checks in one update see the same clock.
func NewVerifier(cfg *Config) *Verifier {
	return &Verifier{cfg: cfg, now: time.Now(), allowance: cosignatureFutureAllowance}
}

// Verify runs TAP proof verification steps 3 to 7 on one proof for the file
// identified by path, version and digest. Step 1 (statement) is done by the
// caller; step 2 (obtaining the proof) is the Client's job.
func (v *Verifier) Verify(statement []byte, path string, version int64,
	digest []byte, proof []byte) error {
	if !v.cfg.Enabled() {
		return fmt.Errorf("%w: logging is disabled", ErrNotLogged)
	}
	// The client-direction half of step 1: the path must not name U+FFFD
	// or a surrogate, which some JSON decoders fold together.
	if err := CheckPath(path); err != nil {
		return stepError(1, "build the statement", err)
	}
	// Step 3: parse the proof and its checkpoint.
	p, err := ParseProof(proof)
	if err != nil {
		return stepError(3, "parse the proof", err)
	}
	// Step 4: select the log and check its signature.
	selected := v.selectLog(p.Checkpoint.Origin)
	if selected == nil {
		return stepError(4, "check the log signature",
			fmt.Errorf("no listed log of a supported kind has the origin %q", p.Checkpoint.Origin))
	}
	if err := selected.kind.CheckOrigin(selected.supported); err != nil {
		return stepError(4, "check the log signature", err)
	}
	if err := v.verifyHybrid(selected, p.Note, p.Checkpoint); err != nil {
		return stepError(4, "check the log signature", err)
	}
	// Step 5: count the witnesses.
	if err := v.countWitnesses(selected, p.Note, p.Checkpoint); err != nil {
		return err
	}
	// Step 6: compute the leaf hash.
	leafHash, err := selected.kind.VerifyLeaf(statement, p.Extra, v.cfg.submitters)
	if err != nil {
		return stepError(6, "compute the leaf hash", err)
	}
	// Step 7: check inclusion.
	if err := VerifyInclusion(leafHash, p.Index, p.Checkpoint.Size, p.Path, p.Checkpoint.RootHash); err != nil {
		return stepError(7, "check inclusion", err)
	}
	return nil
}

// selectLog returns the listed log of a supported kind whose origin equals
// the checkpoint's, or nil.
func (v *Verifier) selectLog(origin string) *logConfig {
	for _, lc := range v.cfg.logs {
		if lc.kind != nil && lc.origin == origin {
			return lc
		}
	}
	return nil
}

// verifyHybrid applies the hybrid rule to one set of supported keys: every
// key must have a signature line with its name and key ID that verifies
// under it. A single faulty signature only stops that key's owner from
// counting; it does not invalidate the note.
func (v *Verifier) verifyHybrid(lc *logConfig, note *SignedNote, cp *Checkpoint) error {
	if len(lc.supported) == 0 {
		return fmt.Errorf("the log has no supported key")
	}
	for _, vk := range lc.supported {
		if err := v.verifyKeySigned(vk, note, cp); err != nil {
			return err
		}
	}
	return nil
}

// verifyKeySigned checks that the note carries, for vk, a signature line
// with its name and key ID that verifies under it.
func (v *Verifier) verifyKeySigned(vk *VKey, note *SignedNote, cp *Checkpoint) error {
	for _, sig := range note.Sigs {
		if sig.Name != vk.Name || sig.KeyID != vk.KeyID {
			continue
		}
		return verifyNoteSignature(vk, note, cp, sig, v.now, v.rejectFuture, v.allowance)
	}
	return fmt.Errorf("the checkpoint carries no signature line for key %q with key ID %08x", vk.Name, vk.KeyID)
}

// countWitnesses counts the witnesses that co-signed the checkpoint under
// the hybrid rule and requires the threshold.
func (v *Verifier) countWitnesses(lc *logConfig, note *SignedNote, cp *Checkpoint) error {
	count := 0
	for _, w := range lc.witnesses {
		if len(w.supported) == 0 {
			continue
		}
		counted := true
		for _, vk := range w.supported {
			if err := v.verifyKeySigned(vk, note, cp); err != nil {
				counted = false
				break
			}
		}
		if counted {
			count++
		}
	}
	if count < int(lc.threshold) {
		return stepError(5, "count the witnesses",
			fmt.Errorf("%d of %d witnesses co-signed the checkpoint, the threshold is %d", count, len(lc.witnesses), lc.threshold))
	}
	return nil
}

// stepError wraps a failed verification step, naming the step and marking
// the file as not verifiably logged.
func stepError(step int, name string, err error) error {
	return fmt.Errorf("%w: step %d (%s): %w", ErrNotLogged, step, name, err)
}
