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
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"fmt"
	"time"
)

// cosignatureFutureAllowance is the clock-skew allowance applied when a
// cosignature timestamp is checked against the current time.
const cosignatureFutureAllowance = 5 * time.Minute

// DefaultCosignatureFutureAllowance is the allowance WithRejectFutureCosignatures
// gets when its caller has no policy of its own.
const DefaultCosignatureFutureAllowance = cosignatureFutureAllowance

// VerifyNoteSignature checks one signature of a signed note under one
// verifier key. Types 0x01 (Ed25519 log signature over the note text),
// 0x04 (Ed25519 checkpoint cosignature) and 0x06 (ML-DSA-44 checkpoint
// cosignature) are supported; other types error.
//
// With rejectFuture set, a cosignature timestamp later than now plus the
// package's clock-skew allowance fails.
func VerifyNoteSignature(vkey *VKey, note *SignedNote, cp *Checkpoint,
	sig NoteSig, now time.Time, rejectFuture bool) error {
	return verifyNoteSignature(vkey, note, cp, sig, now, rejectFuture, cosignatureFutureAllowance)
}

// verifyNoteSignature is VerifyNoteSignature with the clock-skew allowance
// explicit, so the Verifier can carry the allowance its client chose.
func verifyNoteSignature(vkey *VKey, note *SignedNote, cp *Checkpoint,
	sig NoteSig, now time.Time, rejectFuture bool, allowance time.Duration) error {
	if sig.KeyID != vkey.KeyID {
		return fmt.Errorf("signature key ID %08x does not match key %08x", sig.KeyID, vkey.KeyID)
	}
	switch vkey.Type {
	case SigTypeEd25519Note:
		if len(vkey.KeyData) != ed25519KeySize {
			return fmt.Errorf("ed25519 key has %d bytes, expected %d", len(vkey.KeyData), ed25519KeySize)
		}
		if !ed25519.Verify(ed25519.PublicKey(vkey.KeyData), []byte(note.Text), sig.Body) {
			return fmt.Errorf("ed25519 signature does not verify")
		}
		return nil
	case SigTypeEd25519Cosign, SigTypeMLDSA44Cosign:
		timestamp, err := cosignatureTimestamp(sig.Body, vkey.Type)
		if err != nil {
			return err
		}
		if rejectFuture {
			limit := now.Add(allowance).Unix()
			if limit < 0 || timestamp > uint64(limit) {
				return fmt.Errorf("cosignature timestamp %d is in the future", timestamp)
			}
		}
		if vkey.Type == SigTypeEd25519Cosign {
			if len(vkey.KeyData) != ed25519KeySize {
				return fmt.Errorf("ed25519 key has %d bytes, expected %d", len(vkey.KeyData), ed25519KeySize)
			}
			if len(sig.Body) != 8+ed25519SigSize {
				return fmt.Errorf("ed25519 cosignature has %d bytes, expected %d", len(sig.Body), 8+ed25519SigSize)
			}
			msg, err := Ed25519CosignatureMessage(cp.Origin, cp.Size, cp.RootHash, cp.Extensions, timestamp)
			if err != nil {
				return err
			}
			if !ed25519.Verify(ed25519.PublicKey(vkey.KeyData), msg, sig.Body[8:]) {
				return fmt.Errorf("ed25519 cosignature does not verify")
			}
			return nil
		}
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA44(), vkey.KeyData)
		if err != nil {
			return fmt.Errorf("bad ML-DSA-44 key: %w", err)
		}
		msg, err := MLDSA44CosignatureMessage(vkey.Name, timestamp, cp.Origin, 0, cp.Size, cp.RootHash)
		if err != nil {
			return err
		}
		if err := mldsa.Verify(pk, msg, sig.Body[8:], nil); err != nil {
			return fmt.Errorf("ML-DSA-44 cosignature does not verify: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unsupported signature type %#02x", vkey.Type)
	}
}

// cosignatureTimestamp extracts the 8-byte big-endian timestamp that
// prefixes the body of a timestamped cosignature line. It is a uint64: an
// int64 cast would wrap a timestamp above 2^63-1 into a negative number,
// which the reject-future check would then always pass.
func cosignatureTimestamp(body []byte, sigType byte) (uint64, error) {
	want := 8 + mldsa44SigSize
	if sigType == SigTypeEd25519Cosign {
		want = 8 + ed25519SigSize
	}
	if len(body) != want {
		return 0, fmt.Errorf("cosignature body has %d bytes, expected %d", len(body), want)
	}
	return binary.BigEndian.Uint64(body[:8]), nil
}
