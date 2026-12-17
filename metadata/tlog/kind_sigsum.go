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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// sigsum-v1 (Sigsum log protocol v1).
type kindSigsumV1 struct{}

const (
	sigsumTreeNamePrefix = "sigsum.org/v1/tree/"
	sigsumTreeLeafPrefix = "sigsum.org/v1/tree-leaf"
)

func (kindSigsumV1) Name() string { return KindSigsumV1 }

func (kindSigsumV1) AllowedLogTypes() map[byte]bool {
	return map[byte]bool{SigTypeEd25519Note: true}
}

// CheckOrigin enforces the sigsum origin rule: each supported log vkey's
// name must equal sigsum.org/v1/tree/HEX(SHA-256(K)) with K the vkey's
// 32-byte key data.
func (kindSigsumV1) CheckOrigin(vkeys []*VKey) error {
	for _, vk := range vkeys {
		sum := sha256.Sum256(vk.KeyData)
		want := sigsumTreeNamePrefix + hex.EncodeToString(sum[:])
		if vk.Name != want {
			return fmt.Errorf("sigsum-v1: log key name %q is not the origin %q", vk.Name, want)
		}
	}
	return nil
}

// sigsumLeafMessage returns the message a submitter signs:
// "sigsum.org/v1/tree-leaf" || 0x00 || checksum, with checksum SHA-256(E)
// and E SHA-256(statement).
func sigsumLeafMessage(statement []byte) (checksum, msg []byte) {
	e := sha256.Sum256(statement)
	checksum = sumToSlice(sha256.Sum256(e[:]))
	msg = append([]byte(sigsumTreeLeafPrefix), 0x00)
	msg = append(msg, checksum...)
	return checksum, msg
}

func sumToSlice(sum [32]byte) []byte {
	b := make([]byte, len(sum))
	copy(b, sum[:])
	return b
}

func (kindSigsumV1) VerifyLeaf(statement, extra []byte, submitters []*SubmitterKey) ([]byte, error) {
	if len(extra) != ed25519SigSize {
		return nil, fmt.Errorf("sigsum-v1: the extra line is %d bytes, expected %d", len(extra), ed25519SigSize)
	}
	checksum, msg := sigsumLeafMessage(statement)
	for _, sk := range submitters {
		if sk.scheme != SubmitterSchemeEd25519 || sk.ed25519Pub == nil {
			continue
		}
		if !ed25519.Verify(sk.ed25519Pub, msg, extra) {
			continue
		}
		keyHash := sha256.Sum256(sk.ed25519Pub)
		// The TAP formula is SHA-256(0x00 || checksum || signature ||
		// key_hash): the 0x00 is part of the formula, not an RFC 6962 leaf
		// prefix to add again.
		leaf := append(append(append([]byte{0x00}, checksum...), extra...), keyHash[:]...)
		return sumToSlice(sha256.Sum256(leaf)), nil
	}
	return nil, errors.New("sigsum-v1: no submitter key's signature verifies")
}

func (kindSigsumV1) BuildEntry(statement []byte, key *SubmitterKey, signer crypto.Signer) (*Entry, error) {
	if key.scheme != SubmitterSchemeEd25519 || key.ed25519Pub == nil {
		return nil, fmt.Errorf("sigsum-v1: key with scheme %q is not a sigsum-v1 submitter key", key.scheme)
	}
	checksum, msg := sigsumLeafMessage(statement)
	// Ed25519 signs the message directly.
	sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
	if err != nil {
		return nil, fmt.Errorf("sigsum-v1: signing: %w", err)
	}
	if len(sig) != ed25519SigSize {
		return nil, fmt.Errorf("sigsum-v1: signature is %d bytes, expected %d", len(sig), ed25519SigSize)
	}
	keyHash := sha256.Sum256(key.ed25519Pub)
	leaf := append(append(append([]byte{0x00}, checksum...), sig...), keyHash[:]...)
	return &Entry{
		Kind:         KindSigsumV1,
		Statement:    statement,
		EntryID:      checksum,
		LeafHash:     sumToSlice(sha256.Sum256(leaf)),
		Extra:        sig,
		Signature:    sig,
		SubmitterKey: key.Key,
	}, nil
}
