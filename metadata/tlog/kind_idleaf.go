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
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// idleaf-draft (C2SP#244 idleaf-tlog with ML-DSA-44 credentials). The
// format is provisional and may change before C2SP merges it.
type kindIdleafDraft struct{}

const idleafMessagePrefix = "c2sp.org/idleaf-tlog"

func (kindIdleafDraft) Name() string { return KindIdleafDraft }

func (kindIdleafDraft) AllowedLogTypes() map[byte]bool {
	return map[byte]bool{SigTypeEd25519Note: true, SigTypeEd25519Cosign: true, SigTypeMLDSA44Cosign: true}
}

// CheckOrigin: the key name is the log's origin, so there is no further rule.
func (kindIdleafDraft) CheckOrigin(vkeys []*VKey) error { return nil }

// idleafPrefix computes the owner hash and the prefix of an idleaf entry:
// owner_hash is SHA-256(0x06 || owner) and prefix is
// 0x01 || owner_hash || SHA-256(E), with E SHA-256(statement).
func idleafPrefix(owner, statement []byte) (ownerHash, prefix []byte) {
	ownerHash = sumToSlice(sha256.Sum256(append([]byte{0x06}, owner...)))
	e := sha256.Sum256(statement)
	eSum := sha256.Sum256(e[:])
	prefix = append([]byte{0x01}, ownerHash...)
	prefix = append(prefix, eSum[:]...)
	return ownerHash, prefix
}

func idleafMessage(prefix []byte) []byte {
	msg := append([]byte(idleafMessagePrefix), 0x00)
	return append(msg, prefix...)
}

// IdleafRequest returns the JSON body of an identity-log create-entry
// request (IdentityRequestV001): the entry digest as message, the owner
// key and algorithm, and the ML-DSA-44 signature.
func IdleafRequest(entry *Entry) ([]byte, error) {
	if entry == nil || entry.SubmitterKey == nil {
		return nil, errors.New("idleaf-draft: the entry has no submitter key")
	}
	sk, err := NewSubmitterKey(entry.SubmitterKey)
	if err != nil {
		return nil, fmt.Errorf("idleaf-draft: %w", err)
	}
	if sk.scheme != SubmitterSchemeIdleafMLDSA44 || sk.mldsaPub == nil {
		return nil, fmt.Errorf("idleaf-draft: key with scheme %q is not an idleaf-draft submitter key", sk.scheme)
	}
	e := sha256.Sum256(entry.Statement)
	return idleafRequestBody(
		encodeCanonicalBase64(e[:]),
		encodeCanonicalBase64(sk.owner),
		encodeCanonicalBase64(entry.Extra))
}

// idleafRequestBody builds the IdentityRequestV001 body for a public key
// credential, with no name-value pairs. As with rekorBody, the fixed shape
// is hand-serialised: the values are printable-ASCII constants and base64.
func idleafRequestBody(messageB64, ownerB64, signatureB64 string) ([]byte, error) {
	for _, v := range []string{messageB64, ownerB64, signatureB64} {
		if !isPrintableASCII(v) {
			return nil, fmt.Errorf("idleaf request value %q is not printable ASCII", v)
		}
	}
	body := `{"message":"` + messageB64 + `",` +
		`"publicKey":{"algorithm":"ML_DSA_44",` +
		`"publicKey":"` + ownerB64 + `",` +
		`"signature":"` + signatureB64 + `"}}`
	return []byte(body), nil
}

func (kindIdleafDraft) VerifyLeaf(statement, extra []byte, submitters []*SubmitterKey) ([]byte, error) {
	if len(extra) != mldsa44SigSize {
		return nil, fmt.Errorf("idleaf-draft: the extra line is %d bytes, expected %d", len(extra), mldsa44SigSize)
	}
	for _, sk := range submitters {
		if sk.scheme != SubmitterSchemeIdleafMLDSA44 || sk.mldsaPub == nil {
			continue
		}
		_, prefix := idleafPrefix(sk.owner, statement)
		// Pure ML-DSA-44 with an empty context, as the TAP requires.
		if err := mldsa.Verify(sk.mldsaPub, idleafMessage(prefix), extra, nil); err != nil {
			continue
		}
		leaf := append(append([]byte{}, prefix...), sumToSlice(sha256.Sum256(extra))...)
		return LeafHash(leaf), nil
	}
	return nil, errors.New("idleaf-draft: no submitter key's signature verifies")
}

func (kindIdleafDraft) BuildEntry(statement []byte, key *SubmitterKey, signer crypto.Signer) (*Entry, error) {
	if key.scheme != SubmitterSchemeIdleafMLDSA44 || key.mldsaPub == nil {
		return nil, fmt.Errorf("idleaf-draft: key with scheme %q is not an idleaf-draft submitter key", key.scheme)
	}
	_, prefix := idleafPrefix(key.owner, statement)
	// ML-DSA-44 signs the message directly, with an empty context.
	sig, err := signer.Sign(rand.Reader, idleafMessage(prefix), nil)
	if err != nil {
		return nil, fmt.Errorf("idleaf-draft: signing: %w", err)
	}
	if len(sig) != mldsa44SigSize {
		return nil, fmt.Errorf("idleaf-draft: signature is %d bytes, expected %d", len(sig), mldsa44SigSize)
	}
	e := sha256.Sum256(statement)
	eSum := sha256.Sum256(e[:])
	leaf := append(append([]byte{}, prefix...), sumToSlice(sha256.Sum256(sig))...)
	return &Entry{
		Kind:         KindIdleafDraft,
		Statement:    statement,
		EntryID:      eSum[:],
		LeafHash:     LeafHash(leaf),
		Extra:        sig,
		Signature:    sig,
		SubmitterKey: key.Key,
	}, nil
}
