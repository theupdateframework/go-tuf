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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// Entry is one signed log entry to submit (repository direction).
type Entry struct {
	Kind         string
	Statement    []byte // published at tlog/HEX(EntryID).tlog-statement
	EntryID      []byte
	LeafHash     []byte
	Extra        []byte        // the proof file's extra line: the submitter signature
	Signature    []byte        // raw signature, for tlog/HEX(SHA-256(sig)).tlog-signature
	SubmitterKey *metadata.Key // optional, lets a log verify the entry
}

// Log is one transparency log the repository submits to. Implementations
// add the entry and return a complete tlog-proof file whose checkpoint
// includes it and satisfies the configuration (the Submitter re-verifies
// the proof before publishing, so a broken Log cannot produce an
// unpublishable file).
type Log interface {
	Kind() string
	Origin() string
	// Submit adds the entry and returns the proof file. A ctx that is
	// cancelled or passes its deadline aborts the submission.
	Submit(ctx context.Context, entry *Entry) (proof []byte, err error)
}

// Submitter logs metadata files to one log with one submitter key.
type Submitter struct {
	cfg    *Config
	log    Log
	key    *SubmitterKey
	signer crypto.Signer
}

// NewSubmitter returns a submitter that logs to log with key and signer.
// The key must be a supported submitter key of cfg.
func NewSubmitter(cfg *Config, log Log, key *metadata.Key,
	signer crypto.Signer) (*Submitter, error) {
	if cfg == nil || log == nil {
		return nil, fmt.Errorf("tlog: nil config or log")
	}
	if !cfg.Enabled() {
		return nil, fmt.Errorf("tlog: logging is not enabled in the configuration")
	}
	if key == nil || signer == nil {
		return nil, fmt.Errorf("tlog: nil key or signer")
	}
	var sk *SubmitterKey
	for _, candidate := range cfg.submitters {
		if sameSubmitterKey(candidate, key) {
			sk = candidate
			break
		}
	}
	if sk == nil {
		return nil, fmt.Errorf("tlog: key is not a supported submitter key of the configuration")
	}
	if _, ok := KindByName(log.Kind()); !ok {
		return nil, fmt.Errorf("tlog: log kind %q is not supported", log.Kind())
	}
	return &Submitter{cfg: cfg, log: log, key: sk, signer: signer}, nil
}

// sameSubmitterKey reports whether the supported key candidate is the same
// public key as key: same pointer, or same keytype, scheme and raw bytes.
func sameSubmitterKey(candidate *SubmitterKey, key *metadata.Key) bool {
	if candidate.Key == key {
		return true
	}
	if candidate.Key.Type != key.Type || candidate.Key.Scheme != key.Scheme {
		return false
	}
	if candidate.Key.Value.PublicKey == key.Value.PublicKey {
		return true
	}
	// Same PEM content is the common case; compare raw bytes for a
	// re-encoded but identical key.
	algoA, rawA := rawSubmitterBytes(candidate)
	algoB, rawB := rawMetadataKeyBytes(key)
	return algoA == algoB && algoA != "" && string(rawA) == string(rawB)
}

// LogFile runs the TAP repository operations for one file: compute D, the
// statement and S; build and sign the entry; return the files to publish
// under tlog/ keyed by repository-relative name, including
// tlog/HEX(S).tlog-proof verified against cfg. The caller publishes them
// before the metadata that refers to the file (TAP: the proof MUST be
// available first).
func (s *Submitter) LogFile(ctx context.Context, path string, version int64, file []byte) (map[string][]byte, error) {
	digest := sha256.Sum256(file)
	statement, err := BuildStatement(path, version, digest[:])
	if err != nil {
		return nil, err
	}
	statementDigest := StatementDigest(statement)
	kind, ok := KindByName(s.log.Kind())
	if !ok {
		return nil, fmt.Errorf("tlog: log kind %q is not supported", s.log.Kind())
	}
	entry, err := kind.BuildEntry(statement, s.key, s.signer)
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{
		StatementName(entry.EntryID): statement,
		CopyName(digest[:], "json"):  file,
	}
	if kind.Name() == KindIdleafDraft {
		// The leaf holds only the signature's hash, so the repository MUST
		// publish the signature file for this kind.
		files[SignatureName(entry.Signature)] = entry.Signature
	}
	proof, err := s.log.Submit(ctx, entry)
	if err != nil {
		return nil, fmt.Errorf("tlog: submitting to %q: %w", s.log.Origin(), err)
	}
	// Re-verify the returned proof before publishing it: a broken Log
	// cannot produce an unpublishable file.
	verifier := NewVerifier(s.cfg)
	if err := verifier.Verify(statement, path, version, digest[:], proof); err != nil {
		return nil, fmt.Errorf("tlog: the log returned a proof that does not verify: %w", err)
	}
	files[ProofName(statementDigest)] = proof
	return files, nil
}

// ProofName returns the repository-relative name of the proof file for a
// statement digest: tlog/<hex>.tlog-proof.
func ProofName(statementDigest []byte) string {
	return "tlog/" + hex.EncodeToString(statementDigest) + ".tlog-proof"
}

// StatementName returns the repository-relative name of the statement file
// for an entry ID: tlog/<hex>.tlog-statement.
func StatementName(entryID []byte) string {
	return "tlog/" + hex.EncodeToString(entryID) + ".tlog-statement"
}

// SignatureName returns the repository-relative name of the signature file
// for an entry's submitter signature: tlog/<hex(SHA-256(sig))>.tlog-signature.
func SignatureName(signature []byte) string {
	sum := sha256.Sum256(signature)
	return "tlog/" + hex.EncodeToString(sum[:]) + ".tlog-signature"
}

// CopyName returns the repository-relative name of the copy of a logged
// file: tlog/<hex(D)>.<ext>.
func CopyName(digest []byte, ext string) string {
	return "tlog/" + hex.EncodeToString(digest) + "." + ext
}

// ValidateDelegations rejects role names that begin with tlog/ or equal a
// top-level role name, which the TAP forbids while logging is enabled,
// because these would collide with the tlog/ paths and with the statement
// paths of top-level files. It checks the delegations of the given
// targets metadata; the caller applies it to each delegated targets file
// in turn, which checks the delegation graph recursively. A succinct
// delegation is rejected when its name prefix puts every generated name
// under tlog/.
func ValidateDelegations(targets *metadata.Metadata[metadata.TargetsType]) error {
	if targets == nil || targets.Signed.Delegations == nil {
		return nil
	}
	delegations := targets.Signed.Delegations
	for _, role := range delegations.Roles {
		if err := checkDelegatedRoleName(role.Name); err != nil {
			return err
		}
	}
	if sr := delegations.SuccinctRoles; sr != nil {
		if err := checkDelegatedRoleNamePrefix(sr.NamePrefix); err != nil {
			return err
		}
	}
	return nil
}

func checkDelegatedRoleName(name string) error {
	if err := checkDelegatedRoleNamePrefix(name); err != nil {
		return err
	}
	for _, topLevel := range metadata.TOP_LEVEL_ROLE_NAMES {
		if name == topLevel {
			return fmt.Errorf("tlog: delegated role name %q equals a top-level role name", name)
		}
	}
	return nil
}

func checkDelegatedRoleNamePrefix(prefix string) error {
	if strings.HasPrefix(prefix, "tlog/") {
		return fmt.Errorf("tlog: delegated role name %q begins with tlog/", prefix)
	}
	return nil
}
