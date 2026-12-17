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

import "crypto"

// Log kinds.
const (
	KindRekorV2     = "rekor-v2"
	KindSigsumV1    = "sigsum-v1"
	KindIdleafDraft = "idleaf-draft"
)

// Kind builds and verifies entries of one log kind.
type Kind interface {
	Name() string
	// AllowedLogTypes returns the log key signature types this kind allows.
	AllowedLogTypes() map[byte]bool
	// CheckOrigin enforces the kind's origin rule on each supported log
	// vkey of the selected log (verification step 4).
	CheckOrigin(vkeys []*VKey) error
	// VerifyLeaf computes the leaf hash from the statement, the proof's
	// extra data and the supported submitter keys of this kind
	// (verification step 6). Submitters are in root-listed order; the
	// first key whose signature verifies is used.
	VerifyLeaf(statement, extra []byte, submitters []*SubmitterKey) ([]byte, error)
	// BuildEntry signs the statement with one submitter key and returns
	// the entry to submit (repository direction).
	BuildEntry(statement []byte, key *SubmitterKey, signer crypto.Signer) (*Entry, error)
}

// KindByName returns the kind implementation for a log kind name. A kind
// this client does not support returns false, which makes the log's keys
// unsupported without making the field invalid.
func KindByName(name string) (Kind, bool) {
	switch name {
	case KindRekorV2:
		return kindRekorV2{}, true
	case KindSigsumV1:
		return kindSigsumV1{}, true
	case KindIdleafDraft:
		return kindIdleafDraft{}, true
	}
	return nil, false
}
