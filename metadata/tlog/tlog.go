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

// Package tlog implements transparency logging of TUF metadata, following
// the draft TAP "Transparency logging of metadata"
// (https://github.com/kipz/taps-opk/blob/kipz/tlog-tap/tap_transparency_log.md).
//
// The root metadata may carry a transparency_log field that lists public
// transparency logs, the submitter keys that sign log entries, and each
// log's witnesses and threshold. A repository records each snapshot metadata
// file, and each metadata file that snapshot does not pin by SHA-256 hash,
// as entries in those logs and publishes a proof file next to each logged
// file. A client verifies that proof against the root's configuration
// before it trusts the file, so an attacker who holds the repository's
// online keys cannot show rogue metadata to chosen clients without the
// entry appearing in a public log.
//
// Terminology follows the TAP. A log is an RFC 6962 append-only Merkle tree
// over SHA-256 whose checkpoints are written in the c2sp.org/tlog-checkpoint
// format, carried in a c2sp.org/signed-note. A witness co-signs a checkpoint
// only if it is consistent with the last one it saw. A checkpoint satisfies
// the configuration when a listed log has signed it and at least that log's
// threshold of its witnesses have co-signed it, under the hybrid rule: a log
// or witness has signed a checkpoint when it has at least one supported key
// and the checkpoint carries, for each of its supported keys, a signature
// that verifies under that key.
//
// The package supports three log kinds, defined in the TAP's appendix:
//
//   - rekor-v2: Sigstore Rekor v2 logs with hashedrekord v0.0.2 entries
//     and ECDSA submitter keys;
//   - sigsum-v1: Sigsum log protocol v1 with Ed25519 submitter keys;
//   - idleaf-draft: the draft idleaf-tlog identity format with ML-DSA-44
//     submitter keys (provisional).
//
// Log and witness keys are c2sp.org/signed-note verifier keys (VKey), whose
// signature type byte names the algorithm. Submitter keys are ordinary TUF
// keys (metadata.Key) whose keytype and scheme name the algorithm.
//
// The package is split by concern: config validation, proof verification
// (Verifier), the client I/O policy (Client), and the repository side
// (Submitter). metadata/tlog/memlog provides an in-memory log for tests.
package tlog

import "errors"

// ErrNotLogged is the sentinel returned when a file is not verifiably
// logged: its proof is missing, does not parse, or fails verification.
var ErrNotLogged = errors.New("tlog: file is not verifiably logged")
