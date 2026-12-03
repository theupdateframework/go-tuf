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

package metadata

import (
	"crypto/sha256"
	"crypto/sha512"
	"hash"
	"sync"

	"golang.org/x/crypto/blake2b"
)

var (
	hashAlgorithmsMu sync.RWMutex
	// hashAlgorithms maps the name of each hash algorithm that can be used
	// for the hashes of target and metadata files to a function returning a
	// new hash.Hash for it
	hashAlgorithms = map[string]func() hash.Hash{
		"sha256":      sha256.New,
		"sha512":      sha512.New,
		"blake2b":     newBLAKE2b512,
		"blake2b-256": newBLAKE2b256,
	}
)

// RegisterHashAlgorithm makes a hash algorithm available under the given name
// for the hashes of target and metadata files. TargetFiles.FromBytes and
// TargetFiles.FromFile can then generate hashes with it, and
// TargetFiles.VerifyLengthHashes and MetaFiles.VerifyLengthHashes can verify
// them. newHash must return a new hash.Hash for the algorithm on every call.
//
// "sha256", "sha512", "blake2b" (BLAKE2b with a 64-byte digest) and
// "blake2b-256" (BLAKE2b with a 32-byte digest) are registered by default. The
// BLAKE2b names match the ones used by python-tuf, so metadata using them is
// portable between the two implementations.
//
// RegisterHashAlgorithm is usually called from an init function. It panics if
// name is empty, if newHash is nil or if an algorithm is already registered
// under name, so a registered algorithm can never be replaced.
func RegisterHashAlgorithm(name string, newHash func() hash.Hash) {
	if name == "" {
		panic("metadata: RegisterHashAlgorithm called with an empty name")
	}
	if newHash == nil {
		panic("metadata: RegisterHashAlgorithm called with a nil function for " + name)
	}
	hashAlgorithmsMu.Lock()
	defer hashAlgorithmsMu.Unlock()
	if _, ok := hashAlgorithms[name]; ok {
		panic("metadata: RegisterHashAlgorithm called twice for " + name)
	}
	hashAlgorithms[name] = newHash
}

// newHasher returns a new hash.Hash for the hash algorithm registered under
// the given name, or nil if there is none
func newHasher(algorithm string) hash.Hash {
	hashAlgorithmsMu.RLock()
	newHash, ok := hashAlgorithms[algorithm]
	hashAlgorithmsMu.RUnlock()
	if !ok {
		return nil
	}
	return newHash()
}

// newBLAKE2b512 returns a new hash.Hash computing BLAKE2b with a 64-byte digest
func newBLAKE2b512() hash.Hash {
	// New512 only fails for keys longer than 64 bytes
	hasher, _ := blake2b.New512(nil)
	return hasher
}

// newBLAKE2b256 returns a new hash.Hash computing BLAKE2b with a 32-byte digest
func newBLAKE2b256() hash.Hash {
	// New256 only fails for keys longer than 64 bytes
	hasher, _ := blake2b.New256(nil)
	return hasher
}
