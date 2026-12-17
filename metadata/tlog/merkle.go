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
	"crypto/sha256"
	"errors"
	"fmt"
)

// LeafHash returns SHA-256(0x00 || leaf), the RFC 6962 leaf hash.
func LeafHash(leaf []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	return h.Sum(nil)
}

// NodeHash returns SHA-256(0x01 || l || r), the RFC 6962 node hash.
func NodeHash(l, r []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(l)
	h.Write(r)
	return h.Sum(nil)
}

// Tree is an append-only RFC 6962 Merkle tree held in memory.
type Tree struct {
	leafHashes [][]byte
}

// NewTree returns an empty tree.
func NewTree() *Tree { return &Tree{} }

// Append adds a leaf and returns its entry index.
func (t *Tree) Append(leafHash []byte) uint64 {
	index := uint64(len(t.leafHashes))
	t.leafHashes = append(t.leafHashes, leafHash)
	return index
}

// Size returns the number of entries.
func (t *Tree) Size() uint64 { return uint64(len(t.leafHashes)) }

// RootHash returns the root hash of the tree: SHA-256 of the empty string
// for an empty tree, the leaf hash of the single leaf of a one-leaf tree,
// and otherwise NodeHash over the roots of the two halves.
func (t *Tree) RootHash() []byte {
	return mth(t.leafHashes)
}

// mth computes the Merkle tree hash of a list of leaf hashes (RFC 6962
// section 2.1, using the k < n <= 2k split).
func mth(leaves [][]byte) []byte {
	if len(leaves) == 0 {
		sum := sha256.Sum256(nil)
		return sum[:]
	}
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := largestPowerOfTwoBelow(len(leaves))
	return NodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

// InclusionProof returns the audit path for entry index in a tree of the
// current size, leaf sibling first. It returns nil for an out-of-range
// index.
func (t *Tree) InclusionProof(index uint64) [][]byte {
	size := uint64(len(t.leafHashes))
	if index >= size {
		return nil
	}
	return path(index, t.leafHashes)
}

// path computes the RFC 6962 section 2.1.1 audit path for leaf m of a tree
// over the leaf hashes d.
func path(m uint64, d [][]byte) [][]byte {
	n := uint64(len(d))
	if n <= 1 {
		return nil
	}
	k := uint64(largestPowerOfTwoBelow(int(n)))
	var p [][]byte
	if m < k {
		p = path(m, d[:k])
		p = append(p, mth(d[k:]))
	} else {
		p = path(m-k, d[k:])
		p = append(p, mth(d[:k]))
	}
	return p
}

// largestPowerOfTwoBelow returns the largest power of two k with k < n.
func largestPowerOfTwoBelow(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

// ErrInclusion is the error underlying a failed inclusion proof check.
var ErrInclusion = errors.New("tlog: inclusion proof does not verify")

// VerifyInclusion checks an RFC 9162 section 2.1.3.2 inclusion proof of
// leafHash at index in a tree of size, against rootHash. Each path element
// must be 32 bytes.
func VerifyInclusion(leafHash []byte, index, size uint64, path [][]byte, rootHash []byte) error {
	if index >= size {
		return fmt.Errorf("%w: index %d is not below size %d", ErrInclusion, index, size)
	}
	for i, p := range path {
		if len(p) != rootHashSize {
			return fmt.Errorf("%w: path element %d has %d bytes, expected %d", ErrInclusion, i, len(p), rootHashSize)
		}
	}
	fn, sn := index, size-1
	r := leafHash
	pi := 0
	for sn != 0 {
		if pi >= len(path) {
			return fmt.Errorf("%w: path is too short", ErrInclusion)
		}
		p := path[pi]
		pi++
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if pi != len(path) {
		return fmt.Errorf("%w: path is too long", ErrInclusion)
	}
	if sn != 0 {
		return fmt.Errorf("%w: algorithm did not converge", ErrInclusion)
	}
	if string(r) != string(rootHash) {
		return fmt.Errorf("%w: root hash mismatch", ErrInclusion)
	}
	return nil
}
