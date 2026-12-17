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
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestMerkleKnownRoots(t *testing.T) {
	empty := sha256.Sum256(nil)
	if got := NewTree().RootHash(); !bytes.Equal(got, empty[:]) {
		t.Errorf("empty tree root = %x, want SHA-256(\"\")", got)
	}
	leaf := LeafHash([]byte("one"))
	tree := NewTree()
	tree.Append(leaf)
	if got := tree.RootHash(); !bytes.Equal(got, leaf) {
		t.Errorf("one-leaf tree root = %x, want the leaf hash %x", got, leaf)
	}
}

func leafHashN(t *testing.T, n int) [][]byte {
	t.Helper()
	leaves := make([][]byte, n)
	for i := range leaves {
		leaves[i] = LeafHash([]byte(fmt.Sprintf("leaf %d", i)))
	}
	return leaves
}

func TestMerkleInclusionProofsAllSizes(t *testing.T) {
	for n := 1; n <= 40; n++ {
		leaves := leafHashN(t, n)
		tree := NewTree()
		for _, l := range leaves {
			tree.Append(l)
		}
		root := tree.RootHash()
		for i := 0; i < n; i++ {
			p := tree.InclusionProof(uint64(i))
			if err := VerifyInclusion(leaves[i], uint64(i), uint64(n), p, root); err != nil {
				t.Fatalf("size %d index %d: %v", n, i, err)
			}
		}
	}
}

func TestMerkleTamperedProofsFail(t *testing.T) {
	leaves := leafHashN(t, 8)
	tree := NewTree()
	for _, l := range leaves {
		tree.Append(l)
	}
	root := tree.RootHash()

	p := tree.InclusionProof(3)
	if err := VerifyInclusion(leaves[3], 3, 8, p, root); err != nil {
		t.Fatalf("valid proof failed: %v", err)
	}
	// Wrong index.
	if err := VerifyInclusion(leaves[3], 4, 8, p, root); err == nil {
		t.Errorf("wrong index accepted")
	}
	// Short path.
	if err := VerifyInclusion(leaves[3], 3, 8, p[:len(p)-1], root); err == nil {
		t.Errorf("short path accepted")
	}
	// Over-long path.
	long := append(append([][]byte{}, p...), p[0])
	if err := VerifyInclusion(leaves[3], 3, 8, long, root); err == nil {
		t.Errorf("over-long path accepted")
	}
	// Tampered root.
	badRoot := append([]byte{}, root...)
	badRoot[0] ^= 1
	if err := VerifyInclusion(leaves[3], 3, 8, p, badRoot); err == nil {
		t.Errorf("tampered root accepted")
	}
	// Tampered path element.
	badPath := append([][]byte{}, p...)
	badPath[0] = append([]byte{}, badPath[0]...)
	badPath[0][0] ^= 1
	if err := VerifyInclusion(leaves[3], 3, 8, badPath, root); err == nil {
		t.Errorf("tampered path accepted")
	}
	// Index out of range.
	if err := VerifyInclusion(leaves[3], 8, 8, p, root); err == nil {
		t.Errorf("index equal to size accepted")
	}
	// Path element of the wrong length.
	badLen := [][]byte{make([]byte, 31)}
	badLen = append(badLen, p...)
	if err := VerifyInclusion(leaves[3], 3, 8, badLen, root); err == nil {
		t.Errorf("short path element accepted")
	}
}

func TestMerkleEmptyPathForOneLeaf(t *testing.T) {
	leaves := leafHashN(t, 1)
	tree := NewTree()
	tree.Append(leaves[0])
	if p := tree.InclusionProof(0); len(p) != 0 {
		t.Errorf("one-leaf inclusion path = %x", p)
	}
	if err := VerifyInclusion(leaves[0], 0, 1, nil, tree.RootHash()); err != nil {
		t.Errorf("empty-path verification failed: %v", err)
	}
}

func TestMerkleAppendOnlyIndexes(t *testing.T) {
	tree := NewTree()
	for i := 0; i < 5; i++ {
		if got := tree.Append(LeafHash([]byte{byte(i)})); got != uint64(i) {
			t.Errorf("Append returned index %d", got)
		}
	}
	if tree.Size() != 5 {
		t.Errorf("Size = %d", tree.Size())
	}
	if p := tree.InclusionProof(5); p != nil {
		t.Errorf("InclusionProof of index == size returned %x", p)
	}
}
