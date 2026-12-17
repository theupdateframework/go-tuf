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
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"testing"
)

// vkeyString builds the vkey text for name, signature type and key data.
func vkeyString(name string, sigType byte, keyData []byte) string {
	return fmt.Sprintf("%s+%08x+%s", name, ComputeKeyID(name, sigType, keyData),
		base64.StdEncoding.EncodeToString(append([]byte{sigType}, keyData...)))
}

// parseTestVKey parses a vkey built by vkeyString and fails the test on error.
func parseTestVKey(t *testing.T, name string, sigType byte, keyData []byte) *VKey {
	t.Helper()
	vk, err := ParseVKey(vkeyString(name, sigType, keyData))
	if err != nil {
		t.Fatalf("ParseVKey(%s): %v", name, err)
	}
	return vk
}

// newEd25519Key returns an Ed25519 key pair.
func newEd25519Key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub, priv
}

// newMLDSA44Key returns an ML-DSA-44 key pair.
func newMLDSA44Key(t *testing.T) (*mldsa.PublicKey, *mldsa.PrivateKey) {
	t.Helper()
	sk, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey: %v", err)
	}
	return sk.Public().(*mldsa.PublicKey), sk
}

// mustHex decodes a hex string or fails the test.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}
