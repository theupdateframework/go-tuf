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
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseVKeyRoundTrip(t *testing.T) {
	pub, _ := newEd25519Key(t)
	vk, err := ParseVKey(vkeyString("example.com", SigTypeEd25519Note, pub))
	if err != nil {
		t.Fatalf("ParseVKey: %v", err)
	}
	if vk.Name != "example.com" {
		t.Errorf("Name = %q", vk.Name)
	}
	if vk.Type != SigTypeEd25519Note {
		t.Errorf("Type = %#02x", vk.Type)
	}
	if string(vk.KeyData) != string(pub) {
		t.Errorf("KeyData mismatch")
	}
	if vk.ExpectedKeyID() != vk.KeyID {
		t.Errorf("stated key ID %08x does not match expected %08x", vk.KeyID, vk.ExpectedKeyID())
	}
	if vk.Raw != vkeyString("example.com", SigTypeEd25519Note, pub) {
		t.Errorf("Raw = %q", vk.Raw)
	}
}

func TestParseVKeyDataContainsPlus(t *testing.T) {
	// The key data may contain '+'; ParseVKey must split at the first two
	// only. Try keys until one encodes with a '+'.
	for i := 0; i < 50; i++ {
		pub, _ := newEd25519Key(t)
		s := base64.StdEncoding.EncodeToString(append([]byte{SigTypeEd25519Note}, pub...))
		if !strings.Contains(s, "+") {
			continue
		}
		vk, err := ParseVKey("name+00000001+" + s)
		if err != nil {
			t.Fatalf("ParseVKey: %v", err)
		}
		if string(vk.KeyData) != string(pub) {
			t.Errorf("KeyData mismatch for vkey with '+' in data")
		}
		return
	}
	t.Skip("no key encoded with '+' in 50 tries")
}

func TestParseVKeyNameRuleViolations(t *testing.T) {
	pub, _ := newEd25519Key(t)
	data := base64.StdEncoding.EncodeToString(append([]byte{SigTypeEd25519Note}, pub...))
	badCodePoints := []struct {
		r      rune
		reason string
	}{
		{' ', "U+0020 space"},
		{'\n', "U+000A newline"},
		{0x7F, "U+007F"},
		{0x85, "U+0085"},
		{0xA0, "U+00A0"},
		{0x1680, "U+1680"},
		{0x2028, "U+2028"},
		{0x2029, "U+2029"},
		{0x202F, "U+202F"},
		{0x205F, "U+205F"},
		{0x3000, "U+3000"},
		{0xFFFD, "U+FFFD"},
		{0x2000, "U+2000"},
		{0x2005, "U+2005"},
		{0x200A, "U+200A"},
	}
	for _, tc := range badCodePoints {
		name := "a" + string(tc.r) + "b"
		if _, err := ParseVKey(name + "+00000001+" + data); err == nil {
			t.Errorf("name with %s was accepted", tc.reason)
		}
	}
	// Raw surrogate bytes decode as U+FFFD and are rejected.
	if _, err := ParseVKey("a\xed\xa0\x80b+00000001+" + data); err == nil {
		t.Errorf("surrogate-encoded name was accepted")
	}
	if _, err := ParseVKey("ok.name-1_2+00000001+" + data); err != nil {
		t.Errorf("plain name rejected: %v", err)
	}
	if err := ValidateKeyName("has+plus"); err == nil {
		t.Errorf("'+' accepted by ValidateKeyName")
	}
}

func TestParseVKeyIDForms(t *testing.T) {
	pub, _ := newEd25519Key(t)
	data := base64.StdEncoding.EncodeToString(append([]byte{SigTypeEd25519Note}, pub...))
	for _, id := range []string{"0000000", "000000000", "0000000A", "0000000a1", "abcdefgh", "000000 1", "0000000g", "00000001/"} {
		if _, err := ParseVKey("name+" + id + "+" + data); err == nil {
			t.Errorf("key ID %q was accepted", id)
		}
	}
	if _, err := ParseVKey("name+00000001+" + data); err != nil {
		t.Errorf("valid key ID rejected: %v", err)
	}
	if _, err := ParseVKey("name+deadbeef+" + data); err != nil {
		t.Errorf("mismatched stated key ID rejected: %v", err)
	}
}

func TestParseVKeyBase64Canonicity(t *testing.T) {
	// 1312 key bytes plus the type byte is 1313 bytes, whose canonical
	// encoding ends in one '='. The bytes are random so the standard
	// alphabet can contain '+' and '/'.
	pub := make([]byte, 1312)
	if _, err := crand.Read(pub); err != nil {
		t.Fatal(err)
	}
	std := base64.StdEncoding.EncodeToString(append([]byte{SigTypeMLDSA44Cosign}, pub...))
	cases := map[string]string{
		"missing padding":     strings.TrimRight(std, "="),
		"embedded whitespace": std[:10] + " " + std[11:],
		"url-safe alphabet":   base64.URLEncoding.EncodeToString(append([]byte{SigTypeMLDSA44Cosign}, pub...)),
		"empty":               "",
	}
	for label, s := range cases {
		if s == std {
			t.Fatalf("test bug: %s encoding equals the canonical one", label)
		}
		if _, err := ParseVKey("name+00000001+" + s); err == nil {
			t.Errorf("%s base64 was accepted", label)
		}
	}
	if _, err := ParseVKey("name+00000001+" + std); err != nil {
		t.Errorf("canonical base64 rejected: %v", err)
	}
}

func TestDecodeCanonicalBase64TrailingBits(t *testing.T) {
	// "AQ==" is the canonical encoding of 0x01; "AR==" has non-zero
	// trailing bits in the final quantum.
	if b, err := decodeCanonicalBase64("AQ=="); err != nil || len(b) != 1 || b[0] != 0x01 {
		t.Errorf("AQ==: %v %x", err, b)
	}
	if _, err := decodeCanonicalBase64("AR=="); err == nil {
		t.Errorf("AR== (non-zero trailing bits) was accepted")
	}
	if _, err := decodeCanonicalBase64("AQE="); err != nil {
		t.Errorf("AQE= rejected: %v", err)
	}
	if _, err := decodeCanonicalBase64("AQJ="); err == nil {
		t.Errorf("AQJ= (non-zero trailing bits) was accepted")
	}
}

func TestComputeKeyIDKnownAnswers(t *testing.T) {
	key := mustHex(t, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	h := sha256.New()
	h.Write([]byte("example.com"))
	h.Write([]byte{0x0A})
	h.Write([]byte{SigTypeEd25519Note})
	h.Write(key)
	want := h.Sum(nil)
	got := ComputeKeyID("example.com", SigTypeEd25519Note, key)
	if got != uint32(want[0])<<24|uint32(want[1])<<16|uint32(want[2])<<8|uint32(want[3]) {
		t.Errorf("ComputeKeyID = %08x, want %x", got, want[:4])
	}
	base := ComputeKeyID("example.com", SigTypeEd25519Note, make([]byte, 32))
	if base == ComputeKeyID("other.com", SigTypeEd25519Note, make([]byte, 32)) {
		t.Errorf("name does not affect key ID")
	}
	if base == ComputeKeyID("example.com", SigTypeEd25519Cosign, make([]byte, 32)) {
		t.Errorf("type does not affect key ID")
	}
	if base == ComputeKeyID("example.com", SigTypeEd25519Note, append(make([]byte, 31), 1)) {
		t.Errorf("key data does not affect key ID")
	}
}

func TestValidateKeyName(t *testing.T) {
	if err := ValidateKeyName("good-name.example.org"); err != nil {
		t.Errorf("good name rejected: %v", err)
	}
	if err := ValidateKeyName(""); err == nil {
		t.Errorf("empty name accepted")
	}
	if err := ValidateKeyName("has space"); err == nil {
		t.Errorf("space accepted")
	}
	if err := ValidateKeyName("a" + string(rune(0x200B)) + "b"); err != nil {
		// U+200B (zero width space) is above U+0021 and outside the
		// forbidden ranges, so the rule allows it.
		t.Errorf("U+200B rejected: %v", err)
	}
}

func TestVKeyMLDSASize(t *testing.T) {
	// A vkey with the ML-DSA-44 type and a wrong-length key parses, but is
	// later unsupported; parse-level checks are format-only.
	key := make([]byte, 100)
	vk, err := ParseVKey(vkeyString("name", SigTypeMLDSA44Cosign, key))
	if err != nil {
		t.Fatalf("ParseVKey: %v", err)
	}
	if vk.Type != SigTypeMLDSA44Cosign {
		t.Errorf("Type = %#02x", vk.Type)
	}
	if length, ok := keyDataLength(SigTypeMLDSA44Cosign); !ok || length != mldsa44KeySize {
		t.Errorf("keyDataLength(0x06) = %d, %v", length, ok)
	}
}
