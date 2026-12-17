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
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// Signature type bytes of signed-note verifier keys (c2sp.org/signed-note).
const (
	SigTypeEd25519Note   byte = 0x01 // Ed25519 signature, logs only
	SigTypeEd25519Cosign byte = 0x04 // timestamped Ed25519 checkpoint cosignature
	SigTypeMLDSA44Cosign byte = 0x06 // timestamped ML-DSA-44 checkpoint cosignature
)

// ed25519KeySize and mldsa44KeySize are the public key lengths of the
// supported signature types.
const (
	ed25519KeySize   = 32
	mldsa44KeySize   = 1312
	mldsa44SigSize   = 2420
	ed25519SigSize   = 64
	cosignIDSize     = 4 // signed-note key ID prefix of a signature line
	maxKeyNameLength = 255
)

// VKey is a parsed c2sp.org/signed-note verifier key string
// "<name>+<key ID>+<base64(type || public key)>".
type VKey struct {
	Name    string // key name (for logs: the origin)
	KeyID   uint32 // the stated key ID, big-endian value of the 8 hex digits
	Type    byte   // signature type, first decoded byte
	KeyData []byte // the public key material after the type byte
	Raw     string // the original vkey text
}

// ParseVKey parses a verifier key string. It reports only format errors:
// a stated key ID that differs from the computed one, or a type outside
// the supported set, parses fine and makes the key unsupported, not
// invalid (the TAP's Validity and Unsupported keys sections).
func ParseVKey(s string) (*VKey, error) {
	// The key data may contain more '+' characters, so split at the first two.
	name, rest, ok := cutPlus(s)
	if !ok {
		return nil, fmt.Errorf("vkey %q has no key ID separator", truncate(s))
	}
	idText, dataText, ok := cutPlus(rest)
	if !ok {
		return nil, fmt.Errorf("vkey %q has no key data separator", truncate(s))
	}
	if err := validateKeyName(name); err != nil {
		return nil, fmt.Errorf("vkey %q: %w", truncate(s), err)
	}
	if len(idText) != 8 {
		return nil, fmt.Errorf("vkey %q: key ID is not 8 hex digits", truncate(s))
	}
	for _, c := range idText {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, fmt.Errorf("vkey %q: key ID is not 8 lowercase hex digits", truncate(s))
		}
	}
	idBytes, err := hex.DecodeString(idText)
	if err != nil {
		return nil, fmt.Errorf("vkey %q: bad key ID: %w", truncate(s), err)
	}
	keyData, err := decodeCanonicalBase64(dataText)
	if err != nil {
		return nil, fmt.Errorf("vkey %q: %w", truncate(s), err)
	}
	if len(keyData) < 2 {
		return nil, fmt.Errorf("vkey %q: key data is too short for a signature type and key", truncate(s))
	}
	return &VKey{
		Name:    name,
		KeyID:   uint32(idBytes[0])<<24 | uint32(idBytes[1])<<16 | uint32(idBytes[2])<<8 | uint32(idBytes[3]),
		Type:    keyData[0],
		KeyData: keyData[1:],
		Raw:     s,
	}, nil
}

// cutPlus splits s at the first '+', like strings.Cut, and reports whether
// the separator was found.
func cutPlus(s string) (before, after string, found bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == '+' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// ComputeKeyID returns the key ID of a verifier key:
// SHA-256(name || 0x0A || sigType || key)[:4], big-endian.
func ComputeKeyID(name string, sigType byte, keyData []byte) uint32 {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0x0A})
	h.Write([]byte{sigType})
	h.Write(keyData)
	sum := h.Sum(nil)
	return uint32(sum[0])<<24 | uint32(sum[1])<<16 | uint32(sum[2])<<8 | uint32(sum[3])
}

// ExpectedKeyID returns the key ID the signature type defines for v.
// A vkey whose stated key ID differs from it is unsupported.
func (v *VKey) ExpectedKeyID() uint32 {
	return ComputeKeyID(v.Name, v.Type, v.KeyData)
}

// ValidateKeyName reports whether name satisfies the TAP's verifier key
// name rule: non-empty, no '+', no code point below U+0021, none of the
// listed separators and spaces, and nothing from U+2000 to U+200A or from
// U+D800 to U+DFFF.
func ValidateKeyName(name string) error {
	return validateKeyName(name)
}

func validateKeyName(name string) error {
	if name == "" {
		return fmt.Errorf("key name is empty")
	}
	for _, r := range name {
		switch {
		case r < 0x21:
			return fmt.Errorf("key name %q contains code point U+%04X below U+0021", name, r)
		case r == '+':
			return fmt.Errorf("key name %q contains '+'", name)
		case r == 0x7F || r == 0x85 || r == 0xA0 || r == 0x1680 || r == 0x2028 ||
			r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000 || r == 0xFFFD:
			return fmt.Errorf("key name %q contains forbidden code point U+%04X", name, r)
		case r >= 0x2000 && r <= 0x200A:
			return fmt.Errorf("key name %q contains forbidden code point U+%04X", name, r)
		case r >= 0xD800 && r <= 0xDFFF:
			return fmt.Errorf("key name %q contains a surrogate code point", name)
		}
	}
	return nil
}

// keyDataLength returns the required public key length for a signature
// type, and whether the type is supported.
func keyDataLength(sigType byte) (int, bool) {
	switch sigType {
	case SigTypeEd25519Note, SigTypeEd25519Cosign:
		return ed25519KeySize, true
	case SigTypeMLDSA44Cosign:
		return mldsa44KeySize, true
	}
	return 0, false
}

// CheckKeyMaterial reports whether a vkey's key ID is the one its signature
// type defines, its key length matches the type, and its name fits the
// ML-DSA-44 cosignature message when the type is 0x06. A vkey that fails
// this check is unsupported rather than invalid.
func CheckKeyMaterial(vk *VKey) bool {
	length, ok := keyDataLength(vk.Type)
	if !ok || len(vk.KeyData) != length {
		return false
	}
	if vk.KeyID != vk.ExpectedKeyID() {
		return false
	}
	if vk.Type == SigTypeMLDSA44Cosign && len(vk.Name) > cosignatureMaxFieldLength {
		return false
	}
	return true
}

// decodeCanonicalBase64 decodes standard base64 with padding, rejecting
// anything that is not canonical: it decodes strictly and re-encodes, and
// the encodings must match. This rejects missing padding, embedded
// whitespace, URL-safe alphabets and non-zero trailing bits.
func decodeCanonicalBase64(s string) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not canonical standard base64: %w", err)
	}
	if base64.StdEncoding.EncodeToString(decoded) != s {
		return nil, fmt.Errorf("not canonical standard base64")
	}
	return decoded, nil
}

// encodeCanonicalBase64 encodes to canonical standard base64 with padding.
func encodeCanonicalBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// isValidUTF8WithoutControl reports whether s is valid UTF-8 and contains
// no control characters below U+0020 other than newline. Signed-note texts
// and statements must both satisfy this.
func isValidUTF8WithoutControl(s string, allowNewline bool) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("text is not valid UTF-8")
	}
	for _, r := range s {
		if r == '\n' && allowNewline {
			continue
		}
		if r < 0x20 {
			return fmt.Errorf("text contains control character U+%04X", r)
		}
	}
	return nil
}

// nameHasUnicodeSpace reports whether name contains a Unicode space
// character, which key and cosigner names must not.
func nameHasUnicodeSpace(name string) bool {
	for _, r := range name {
		if unicode.IsSpace(r) {
			return true
		}
	}
	return false
}
