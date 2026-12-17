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
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// rootHashSize is the SHA-256 root hash length of a tlog-checkpoint.
const rootHashSize = 32

// Checkpoint is a parsed c2sp.org/tlog-checkpoint note text.
type Checkpoint struct {
	Origin     string
	Size       uint64
	RootHash   []byte // 32 bytes
	Extensions []string
}

// ParseCheckpoint parses a tlog-checkpoint: an origin line, a tree size
// line, a root hash line, and any number of extension lines, each ended by
// a newline (c2sp.org/tlog-checkpoint), so at least three non-empty lines.
func ParseCheckpoint(text string) (*Checkpoint, error) {
	lines := strings.Split(text, "\n")
	// The text ends in a newline, so the final split element is empty.
	if len(lines) == 0 || lines[len(lines)-1] != "" {
		return nil, fmt.Errorf("checkpoint text does not end in a newline")
	}
	lines = lines[:len(lines)-1]
	if len(lines) < 3 {
		return nil, fmt.Errorf("checkpoint has %d lines, needs at least three", len(lines))
	}
	for _, line := range lines {
		if line == "" {
			return nil, fmt.Errorf("checkpoint has an empty line")
		}
	}
	cp := &Checkpoint{}
	if err := validateCosignerName(lines[0]); err != nil {
		return nil, fmt.Errorf("checkpoint: %w", err)
	}
	cp.Origin = lines[0]
	size, err := parseDecimal(lines[1], 64)
	if err != nil {
		return nil, fmt.Errorf("checkpoint: bad tree size %q: %w", lines[1], err)
	}
	cp.Size = size
	rootHash, err := decodeCanonicalBase64(lines[2])
	if err != nil {
		return nil, fmt.Errorf("checkpoint: bad root hash: %w", err)
	}
	if len(rootHash) != rootHashSize {
		return nil, fmt.Errorf("checkpoint: root hash is %d bytes, expected %d", len(rootHash), rootHashSize)
	}
	cp.RootHash = rootHash
	cp.Extensions = lines[3:]
	return cp, nil
}

// validateCosignerName applies the tlog-checkpoint cosigner name rule:
// non-empty, at most 255 bytes, no Unicode spaces, no '+', no control
// characters below U+0020.
func validateCosignerName(name string) error {
	if name == "" {
		return fmt.Errorf("cosigner name is empty")
	}
	if len(name) > maxKeyNameLength {
		return fmt.Errorf("cosigner name is longer than %d bytes", maxKeyNameLength)
	}
	if !utf8.ValidString(name) {
		return fmt.Errorf("cosigner name %q is not valid UTF-8", name)
	}
	if nameHasUnicodeSpace(name) {
		return fmt.Errorf("cosigner name %q contains a Unicode space", name)
	}
	for _, r := range name {
		if r == '+' {
			return fmt.Errorf("cosigner name %q contains '+'", name)
		}
		if r < 0x20 {
			return fmt.Errorf("cosigner name %q contains a control character", name)
		}
		if !utf8.ValidRune(r) {
			return fmt.Errorf("cosigner name %q contains an invalid code point", name)
		}
	}
	return nil
}

// parseDecimal parses an ASCII decimal integer with no leading zeros
// (except the number zero itself).
func parseDecimal(s string, bits int) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty decimal number")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, fmt.Errorf("leading zeros")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("not an ASCII decimal number")
		}
	}
	return strconv.ParseUint(s, 10, bits)
}

// ParseDecimal is parseDecimal for the log client packages, which parse
// the same decimal grammar out of HTTP responses.
func ParseDecimal(s string, bits int) (uint64, error) {
	return parseDecimal(s, bits)
}

// BuildCheckpointText serialises a checkpoint without extension lines,
// ready to be signed as the text of a signed note.
func BuildCheckpointText(origin string, size uint64, rootHash []byte) string {
	return origin + "\n" + strconv.FormatUint(size, 10) + "\n" + encodeCanonicalBase64(rootHash) + "\n"
}

// cosignature message prefixes of the two timestamped cosignature types.
var (
	ed25519CosignLabel = []byte("cosignature/v1")
	mldsa44SubtreeHead = []byte("subtree/v1\n\x00")
)

// Ed25519CosignatureMessage returns the message signed by a type 0x04
// checkpoint cosignature (c2sp.org/tlog-cosignature): the lines
// cosignature/v1, time, origin, size, root hash and each extension, each
// ended by a newline. An extension line must be non-empty and carry no
// control character below U+0020, which the signed text would otherwise
// be ambiguous about.
func Ed25519CosignatureMessage(origin string, size uint64, rootHash []byte,
	extensions []string, timestamp uint64) ([]byte, error) {
	for _, ext := range extensions {
		if ext == "" {
			return nil, fmt.Errorf("cosignature message has an empty extension line")
		}
		for _, r := range ext {
			if r < 0x20 {
				return nil, fmt.Errorf("cosignature message extension %q contains a control character", ext)
			}
		}
	}
	var b strings.Builder
	b.Write(ed25519CosignLabel)
	b.WriteByte('\n')
	b.WriteString("time ")
	b.WriteString(strconv.FormatUint(timestamp, 10))
	b.WriteByte('\n')
	b.WriteString(origin)
	b.WriteByte('\n')
	b.WriteString(strconv.FormatUint(size, 10))
	b.WriteByte('\n')
	b.WriteString(encodeCanonicalBase64(rootHash))
	b.WriteByte('\n')
	for _, ext := range extensions {
		b.WriteString(ext)
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

// MLDSA44CosignatureMessage returns the message signed by a type 0x06
// checkpoint cosignature: the TLS-encoded CosignedSubtree of
// c2sp.org/tlog-cosignature, with start 0 and end end for a checkpoint
// cosignature. The two opaque fields carry a one-byte length prefix and
// the uint64 values are big-endian. A cosigner name or origin longer than
// 255 bytes cannot be encoded, so it errors.
func MLDSA44CosignatureMessage(cosignerName string, timestamp uint64,
	origin string, start, end uint64, hash []byte) ([]byte, error) {
	if len(cosignerName) > cosignatureMaxFieldLength {
		return nil, fmt.Errorf("cosigner name is longer than %d bytes", cosignatureMaxFieldLength)
	}
	if len(origin) > cosignatureMaxFieldLength {
		return nil, fmt.Errorf("origin is longer than %d bytes", cosignatureMaxFieldLength)
	}
	msg := make([]byte, 0, len(mldsa44SubtreeHead)+2+len(cosignerName)+8+2+len(origin)+24)
	msg = append(msg, mldsa44SubtreeHead...)
	msg = append(msg, byte(len(cosignerName)))
	msg = append(msg, cosignerName...)
	msg = binary.BigEndian.AppendUint64(msg, timestamp)
	msg = append(msg, byte(len(origin)))
	msg = append(msg, origin...)
	msg = binary.BigEndian.AppendUint64(msg, start)
	msg = binary.BigEndian.AppendUint64(msg, end)
	msg = append(msg, hash...)
	return msg, nil
}

// cosignatureMaxFieldLength is the bound the CosignedSubtree one-byte
// length prefixes put on a cosigner name and a log origin.
const cosignatureMaxFieldLength = 255
