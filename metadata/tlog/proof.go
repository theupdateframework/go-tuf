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
	"fmt"
	"strconv"
)

// proofHeader is the first line of a c2sp.org/tlog-proof. The format has no
// tagged version, so the file follows the format as of C2SP commit 09f3e51.
const proofHeader = "c2sp.org/tlog-proof@v1"

// Proof is a parsed c2sp.org/tlog-proof: an optional extra line, an index,
// an inclusion path, and a signed note whose text is a tlog-checkpoint
// without extension lines.
type Proof struct {
	Extra      []byte // decoded "extra" line, nil if absent
	Index      uint64
	Path       [][]byte // inclusion proof hashes, leaf sibling first
	Note       *SignedNote
	Checkpoint *Checkpoint
}

// ParseProof parses a tlog-proof file. The TAP constrains proofs: the
// checkpoint must have no extension lines, and the note must not have two
// signature lines with the same key name and key ID (ParseSignedNote
// rejects the duplicates).
func ParseProof(data []byte) (*Proof, error) {
	lines := bytes.Split(data, []byte("\n"))
	if len(lines) < 4 {
		return nil, fmt.Errorf("proof has %d lines", len(lines))
	}
	if string(lines[0]) != proofHeader {
		return nil, fmt.Errorf("proof does not start with %q", proofHeader)
	}
	p := &Proof{}
	li := 1
	if rest := lines[li]; bytes.HasPrefix(rest, []byte("extra ")) {
		extra, err := decodeCanonicalBase64(string(rest[len("extra "):]))
		if err != nil {
			return nil, fmt.Errorf("proof: bad extra line: %w", err)
		}
		p.Extra = extra
		li++
	}
	indexText, ok := bytes.CutPrefix(lines[li], []byte("index "))
	if !ok {
		return nil, fmt.Errorf("proof line %d is not the index line", li+1)
	}
	index, err := parseDecimal(string(indexText), 64)
	if err != nil {
		return nil, fmt.Errorf("proof: bad index: %w", err)
	}
	p.Index = index
	li++
	for li < len(lines) && len(lines[li]) > 0 {
		h, err := decodeCanonicalBase64(string(lines[li]))
		if err != nil {
			return nil, fmt.Errorf("proof: bad path line: %w", err)
		}
		if len(h) != rootHashSize {
			return nil, fmt.Errorf("proof: path element is %d bytes, expected %d", len(h), rootHashSize)
		}
		p.Path = append(p.Path, h)
		li++
	}
	if li >= len(lines) || len(lines[li]) != 0 {
		return nil, fmt.Errorf("proof has no empty line before the checkpoint")
	}
	li++
	noteBytes := bytes.Join(lines[li:], []byte("\n"))
	note, err := ParseSignedNote(noteBytes)
	if err != nil {
		return nil, fmt.Errorf("proof: %w", err)
	}
	// The note text must end in a newline, and the proof must not continue
	// after it: only the one final empty split element may remain.
	if len(lines[len(lines)-1]) != 0 {
		return nil, fmt.Errorf("proof has trailing content after the checkpoint")
	}
	cp, err := ParseCheckpoint(note.Text)
	if err != nil {
		return nil, fmt.Errorf("proof: %w", err)
	}
	if len(cp.Extensions) != 0 {
		return nil, fmt.Errorf("proof: checkpoint has extension lines")
	}
	p.Note = note
	p.Checkpoint = cp
	return p, nil
}

// BuildProof serialises extra (the submitter signature, may be nil), the
// entry index, an inclusion path and a signed note into a tlog-proof file.
func BuildProof(extra []byte, index uint64, path [][]byte, note []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString(proofHeader)
	buf.WriteByte('\n')
	if extra != nil {
		buf.WriteString("extra ")
		buf.WriteString(encodeCanonicalBase64(extra))
		buf.WriteByte('\n')
	}
	buf.WriteString("index ")
	buf.WriteString(strconv.FormatUint(index, 10))
	buf.WriteByte('\n')
	for _, p := range path {
		buf.WriteString(encodeCanonicalBase64(p))
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	buf.Write(note)
	return buf.Bytes()
}
