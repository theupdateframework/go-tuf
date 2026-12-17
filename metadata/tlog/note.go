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
	"strings"
	"unicode/utf8"
)

// noteSeparator is the em dash (U+2014) that starts a signature line,
// followed by the space after it.
const noteSeparator = "— "

// NoteSig is one signature line of a signed note.
type NoteSig struct {
	Name  string
	KeyID uint32 // the 4-byte key ID that prefixes the decoded signature
	Body  []byte // the signature itself (after the key ID)
}

// SignedNote is a parsed c2sp.org/signed-note.
type SignedNote struct {
	Text string // note text including its final newline
	Sigs []NoteSig
}

// ParseSignedNote parses a c2sp.org/signed-note@v1.1.0: note text that ends
// in a newline, then a blank line (the separator, the last empty line, so
// the text may contain empty lines), then one or more signature lines of
// the form "— name base64\n".
func ParseSignedNote(data []byte) (*SignedNote, error) {
	s := string(data)
	if err := isValidUTF8WithoutControl(s, true); err != nil {
		return nil, fmt.Errorf("signed note: %w", err)
	}
	sep := bytes.LastIndex(data, []byte("\n\n"))
	if sep < 0 {
		return nil, fmt.Errorf("signed note has no separator line")
	}
	note := &SignedNote{Text: string(data[:sep+1])}
	rest := data[sep+2:]
	if len(rest) == 0 {
		return nil, fmt.Errorf("signed note has no signature lines")
	}
	seen := make(map[string]bool)
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			return nil, fmt.Errorf("signed note signature line does not end in a newline")
		}
		line := rest[:i]
		rest = rest[i+1:]
		sig, err := parseNoteSigLine(string(line))
		if err != nil {
			return nil, fmt.Errorf("signed note: %w", err)
		}
		key := sig.Name + "/" + fmt.Sprintf("%08x", sig.KeyID)
		if seen[key] {
			return nil, fmt.Errorf("signed note has two signature lines with key name %q and key ID %08x", sig.Name, sig.KeyID)
		}
		seen[key] = true
		note.Sigs = append(note.Sigs, *sig)
	}
	return note, nil
}

// parseNoteSigLine parses one "— name base64" signature line without its
// trailing newline.
func parseNoteSigLine(line string) (*NoteSig, error) {
	if !strings.HasPrefix(line, "—") || len(line) < 4 || line[3] != ' ' {
		return nil, fmt.Errorf("signature line does not start with an em dash and space")
	}
	rest := line[4:]
	sp := strings.IndexByte(rest, ' ')
	if sp < 0 {
		return nil, fmt.Errorf("signature line has no name and signature separator")
	}
	name, b64 := rest[:sp], rest[sp+1:]
	if err := validateSigName(name); err != nil {
		return nil, err
	}
	body, err := decodeCanonicalBase64(b64)
	if err != nil {
		return nil, fmt.Errorf("signature of %q: %w", name, err)
	}
	if len(body) < cosignIDSize+1 {
		return nil, fmt.Errorf("signature of %q is too short for a key ID and signature", name)
	}
	return &NoteSig{
		Name:  name,
		KeyID: uint32(body[0])<<24 | uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3]),
		Body:  body[cosignIDSize:],
	}, nil
}

// validateSigName applies the signed-note key name rule: non-empty, no
// Unicode spaces, no '+'.
func validateSigName(name string) error {
	if name == "" {
		return fmt.Errorf("signature line has an empty key name")
	}
	if nameHasUnicodeSpace(name) {
		return fmt.Errorf("signature key name %q contains a Unicode space", name)
	}
	for _, r := range name {
		if r == '+' {
			return fmt.Errorf("signature key name %q contains '+'", name)
		}
		if !utf8.ValidRune(r) {
			return fmt.Errorf("signature key name %q contains an invalid code point", name)
		}
	}
	return nil
}

// BuildSignedNote serialises text and signature lines into a signed note.
// The text must end in a newline, as ParseSignedNote requires.
func BuildSignedNote(text string, sigs []NoteSig) []byte {
	var buf bytes.Buffer
	buf.WriteString(text)
	if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) {
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	for _, sig := range sigs {
		buf.WriteString(noteSeparator)
		buf.WriteString(sig.Name)
		buf.WriteByte(' ')
		id := []byte{byte(sig.KeyID >> 24), byte(sig.KeyID >> 16), byte(sig.KeyID >> 8), byte(sig.KeyID)}
		buf.WriteString(encodeCanonicalBase64(append(id, sig.Body...)))
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}
