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
	"encoding/base64"
	"strings"
	"testing"
)

func noteSigLine(name string, keyID uint32, body []byte) string {
	id := []byte{byte(keyID >> 24), byte(keyID >> 16), byte(keyID >> 8), byte(keyID)}
	return "— " + name + " " + base64.StdEncoding.EncodeToString(append(id, body...)) + "\n"
}

func TestSignedNoteRoundTrip(t *testing.T) {
	text := "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
	sigs := []NoteSig{
		{Name: "example.com", KeyID: 0x01020304, Body: make([]byte, 64)},
		{Name: "witness.example.org", KeyID: 0x05060708, Body: make([]byte, 72)},
	}
	data := BuildSignedNote(text, sigs)
	note, err := ParseSignedNote(data)
	if err != nil {
		t.Fatalf("ParseSignedNote: %v", err)
	}
	if note.Text != text {
		t.Errorf("Text = %q, want %q", note.Text, text)
	}
	if len(note.Sigs) != 2 {
		t.Fatalf("got %d signatures", len(note.Sigs))
	}
	if note.Sigs[0].Name != "example.com" || note.Sigs[0].KeyID != 0x01020304 {
		t.Errorf("first signature = %+v", note.Sigs[0])
	}
	if note.Sigs[1].Name != "witness.example.org" || note.Sigs[1].KeyID != 0x05060708 {
		t.Errorf("second signature = %+v", note.Sigs[1])
	}
}

func TestNoteSeparatorIsLastEmptyLine(t *testing.T) {
	// The note text may itself contain empty lines; the separator is the
	// last one.
	text := "line one\n\nline two\n\n"
	data := BuildSignedNote(text, []NoteSig{{Name: "a", KeyID: 1, Body: make([]byte, 64)}})
	note, err := ParseSignedNote(data)
	if err != nil {
		t.Fatalf("ParseSignedNote: %v", err)
	}
	if note.Text != text {
		t.Errorf("Text = %q, want %q", note.Text, text)
	}
}

func TestNoteParseErrors(t *testing.T) {
	text := "checkpoint\nsize\nroot\n"
	sig := noteSigLine("a", 1, make([]byte, 64))
	cases := map[string][]byte{
		"no separator":        []byte(text + sig),
		"no signatures":       []byte(text + "\n"),
		"empty":               {},
		"sig without newline": []byte(text + "\n" + strings.TrimSuffix(sig, "\n")),
		"not starting line":   []byte(text + "\n" + "x a " + sig[3:]),
		"two em dashes":       []byte(text + "\n" + "—— a " + sig[5:]),
		"empty sig name":      []byte(text + "\n" + "—  " + sig[5:]),
		// Four decoded bytes is one short of the key ID plus signature.
		"short signature":       []byte(text + "\n" + "— a " + base64.StdEncoding.EncodeToString(make([]byte, 4)) + "\n"),
		"missing final newline": []byte(text),
	}
	for label, data := range cases {
		if _, err := ParseSignedNote(data); err == nil {
			t.Errorf("%s was accepted", label)
		}
	}
}

func TestNoteControlCharactersRejected(t *testing.T) {
	text := "ok\n"
	sig := noteSigLine("a", 1, make([]byte, 64))
	for label, data := range map[string][]byte{
		"CR in text":     []byte("ok\r\n" + "\n" + sig),
		"tab in text":    []byte("ok\t\n" + "\n" + sig),
		"CR in sig name": []byte(text + "\n" + "— a\rb " + sig[5:]),
		"invalid utf8":   []byte("ok\xff\n" + "\n" + sig),
		"control in b64": []byte(text + "\n" + "— a AQ==\x00\n"),
	} {
		if _, err := ParseSignedNote(data); err == nil {
			t.Errorf("%s was accepted", label)
		}
	}
}

func TestNoteDuplicateNameAndIDRejected(t *testing.T) {
	text := "text\n"
	sig := noteSigLine("a", 0x1234, make([]byte, 64))
	other := noteSigLine("a", 0x5678, make([]byte, 64))
	if _, err := ParseSignedNote([]byte(text + "\n" + sig + sig)); err == nil {
		t.Errorf("duplicate name and key ID was accepted")
	}
	if _, err := ParseSignedNote([]byte(text + "\n" + sig + other)); err != nil {
		t.Errorf("same name with different key ID rejected: %v", err)
	}
	if _, err := ParseSignedNote([]byte(text + "\n" + sig + noteSigLine("b", 0x1234, make([]byte, 64)))); err != nil {
		t.Errorf("same key ID with different name rejected: %v", err)
	}
}

func TestNoteSignatureBase64Canonicity(t *testing.T) {
	text := "text\n"
	// 68 raw bytes: 4-byte key ID plus a 64-byte signature, one '=' of padding.
	raw := append([]byte{0, 0, 0, 1}, make([]byte, 64)...)
	std := base64.StdEncoding.EncodeToString(raw)
	if !strings.HasSuffix(std, "=") {
		t.Fatalf("test bug: no padding in %q", std)
	}
	if _, err := ParseSignedNote([]byte(text + "\n" + "— a " + std[:len(std)-1] + "\n")); err == nil {
		t.Errorf("missing padding was accepted")
	}
	// "AR==" has non-zero trailing bits in the final quantum.
	if _, err := ParseSignedNote([]byte(text + "\n" + "— a " + "AR==\n")); err == nil {
		t.Errorf("non-canonical trailing bits were accepted")
	}
	if _, err := ParseSignedNote([]byte(text + "\n" + "— a " + std + "\n")); err != nil {
		t.Errorf("canonical signature base64 rejected: %v", err)
	}
}
