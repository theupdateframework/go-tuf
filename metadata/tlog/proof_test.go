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
	"encoding/base64"
	"testing"
)

func buildTestNote(t *testing.T) []byte {
	t.Helper()
	text := BuildCheckpointText("origin.example.com", 5, make([]byte, 32))
	return BuildSignedNote(text, []NoteSig{{Name: "origin.example.com", KeyID: 1, Body: make([]byte, 64)}})
}

func TestProofRoundTrip(t *testing.T) {
	extra := []byte("submitter signature")
	path := [][]byte{{1}, {2}}
	for i := range path {
		path[i] = make([]byte, 32)
		path[i][0] = byte(i + 1)
	}
	data := BuildProof(extra, 42, path, buildTestNote(t))
	p, err := ParseProof(data)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if string(p.Extra) != string(extra) {
		t.Errorf("Extra = %q", p.Extra)
	}
	if p.Index != 42 {
		t.Errorf("Index = %d", p.Index)
	}
	if len(p.Path) != 2 || !bytes.Equal(p.Path[0], path[0]) || !bytes.Equal(p.Path[1], path[1]) {
		t.Errorf("Path = %x", p.Path)
	}
	if p.Checkpoint.Origin != "origin.example.com" || p.Checkpoint.Size != 5 {
		t.Errorf("Checkpoint = %+v", p.Checkpoint)
	}
	if len(p.Note.Sigs) != 1 {
		t.Errorf("got %d signatures", len(p.Note.Sigs))
	}
}

func TestProofWithoutExtra(t *testing.T) {
	data := BuildProof(nil, 0, nil, buildTestNote(t))
	p, err := ParseProof(data)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Extra != nil {
		t.Errorf("Extra = %x, want nil", p.Extra)
	}
	if p.Index != 0 {
		t.Errorf("Index = %d", p.Index)
	}
}

func TestProofParseErrors(t *testing.T) {
	note := buildTestNote(t)
	path := [][][]byte{nil, {make([]byte, 32)}}
	full := BuildProof([]byte("sig"), 7, path[1], note)

	cases := map[string][]byte{
		"empty":            {},
		"wrong header":     []byte("c2sp.org/tlog-proof@v2\nindex 0\n\n" + string(note)),
		"missing index":    []byte(proofHeader + "\nextra " + encodeCanonicalBase64([]byte("sig")) + "\n\n" + string(note)),
		"leading zero":     []byte(proofHeader + "\nindex 07\n\n" + string(note)),
		"non-decimal":      []byte(proofHeader + "\nindex x\n\n" + string(note)),
		"no empty line":    []byte(proofHeader + "\nindex 7\n" + encodeCanonicalBase64(make([]byte, 32)) + "\n" + string(note)),
		"extra line late":  append(append([]byte(proofHeader+"\nindex 7\n\n"), []byte("extra "+encodeCanonicalBase64([]byte("sig"))+"\n")...), note...),
		"bad path length":  []byte(proofHeader + "\nindex 7\n" + encodeCanonicalBase64(make([]byte, 16)) + "\n\n" + string(note)),
		"bad extra":        []byte(proofHeader + "\nextra notbase64!!\nindex 7\n\n" + string(note)),
		"no checkpoint":    []byte(proofHeader + "\nindex 7\n\n"),
		"trailing content": append(append([]byte{}, full...), []byte("trailing\n")...),
		"short path element line": func() []byte {
			// A path line that decodes to 31 bytes.
			return []byte(proofHeader + "\nindex 7\n" + encodeCanonicalBase64(make([]byte, 31)) + "\n\n" + string(note))
		}(),
	}
	for label, data := range cases {
		if _, err := ParseProof(data); err == nil {
			t.Errorf("%s was accepted", label)
		}
	}
}

func TestProofCheckpointWithExtensionsRejected(t *testing.T) {
	text := BuildCheckpointText("origin.example.com", 5, make([]byte, 32)) + "extension\n"
	note := BuildSignedNote(text, []NoteSig{{Name: "origin.example.com", KeyID: 1, Body: make([]byte, 64)}})
	data := BuildProof(nil, 0, nil, note)
	if _, err := ParseProof(data); err == nil {
		t.Errorf("checkpoint with extension lines was accepted")
	}
}

func TestProofDuplicateSignatureLinesRejected(t *testing.T) {
	text := BuildCheckpointText("origin.example.com", 5, make([]byte, 32))
	sig := "— origin.example.com " + base64.StdEncoding.EncodeToString(append([]byte{0, 0, 0, 1}, make([]byte, 64)...)) + "\n"
	note := text + "\n" + sig + sig
	data := BuildProof(nil, 0, nil, []byte(note))
	if _, err := ParseProof(data); err == nil {
		t.Errorf("duplicate signature lines were accepted")
	}
}

func TestProofIndexLinePlacement(t *testing.T) {
	// The index line must be the first or second line (after the optional
	// extra line): an extra line after the index is rejected.
	note := buildTestNote(t)
	path := encodeCanonicalBase64(make([]byte, 32))
	bad := proofHeader + "\nindex 7\nextra " + encodeCanonicalBase64([]byte("sig")) + "\n" + path + "\n\n" + string(note)
	if _, err := ParseProof([]byte(bad)); err == nil {
		t.Errorf("extra line after the index line was accepted")
	}
}

func TestProofNoteMustParse(t *testing.T) {
	data := BuildProof(nil, 0, nil, []byte("not a signed note\n"))
	if _, err := ParseProof(data); err == nil {
		t.Errorf("proof with an unparseable note was accepted")
	}
}

func TestProofNoLeadingZerosInSizePropagates(t *testing.T) {
	// A checkpoint inside the note keeps its own checks: a bad size
	// encoding in the note text fails ParseProof through ParseCheckpoint.
	text := "origin\n05\n" + encodeCanonicalBase64(make([]byte, 32)) + "\n"
	note := BuildSignedNote(text, []NoteSig{{Name: "origin", KeyID: 1, Body: make([]byte, 64)}})
	if _, err := ParseProof(BuildProof(nil, 0, nil, note)); err == nil {
		t.Errorf("checkpoint with a leading-zero size was accepted")
	}
}

func TestParseProofRebuildMatchesBuildProof(t *testing.T) {
	note := buildTestNote(t)
	extra := []byte("signature bytes")
	path := [][]byte{make([]byte, 32)}
	data := BuildProof(extra, 3, path, note)
	p, err := ParseProof(data)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt := BuildProof(p.Extra, p.Index, p.Path, BuildSignedNote(p.Note.Text, p.Note.Sigs))
	if !bytes.Equal(data, rebuilt) {
		t.Errorf("round trip changed the bytes:\n%q\n%q", data, rebuilt)
	}
}

func TestProofLineCountGuard(t *testing.T) {
	// A proof whose note section is missing entirely is rejected.
	if _, err := ParseProof([]byte(proofHeader + "\nindex 1\n\n")); err == nil {
		t.Errorf("proof without a checkpoint note was accepted")
	}
}
