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
	"strings"
	"testing"
)

// checkpointExampleText is the example from c2sp.org/tlog-checkpoint: the
// origin, the tree size and the root hash on three lines.
const checkpointExampleText = "example.com/behind-the-sofa\n20852163\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"

func TestParseCheckpointExample(t *testing.T) {
	cp, err := ParseCheckpoint(checkpointExampleText)
	if err != nil {
		t.Fatalf("ParseCheckpoint: %v", err)
	}
	if cp.Origin != "example.com/behind-the-sofa" {
		t.Errorf("Origin = %q", cp.Origin)
	}
	if cp.Size != 20852163 {
		t.Errorf("Size = %d", cp.Size)
	}
	rootHash, _ := decodeCanonicalBase64("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=")
	if string(cp.RootHash) != string(rootHash) {
		t.Errorf("RootHash = %x", cp.RootHash)
	}
	if len(cp.Extensions) != 0 {
		t.Errorf("Extensions = %q", cp.Extensions)
	}
}

func TestParseCheckpointExtensions(t *testing.T) {
	text := checkpointExampleText + "extra-data-1\nanother extension\n"
	cp, err := ParseCheckpoint(text)
	if err != nil {
		t.Fatalf("ParseCheckpoint: %v", err)
	}
	if len(cp.Extensions) != 2 || cp.Extensions[0] != "extra-data-1" || cp.Extensions[1] != "another extension" {
		t.Errorf("Extensions = %q", cp.Extensions)
	}
}

func TestParseCheckpointErrors(t *testing.T) {
	root := "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
	shortRoot := encodeCanonicalBase64(make([]byte, 16)) + "\n"
	cases := map[string]string{
		"leading zero size":    "origin\n020852163\n" + root,
		"non-decimal size":     "origin\n2085216x\n" + root,
		"empty size":           "origin\n\n" + root,
		"negative size":        "origin\n-1\n" + root,
		"size is hex":          "origin\n0x123\n" + root,
		"missing size line":    "origin\n" + root,
		"missing root hash":    "origin\n20852163\n",
		"one line":             "origin\n",
		"short root hash":      "origin\n20852163\n" + shortRoot,
		"empty line":           "origin\n20852163\n\n" + root,
		"empty origin":         "\n20852163\n" + root,
		"origin with space":    "origin name\n20852163\n" + root,
		"origin with plus":     "origin+name\n20852163\n" + root,
		"origin with control":  "origin\x01\n20852163\n" + root,
		"root hash not base64": "origin\n20852163\nnot base64!!\n",
		"root hash url safe":   "origin\n20852163\nCsUYapGGPo4dkMgIAUqom_Xajj7h2fB2MPA3j2jxq2I=\n",
		"no final newline":     "origin\n20852163\n" + strings.TrimSuffix(root, "\n"),
		"origin 256 bytes":     strings.Repeat("a", 256) + "\n20852163\n" + root,
	}
	for label, text := range cases {
		if _, err := ParseCheckpoint(text); err == nil {
			t.Errorf("%s was accepted", label)
		}
	}
}

func TestParseCheckpointLongOrigin(t *testing.T) {
	// Exactly 255 bytes is allowed.
	name := strings.Repeat("a", 255)
	text := name + "\n0\n" + encodeCanonicalBase64(make([]byte, 32)) + "\n"
	if _, err := ParseCheckpoint(text); err != nil {
		t.Errorf("255-byte origin rejected: %v", err)
	}
}

func TestBuildCheckpointText(t *testing.T) {
	rootHash := sha256.Sum256([]byte("x"))
	got := BuildCheckpointText("origin", 42, rootHash[:])
	want := "origin\n42\n" + encodeCanonicalBase64(rootHash[:]) + "\n"
	if got != want {
		t.Errorf("BuildCheckpointText = %q, want %q", got, want)
	}
	if cp, err := ParseCheckpoint(got); err != nil || cp.Size != 42 {
		t.Errorf("round trip: %v", err)
	}
}

// TestParseCheckpointInvalidUTF8Origin checks the cosigner name rule
// rejects bytes that are not valid UTF-8, which the per-rune loop alone
// does not catch.
func TestParseCheckpointInvalidUTF8Origin(t *testing.T) {
	text := "origin\xff\xfe\n20852163\n" + encodeCanonicalBase64(make([]byte, 32)) + "\n"
	if _, err := ParseCheckpoint(text); err == nil {
		t.Error("an origin that is not valid UTF-8 was accepted")
	}
	// U+007F (DEL) is allowed: the rule rejects control characters below
	// U+0020 only.
	text = "origin\x7f\n20852163\n" + encodeCanonicalBase64(make([]byte, 32)) + "\n"
	if _, err := ParseCheckpoint(text); err != nil {
		t.Errorf("an origin with U+007F was rejected: %v", err)
	}
}

// TestMLDSA44CosignatureMessageFieldLengths checks the one-byte length
// prefixes: a cosigner name or origin over 255 bytes cannot be encoded.
func TestMLDSA44CosignatureMessageFieldLengths(t *testing.T) {
	hash := make([]byte, 32)
	if _, err := MLDSA44CosignatureMessage(strings.Repeat("w", 255), 1, "origin", 0, 1, hash); err != nil {
		t.Errorf("255-byte cosigner name rejected: %v", err)
	}
	if _, err := MLDSA44CosignatureMessage(strings.Repeat("w", 256), 1, "origin", 0, 1, hash); err == nil {
		t.Error("a 256-byte cosigner name was accepted")
	}
	if _, err := MLDSA44CosignatureMessage("witness", 1, strings.Repeat("o", 255), 0, 1, hash); err != nil {
		t.Errorf("255-byte origin rejected: %v", err)
	}
	if _, err := MLDSA44CosignatureMessage("witness", 1, strings.Repeat("o", 256), 0, 1, hash); err == nil {
		t.Error("a 256-byte origin was accepted")
	}
}

// TestEd25519CosignatureMessageExtensionRules checks the extension lines
// of the cosignature message: non-empty, no control characters below
// U+0020.
func TestEd25519CosignatureMessageExtensionRules(t *testing.T) {
	hash := make([]byte, 32)
	if _, err := Ed25519CosignatureMessage("origin", 1, hash, []string{"a b", "c"}, 1); err != nil {
		t.Errorf("valid extensions rejected: %v", err)
	}
	if _, err := Ed25519CosignatureMessage("origin", 1, hash, []string{""}, 1); err == nil {
		t.Error("an empty extension line was accepted")
	}
	if _, err := Ed25519CosignatureMessage("origin", 1, hash, []string{"a\x01b"}, 1); err == nil {
		t.Error("an extension with a control character was accepted")
	}
}
