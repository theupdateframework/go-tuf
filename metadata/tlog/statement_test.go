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
	"strings"
	"testing"
)

func TestBuildStatementExactBytes(t *testing.T) {
	digest := sha256.Sum256([]byte("file"))
	statement, err := BuildStatement("snapshot.json", 7, digest[:])
	if err != nil {
		t.Fatalf("BuildStatement: %v", err)
	}
	expected := "tuf-transparency-log/v1\npath snapshot.json\nversion 7\nsha256 " + mustHexInverse(digest[:]) + "\n"
	if string(statement) != expected {
		t.Errorf("statement =\n%q\nwant\n%q", statement, expected)
	}
	if !bytes.HasSuffix(statement, []byte("\n")) {
		t.Errorf("statement does not end in a newline")
	}
}

// mustHexInverse is the lowercase hex encoding.
func mustHexInverse(b []byte) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexDigits[c>>4], hexDigits[c&0x0f])
	}
	return string(out)
}

func TestBuildStatementVersionForms(t *testing.T) {
	digest := sha256.Sum256([]byte("file"))
	for version, want := range map[int64]string{
		0:   "version 0\n",
		1:   "version 1\n",
		123: "version 123\n",
	} {
		statement, err := BuildStatement("p.json", version, digest[:])
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if !strings.Contains(string(statement), want) {
			t.Errorf("version %d: statement %q misses %q", version, statement, want)
		}
	}
	if _, err := BuildStatement("p.json", -1, digest[:]); err == nil {
		t.Errorf("negative version accepted")
	}
	if _, err := BuildStatement("p.json", 1, digest[:31]); err == nil {
		t.Errorf("short digest accepted")
	}
}

func TestStatementPaths(t *testing.T) {
	digest := sha256.Sum256([]byte("file"))
	if _, err := BuildStatement("snapshot.json", 1, digest[:]); err != nil {
		t.Errorf("plain path rejected: %v", err)
	}
	if _, err := BuildStatement("targets/bin-0a3f.json", 1, digest[:]); err != nil {
		t.Errorf("nested path rejected: %v", err)
	}
	if _, err := BuildStatement("ünïcode/rolé.json", 1, digest[:]); err != nil {
		t.Errorf("non-ASCII path rejected: %v", err)
	}
	// U+FFFD and surrogates fail both directions.
	if err := CheckPath("bad\xffpath"); err == nil {
		t.Errorf("invalid UTF-8 path accepted by CheckPath")
	}
	if err := CheckPath("bad" + string(rune(0xFFFD)) + "path"); err == nil {
		t.Errorf("U+FFFD path accepted by CheckPath")
	}
	if _, err := BuildStatement("bad"+string(rune(0xFFFD))+"path", 1, digest[:]); err == nil {
		t.Errorf("U+FFFD path accepted by BuildStatement")
	}
	// An ASCII control character fails the repository direction only.
	if err := CheckPath("bad\x01path"); err != nil {
		t.Errorf("control character path rejected by CheckPath: %v", err)
	}
	if _, err := BuildStatement("bad\x01path", 1, digest[:]); err == nil {
		t.Errorf("control character path accepted by BuildStatement")
	}
	if _, err := BuildStatement("bad\npath", 1, digest[:]); err == nil {
		t.Errorf("newline path accepted by BuildStatement")
	}
	if _, err := BuildStatement("bad\x7fpath", 1, digest[:]); err == nil {
		t.Errorf("DEL path accepted by BuildStatement")
	}
}

func TestStatementDigest(t *testing.T) {
	statement := []byte("tuf-transparency-log/v1\npath p\nversion 1\nsha256 ab\n")
	sum := sha256.Sum256(statement)
	if got := StatementDigest(statement); !bytes.Equal(got, sum[:]) {
		t.Errorf("StatementDigest = %x, want %x", got, sum[:])
	}
}
