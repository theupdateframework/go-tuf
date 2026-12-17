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
	"encoding/hex"
	"fmt"
	"strconv"
)

// statementHeader is the first line of a TUF transparency log statement.
const statementHeader = "tuf-transparency-log/v1"

// BuildStatement returns the statement for a metadata file: four lines
// naming the header, path, version and SHA-256 digest. The repository
// direction: a path containing an ASCII control character, U+FFFD or a
// surrogate errors here. The client direction (verification) fails on
// U+FFFD and surrogates instead, via CheckPath.
func BuildStatement(path string, version int64, digest []byte) ([]byte, error) {
	if err := CheckPath(path); err != nil {
		return nil, err
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7F {
			return nil, fmt.Errorf("path %q contains an ASCII control character", path)
		}
	}
	if version < 0 {
		return nil, fmt.Errorf("version %d is negative", version)
	}
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("digest is %d bytes, expected %d", len(digest), sha256.Size)
	}
	statement := statementHeader +
		"\npath " + path +
		"\nversion " + strconv.FormatInt(version, 10) +
		"\nsha256 " + hex.EncodeToString(digest) + "\n"
	return []byte(statement), nil
}

// StatementDigest returns the SHA-256 digest of a statement: the S by which
// proofs and statements are named.
func StatementDigest(statement []byte) []byte {
	sum := sha256.Sum256(statement)
	return sum[:]
}

// CheckPath reports whether path can appear in a statement. Verification
// fails on U+FFFD and surrogate code points, because some JSON decoders
// replace a lone surrogate with U+FFFD and others keep it, so two clients
// could otherwise interpret one metadata file differently.
func CheckPath(path string) error {
	for _, r := range path {
		if r == 0xFFFD {
			return fmt.Errorf("path %q contains U+FFFD", path)
		}
		if r >= 0xD800 && r <= 0xDFFF {
			return fmt.Errorf("path %q contains a surrogate code point", path)
		}
	}
	return nil
}
