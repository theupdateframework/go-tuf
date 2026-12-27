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

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/theupdateframework/go-tuf/v2/internal/testutils/simulator"
)

func TestInitializeCmdStoresTrustedRoot(t *testing.T) {
	rootBytes := simulator.NewTestRepository(t).RootBytes

	tests := []struct {
		name string
		file string
	}{
		{name: "default name", file: "root.json"},
		{name: "other name", file: "my-root.json"},
		{name: "absolute path", file: filepath.Join(t.TempDir(), "root.json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			require.NoError(t, os.WriteFile(tt.file, rootBytes, 0644))
			rootPath = tt.file

			require.NoError(t, InitializeCmd())

			// "get" reads the trusted root from this path
			got, err := os.ReadFile(filepath.Join(DefaultMetadataDir, "root.json"))
			require.NoError(t, err)
			assert.Equal(t, rootBytes, got)
		})
	}
}
