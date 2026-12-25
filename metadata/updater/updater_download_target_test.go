// Copyright 2024 The Update Framework Authors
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

package updater

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/theupdateframework/go-tuf/v2/internal/testutils/simulator"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

func TestSelectTargetHashAlgorithm(t *testing.T) {
	for _, tt := range []struct {
		name     string
		hashes   metadata.Hashes
		expected string
	}{
		{
			name:     "no hashes",
			hashes:   metadata.Hashes{},
			expected: "",
		},
		{
			name:     "single hash",
			hashes:   metadata.Hashes{"sha512": {0x01}},
			expected: "sha512",
		},
		{
			name:     "sha256 preferred over sha512",
			hashes:   metadata.Hashes{"sha512": {0x01}, "sha256": {0x02}},
			expected: "sha256",
		},
		{
			name:     "preferred algorithm wins over an unknown one",
			hashes:   metadata.Hashes{"aardvark": {0x01}, "sha512": {0x02}},
			expected: "sha512",
		},
		{
			name:     "unknown algorithms fall back to lexicographic order",
			hashes:   metadata.Hashes{"zebra": {0x01}, "aardvark": {0x02}, "mongoose": {0x03}},
			expected: "aardvark",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// repeat, as a wrong implementation relying on map iteration
			// order may pick the expected algorithm by chance
			for range 100 {
				assert.Equal(t, tt.expected, selectTargetHashAlgorithm(tt.hashes))
			}
		})
	}
}

// urlRecordingFetcher records the URLs it is asked for and always serves the
// same content
type urlRecordingFetcher struct {
	urls []string
	data []byte
}

func (f *urlRecordingFetcher) DownloadFile(urlPath string, _ int64, _ time.Duration) ([]byte, error) {
	f.urls = append(f.urls, urlPath)
	return f.data, nil
}

func TestDownloadTargetHashPrefixIsDeterministic(t *testing.T) {
	// A target listing more than one hash must always resolve to the same
	// hash-prefixed URL (ref. https://github.com/theupdateframework/go-tuf/issues/746)

	repo := simulator.NewTestRepository(t)
	repo.Simulator.MDRoot.Signed.ConsistentSnapshot = true
	repo.BumpVersion(metadata.ROOT)

	updaterConfig, err := repo.GetUpdaterConfig()
	require.NoError(t, err)
	updaterConfig.DisableLocalCache = true
	updaterConfig.PrefixTargetsWithHash = true
	updater, err := New(updaterConfig)
	require.NoError(t, err)
	require.NoError(t, updater.Refresh())

	content := []byte("target content")
	sha256Hash := sha256.Sum256(content)
	sha512Hash := sha512.Sum512(content)
	targetFile := &metadata.TargetFiles{
		Length: int64(len(content)),
		Hashes: metadata.Hashes{
			"sha256": sha256Hash[:],
			"sha512": sha512Hash[:],
		},
		Path: "dir/file.txt",
	}
	// sha256 is preferred, so that is the hash the URL is built from
	expectedURL := fmt.Sprintf("https://example.com/targets/dir/%s.file.txt", hex.EncodeToString(sha256Hash[:]))

	// repeat, as Go randomizes map iteration order and a single call could
	// pick the expected hash by chance
	for range 100 {
		fetcher := &urlRecordingFetcher{data: content}
		updaterConfig.Fetcher = fetcher

		_, _, err := updater.DownloadTarget(targetFile, "ignored", "https://example.com/targets")
		assert.NoError(t, err)
		assert.Equal(t, []string{expectedURL}, fetcher.urls)
	}
}

func TestDownloadTargetHashPrefixSplitsOnForwardSlashOnly(t *testing.T) {
	// Target paths in TUF metadata and URLs are always "/"-separated. Building
	// the hash-prefixed remote URL must not use filepath.Base, which on Windows
	// treats ":" as a drive designator and "\" as a path separator (#824).
	repo := simulator.NewTestRepository(t)
	repo.Simulator.MDRoot.Signed.ConsistentSnapshot = true
	repo.BumpVersion(metadata.ROOT)

	updaterConfig, err := repo.GetUpdaterConfig()
	require.NoError(t, err)
	updaterConfig.DisableLocalCache = true
	updaterConfig.PrefixTargetsWithHash = true
	up, err := New(updaterConfig)
	require.NoError(t, err)
	require.NoError(t, up.Refresh())

	content := []byte("payload")
	digest := sha256.Sum256(content)
	hashHex := hex.EncodeToString(digest[:])

	tests := []struct {
		name       string
		targetPath string
		wantURL    string
	}{
		{
			name:       "colon in flat target name",
			targetPath: "a:b",
			wantURL:    fmt.Sprintf("https://example.com/targets/%s.a:b", hashHex),
		},
		{
			name:       "colon in nested target name",
			targetPath: "dir/a:b",
			wantURL:    fmt.Sprintf("https://example.com/targets/dir/%s.a:b", hashHex),
		},
		{
			name:       "literal backslash after slash",
			targetPath: `a/\`,
			wantURL:    fmt.Sprintf(`https://example.com/targets/a/%s.\`, hashHex),
		},
		{
			name:       "literal backslash inside filename",
			targetPath: `dir/sub\file.txt`,
			wantURL:    fmt.Sprintf(`https://example.com/targets/dir/%s.sub\file.txt`, hashHex),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &urlRecordingFetcher{data: content}
			updaterConfig.Fetcher = rec
			tf := &metadata.TargetFiles{
				Length: int64(len(content)),
				Hashes: metadata.Hashes{"sha256": digest[:]},
				Path:   tt.targetPath,
			}

			_, _, err := up.DownloadTarget(tf, "ignored", "https://example.com/targets")
			require.NoError(t, err)
			assert.Equal(t, []string{tt.wantURL}, rec.urls)
		})
	}
}

type targetMapFetcher struct {
	baseURL string
	data    map[string][]byte
}

func (f *targetMapFetcher) DownloadFile(urlPath string, _ int64, _ time.Duration) ([]byte, error) {
	key := strings.TrimPrefix(urlPath, f.baseURL)
	data, ok := f.data[key]
	if !ok {
		return nil, fmt.Errorf("unexpected target URL %q (key %q)", urlPath, key)
	}
	return data, nil
}

func TestEscapeTargetCacheName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "plain.txt", want: "plain.txt"},
		{input: "a/b/doc.txt", want: "a%2Fb%2Fdoc.txt"},
		{input: "a:b", want: "a%3Ab"},
		{input: ":stream", want: "%3Astream"},
		{input: "sha256:deadbeef", want: "sha256%3Adeadbeef"},
		{input: "foo", want: "foo"},
		{input: "foo.", want: "foo%2E"},
		{input: "foo..", want: "foo%2E%2E"},
		{input: ".", want: "%2E"},
		{input: "..", want: "%2E%2E"},
		{input: ".hidden", want: ".hidden"},
		{input: "A.txt", want: "%41.txt"},
		{input: "a.txt", want: "a.txt"},
		{input: "NUL", want: "%4E%55%4C"},
		{input: "nul", want: "%6Eul"},
		{input: "Nul", want: "%4Eul"},
		{input: "nul.txt", want: "%6Eul.txt"},
		{input: "nul..txt", want: "%6Eul..txt"},
		{input: "nul.", want: "nul%2E"},
		{input: "NUL.txt", want: "%4E%55%4C.txt"},
		{input: "con", want: "%63on"},
		{input: "prn.txt", want: "%70rn.txt"},
		{input: "aux", want: "%61ux"},
		{input: "com1", want: "%63om1"},
		{input: "com9.bin", want: "%63om9.bin"},
		{input: "lpt1", want: "%6Cpt1"},
		{input: "lpt9.tar.gz", want: "%6Cpt9.tar.gz"},
		{input: "conin$", want: "%63onin$"},
		{input: "conout$.txt", want: "%63onout$.txt"},
		{input: "CONIN$", want: "%43%4F%4E%49%4E$"},
		{input: "com0", want: "com0"},
		{input: "com\u00b9", want: "com%C2%B9"},
		{input: "ä.txt", want: "%C3%A4.txt"},
		{input: "Ä.txt", want: "%C3%84.txt"},
		{input: "100%A", want: "100%25%41"},
		{input: "%6Eul", want: "%256%45ul"},
		{input: "%6eul", want: "%256eul"},
		{input: "a%3Ab", want: "a%253%41b"},
		{input: "%2E", want: "%252%45"},
	}

	seenFolded := make(map[string]string, len(tests))
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := escapeTargetCacheName(tt.input)
			assert.Equal(t, tt.want, got)
			assert.True(t, filepath.IsLocal(got), "escaped name %q must be a local path", got)
			assert.False(t, isWindowsReservedName(got), "escaped name %q must not be a Windows reserved device name", got)
			assert.False(t, strings.ContainsAny(got, "<>:\"/\\|?*"), "escaped name %q contains forbidden filename character", got)
			assert.False(t, strings.HasSuffix(got, ".") || strings.HasSuffix(got, " "), "escaped name %q must not end in dot or space", got)

			unescaped, err := url.PathUnescape(strings.ToLower(got))
			require.NoError(t, err)
			assert.Equal(t, tt.input, unescaped)

			folded := strings.ToLower(got)
			if prev, exists := seenFolded[folded]; exists {
				t.Errorf("case-folded collision between %q and %q: both map to %q", prev, tt.input, folded)
			}
			seenFolded[folded] = tt.input
		})
	}
}

func TestGenerateTargetFilePathEmptyPath(t *testing.T) {
	repo := simulator.NewTestRepository(t)
	cfg, err := repo.GetUpdaterConfig()
	require.NoError(t, err)
	cfg.LocalTargetsDir = t.TempDir()
	up, err := New(cfg)
	require.NoError(t, err)

	_, err = up.generateTargetFilePath(&metadata.TargetFiles{Path: ""})
	assert.ErrorIs(t, err, &metadata.ErrValue{})
}

func TestDownloadTargetLocalCacheSpecialNames(t *testing.T) {
	// Targets with Windows reserved device names, colons (NTFS ADS), trailing
	// dots, or "." / ".." must persist as regular files inside LocalTargetsDir
	// and be found by FindCachedTarget (#824).
	const baseURL = "https://example.com/targets/"
	payload := []byte("payload")

	names := []string{
		"plain.txt",
		"NUL",
		"nul",
		"nul.txt",
		"CON",
		"con.txt",
		"PRN",
		"AUX",
		"COM1",
		"com9.bin",
		"LPT1",
		"lpt9.txt",
		"CONIN$",
		"conin$",
		"CONOUT$",
		"conout$.txt",
		"a:b",
		":stream",
		"sha256:deadbeef",
		"foo.",
		"foo..",
		".",
		"..",
		"dir/sub/file.txt",
	}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			repo := simulator.NewTestRepository(t)
			cfg, err := repo.GetUpdaterConfig()
			require.NoError(t, err)
			cfg.DisableLocalCache = false
			cfg.PrefixTargetsWithHash = false
			cfg.LocalTargetsDir = t.TempDir()
			cfg.Fetcher = &targetMapFetcher{
				baseURL: baseURL,
				data:    map[string][]byte{name: payload},
			}

			up, err := New(cfg)
			require.NoError(t, err)

			tf, err := metadata.TargetFile().FromBytes(name, payload)
			require.NoError(t, err)

			localPath, data, err := up.DownloadTarget(tf, "", baseURL)
			require.NoError(t, err)
			assert.Equal(t, payload, data)
			assert.Equal(t, cfg.LocalTargetsDir, filepath.Dir(localPath))
			assert.True(t, filepath.IsLocal(filepath.Base(localPath)))

			onDisk, err := os.ReadFile(localPath)
			require.NoError(t, err)
			assert.Equal(t, payload, onDisk)

			entries, err := os.ReadDir(cfg.LocalTargetsDir)
			require.NoError(t, err)
			require.Len(t, entries, 1)
			assert.Equal(t, filepath.Base(localPath), entries[0].Name())
			info, err := entries[0].Info()
			require.NoError(t, err)
			assert.True(t, info.Mode().IsRegular())
			assert.Equal(t, int64(len(payload)), info.Size())

			cachedPath, cachedData, err := up.FindCachedTarget(tf, "")
			require.NoError(t, err)
			assert.Equal(t, localPath, cachedPath)
			assert.Equal(t, payload, cachedData)
		})
	}
}

func TestDownloadTargetLocalCacheDistinctTargetsNoCollision(t *testing.T) {
	// Distinct targets whose names differ only in ASCII case, trailing dots,
	// colons, or percent-encoding must not overwrite one another in the local
	// target cache (#824).
	const baseURL = "https://example.com/targets/"
	targets := []struct {
		name    string
		content []byte
	}{
		{name: "A.txt", content: []byte("upper-A")},
		{name: "a.txt", content: []byte("lower-a")},
		{name: "README.md", content: []byte("readme-upper")},
		{name: "Readme.md", content: []byte("readme-mixed")},
		{name: "readme.md", content: []byte("readme-lower")},
		{name: "foo", content: []byte("foo-plain")},
		{name: "foo.", content: []byte("foo-dot")},
		{name: "foo..", content: []byte("foo-two-dots")},
		{name: "a", content: []byte("just-a")},
		{name: "a:b", content: []byte("colon-b")},
		{name: "a%3Ab", content: []byte("literal-pct-3A")},
		{name: "NUL", content: []byte("upper-nul")},
		{name: "nul", content: []byte("lower-nul")},
		{name: "Nul", content: []byte("mixed-nul")},
		{name: "%6Eul", content: []byte("literal-pct-6E")},
		{name: "%6eul", content: []byte("literal-pct-6e")},
		{name: ".", content: []byte("single-dot")},
		{name: "..", content: []byte("double-dot")},
		{name: "%2E", content: []byte("literal-pct-2E")},
	}

	contentMap := make(map[string][]byte, len(targets))
	tfs := make([]*metadata.TargetFiles, len(targets))
	for i, tc := range targets {
		contentMap[tc.name] = tc.content
		tf, err := metadata.TargetFile().FromBytes(tc.name, tc.content)
		require.NoError(t, err)
		tfs[i] = tf
	}

	repo := simulator.NewTestRepository(t)
	cfg, err := repo.GetUpdaterConfig()
	require.NoError(t, err)
	cfg.DisableLocalCache = false
	cfg.PrefixTargetsWithHash = false
	cfg.LocalTargetsDir = t.TempDir()
	cfg.Fetcher = &targetMapFetcher{
		baseURL: baseURL,
		data:    contentMap,
	}

	up, err := New(cfg)
	require.NoError(t, err)

	downloadedPaths := make([]string, len(targets))
	for i, tf := range tfs {
		localPath, data, err := up.DownloadTarget(tf, "", baseURL)
		require.NoError(t, err, "target %q", tf.Path)
		assert.Equal(t, targets[i].content, data)
		downloadedPaths[i] = localPath
	}

	entries, err := os.ReadDir(cfg.LocalTargetsDir)
	require.NoError(t, err)
	assert.Len(t, entries, len(targets))

	for i, tf := range tfs {
		cachedPath, cachedData, err := up.FindCachedTarget(tf, "")
		require.NoError(t, err, "target %q", tf.Path)
		assert.Equal(t, downloadedPaths[i], cachedPath, "target %q", tf.Path)
		assert.Equal(t, targets[i].content, cachedData, "target %q", tf.Path)
	}
}
