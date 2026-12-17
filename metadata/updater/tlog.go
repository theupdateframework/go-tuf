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

package updater

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// Transparency log wiring of the updater, following the draft TAP
// "Transparency logging of metadata"
// (https://github.com/kipz/taps-opk/blob/kipz/tlog-tap/tap_transparency_log.md):
// the client built from the trusted root,
// the proof I/O helpers, and the two verification helpers the load hooks
// in updater.go call. Every hook is a no-op while the client is nil or
// logging is disabled, so repositories that do not log behave as before.

// newTlogClient builds the transparency-log client for the trusted root.
// An invalid transparency_log field does not fail construction: the client
// carries the error, and the TrustedRootErr gate refuses snapshot and
// targets use while the client can keep updating root (TAP 5.3). It errors
// only on configuration the client rejects, such as a non-positive proof
// size limit.
func (update *Updater) newTlogClient(root *metadata.RootType) (*tlog.Client, error) {
	var opts []tlog.ClientOption
	if update.cfg.TransparencyProofMaxBytes > 0 {
		opts = append(opts, tlog.WithProofMaxBytes(update.cfg.TransparencyProofMaxBytes))
	}
	if update.cfg.TransparencyRejectFutureCosignatures {
		opts = append(opts, tlog.WithRejectFutureCosignatures(tlog.DefaultCosignatureFutureAllowance))
	}
	fetch := update.fetchProof
	if update.cfg.UnsafeLocalMode {
		// unsafe local mode never touches the network: a proof that is not
		// in storage fails verification and is reported as not logged
		fetch = func(context.Context, string, int64) ([]byte, error) {
			return nil, fs.ErrNotExist
		}
	}
	return tlog.NewClient(root, fetch, update.storedProof, opts...)
}

// fetchProof downloads a proof file by its repository-relative name
// ("tlog/<hex>.tlog-proof"), through the same download path as metadata,
// reading at most maxBytes.
func (update *Updater) fetchProof(ctx context.Context, name string, maxBytes int64) ([]byte, error) {
	return update.download(ctx, ensureTrailingSlash(update.cfg.RemoteMetadataURL)+name, maxBytes)
}

// storedProof reads a stored proof by name. The name is always
// "tlog/<hex>.tlog-proof" and is safe to join directly: localMetadataPath
// appends ".json" and escapes "/" and so cannot express the TAP's file
// names. Any store or read error means the proof is absent, which makes
// verification fall back to the fetcher: a broken store cannot make an
// unlogged file pass. The TAP's P bounds stored proofs too: an over-long
// one is treated as absent, so the store path caps the read the same way
// the file path does with its LimitReader.
func (update *Updater) storedProof(ctx context.Context, name string) ([]byte, bool) {
	maxBytes := update.cfg.TransparencyProofMaxBytes
	if maxBytes <= 0 {
		maxBytes = tlog.DefaultProofMaxBytes
	}
	if update.cfg.MetadataStore != nil {
		if update.cfg.DisableLocalCache {
			return nil, false
		}
		data, err := update.cfg.MetadataStore.Load(ctx, name)
		if err != nil {
			return nil, false
		}
		if int64(len(data)) > maxBytes {
			return nil, false
		}
		return data, true
	}
	// read at most maxBytes+1 so an over-long file is detected without
	// being read in full
	file, err := os.Open(filepath.Join(update.cfg.LocalMetadataDir, name))
	if err != nil {
		return nil, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	return data, true
}

// persistProof writes a verified proof next to the metadata it covers, so
// the next run can verify it offline. A failed write is not fatal: the
// next verification fetches the proof again.
func (update *Updater) persistProof(ctx context.Context, name string, proof []byte) error {
	// do not persist the proof if we have disabled local caching
	if update.cfg.DisableLocalCache {
		return nil
	}
	if update.cfg.MetadataStore != nil {
		if err := checkContext(ctx); err != nil {
			return err
		}
		return update.cfg.MetadataStore.Persist(ctx, name, proof)
	}
	fileName := filepath.Join(update.cfg.LocalMetadataDir, name)
	dir := filepath.Dir(fileName)
	// the tlog folder of the metadata cache does not exist on first use
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return writeFileAtomic(dir, fileName, proof)
}

// proofFileName returns the repository-relative name of the proof file for
// a metadata file: the TAP names proofs by statement digest. The statement
// is rebuilt from the same path, version and digest VerifyFile uses, so
// the name always matches the proof the client accepted.
func proofFileName(path string, version int64, data []byte) (string, error) {
	digest := sha256.Sum256(data)
	statement, err := tlog.BuildStatement(path, version, digest[:])
	if err != nil {
		return "", err
	}
	return tlog.ProofName(tlog.StatementDigest(statement)), nil
}

// tlogEnabled reports whether the transparency-log client is configured
// and the trusted root enables logging.
func (update *Updater) tlogEnabled() bool {
	return update.tlogClient != nil && update.tlogClient.Enabled()
}

// verifyLocalProof verifies the proof of metadata that was just accepted
// from local storage. On failure it logs and returns false: the caller
// treats the stored file as absent and fetches it again, while a loaded
// snapshot stays in the trusted set as the rollback reference (TAP 5.5,
// 5.6).
func (update *Updater) verifyLocalProof(ctx context.Context, roleName string, version int64, data []byte) bool {
	if !update.tlogEnabled() {
		return true
	}
	log := metadata.GetLogger()
	path := roleName + ".json"
	proof, err := update.tlogClient.VerifyFile(ctx, path, version, data)
	if err != nil {
		log.Info("Proof verification failed for local metadata", "path", path, "error", err)
		return false
	}
	name, err := proofFileName(path, version, data)
	if err != nil {
		log.Info("Cannot name the proof of local metadata", "path", path, "error", err)
		return false
	}
	if err := update.persistProof(ctx, name, proof); err != nil {
		// the proof verified, so do not fail the load over a cache write
		log.Info("Failed to persist proof", "name", name, "error", err)
	}
	return true
}

// verifyNewProof verifies the proof of metadata that was just accepted,
// from a download or (in unsafe local mode) from storage, and persists the
// accepted proof before the caller caches the file, so an unlogged file is
// never stored. The returned error wraps tlog.ErrNotLogged and names the
// TAP step that requires the proof: the caller discards the file and
// aborts the update cycle (TAP 5.5, 5.6).
func (update *Updater) verifyNewProof(ctx context.Context, roleName string, version int64, data []byte) error {
	if !update.tlogEnabled() {
		return nil
	}
	path := roleName + ".json"
	proof, err := update.tlogClient.VerifyFile(ctx, path, version, data)
	if err != nil {
		step := "5.6"
		if roleName == metadata.SNAPSHOT {
			step = "5.5"
		}
		return fmt.Errorf("TAP step %s: %w", step, err)
	}
	name, err := proofFileName(path, version, data)
	if err != nil {
		return fmt.Errorf("cannot name the proof of %s: %w", path, err)
	}
	// the proof verified, so a failed cache write is not fatal
	if err := update.persistProof(ctx, name, proof); err != nil {
		metadata.GetLogger().Info("Failed to persist proof", "name", name, "error", err)
	}
	return nil
}

// needsProof reports whether the trusted snapshot lists <roleName>.json
// without a sha256 hash, which is the TAP's condition for requiring an
// entry of the file's own. The top-level "targets.json" is checked the
// same way. "snapshot.json" itself always needs a proof when logging is
// enabled, and root and timestamp never do, so neither is passed here.
func (update *Updater) needsProof(roleName string) bool {
	if !update.tlogEnabled() {
		return false
	}
	if update.trusted.Snapshot == nil {
		return false
	}
	meta, ok := update.trusted.Snapshot.Signed.Meta[roleName+".json"]
	if !ok || meta == nil {
		return false
	}
	_, ok = meta.Hashes["sha256"]
	return !ok
}
