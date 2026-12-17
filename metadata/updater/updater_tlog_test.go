// Copyright 2026 The Update Framework Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/theupdateframework/go-tuf/v2/internal/testutils/simulator"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// persistedProofName returns the tlog/ proof name the updater computes for
// the role metadata persisted on disk, using the same statement the client
// verified.
func persistedProofName(t *testing.T, repo *simulator.TestRepository, role string, version int64) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo.MetadataDir, role+".json"))
	require.NoError(t, err)
	name, err := proofFileName(role+".json", version, data)
	require.NoError(t, err)
	return name
}

// With logging enabled the repository logs snapshot.json and every targets
// file the snapshot does not pin, and the updater verifies a proof for each
// before trusting it, including for a delegated role found during
// GetTargetInfo (TAP 5.4, 5.5, 5.6).
func TestTlogRefreshLogsAndVerifiesAllProofs(t *testing.T) {
	repo := newTlogRepository(t, nil)
	delegate(repo.TestRepository, metadata.TARGETS, "role1", "foo/*")
	repo.AddTarget("role1", []byte("the-data"), "foo/file")
	repo.UpdateSnapshot()

	updater, fetcher := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	info, err := updater.GetTargetInfo("foo/file")
	require.NoError(t, err)
	require.NotNil(t, info)

	snapshotProof := persistedProofName(t, repo.TestRepository, metadata.SNAPSHOT, repo.GetVersion(metadata.SNAPSHOT))
	targetsProof := persistedProofName(t, repo.TestRepository, metadata.TARGETS, repo.GetVersion(metadata.TARGETS))
	role1Proof := persistedProofName(t, repo.TestRepository, "role1", repo.Simulator.MDDelegates["role1"].Signed.Version)
	require.Equal(t, []string{snapshotProof, targetsProof, role1Proof}, fetcher.fetches)
	require.FileExists(t, filepath.Join(repo.MetadataDir, snapshotProof))
	require.FileExists(t, filepath.Join(repo.MetadataDir, targetsProof))
	require.FileExists(t, filepath.Join(repo.MetadataDir, role1Proof))
}

// A delegated targets file the snapshot does not pin by sha256 hash needs
// an entry of its own, whose proof the updater fetches and verifies (TAP
// 5.6).
func TestTlogUnpinnedDelegatedFileRequiresProof(t *testing.T) {
	repo := newTlogRepository(t, nil)
	delegate(repo.TestRepository, metadata.TARGETS, "role1", "foo/*")
	repo.AddTarget("role1", []byte("the-data"), "foo/file")
	repo.UpdateSnapshot()

	// the premise: the snapshot lists role1.json without a sha256 hash
	require.Empty(t, repo.Simulator.MDSnapshot.Signed.Meta["role1.json"].Hashes)

	updater, fetcher := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	info, err := updater.GetTargetInfo("foo/file")
	require.NoError(t, err)
	require.NotNil(t, info)

	role1Proof := persistedProofName(t, repo.TestRepository, "role1", repo.Simulator.MDDelegates["role1"].Signed.Version)
	require.Contains(t, fetcher.fetches, role1Proof)
}

// A delegated targets file the snapshot pins by sha256 hash needs no entry
// of its own: the updater never asks for its proof (TAP 5.6).
func TestTlogPinnedDelegatedFileNeedsNoProof(t *testing.T) {
	repo := newTlogRepository(t, func(b *simulator.SimulatorBuilder) *simulator.SimulatorBuilder {
		return b.WithComputeHashesAndLength(true)
	})
	delegate(repo.TestRepository, metadata.TARGETS, "role1", "foo/*")
	repo.AddTarget("role1", []byte("the-data"), "foo/file")
	repo.UpdateSnapshot()

	// the premise: the snapshot pins role1.json by sha256 hash
	require.NotEmpty(t, repo.Simulator.MDSnapshot.Signed.Meta["role1.json"].Hashes)

	updater, fetcher := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	info, err := updater.GetTargetInfo("foo/file")
	require.NoError(t, err)
	require.NotNil(t, info)

	snapshotProof := persistedProofName(t, repo.TestRepository, metadata.SNAPSHOT, repo.GetVersion(metadata.SNAPSHOT))
	role1Proof := persistedProofName(t, repo.TestRepository, "role1", repo.Simulator.MDDelegates["role1"].Signed.Version)
	require.Equal(t, []string{snapshotProof}, fetcher.fetches)
	assert.NotContains(t, fetcher.fetches, role1Proof)
}

// A snapshot whose proof is withheld is discarded: the update cycle aborts
// and the unlogged file is never cached (TAP 5.5).
func TestTlogWithheldProofFailsRefresh(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, fetcher := repo.updaterFor(t, tlogModeWithheld)
	err := updater.Refresh()
	require.ErrorIs(t, err, tlog.ErrNotLogged)

	// the timestamp has no proof to verify and was persisted; the snapshot
	// was not, because the proof failed before the file was cached
	require.FileExists(t, filepath.Join(repo.MetadataDir, "timestamp.json"))
	require.NoFileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))
	require.NoDirExists(t, filepath.Join(repo.MetadataDir, "tlog"))
	assert.NotEmpty(t, fetcher.fetches)
}

// An attacker holding the online keys publishes a validly signed snapshot
// without logging it: the updater rejects it, the previously logged copy
// stays on disk, and the client that verified the earlier metadata keeps
// answering from it (TAP 5.5). Each refresh cycle is one updater: the
// trusted set refuses a second update cycle.
func TestTlogUnloggedSnapshotNotTrusted(t *testing.T) {
	repo := newTlogRepository(t, func(b *simulator.SimulatorBuilder) *simulator.SimulatorBuilder {
		return b.WithTarget("file-1", []byte("data-1"))
	})
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())
	loggedSnapshot, err := os.ReadFile(filepath.Join(repo.MetadataDir, "snapshot.json"))
	require.NoError(t, err)

	// the attacker bumps the snapshot version and stops publishing proofs
	repo.UpdateSnapshot()

	// a client updating against the rogue repository rejects the unlogged
	// snapshot and aborts the cycle
	retried, _ := repo.updaterFor(t, tlogModePlain)
	require.ErrorIs(t, retried.Refresh(), tlog.ErrNotLogged)

	// the rogue snapshot was not persisted over the logged one
	rogueSnapshot, err := os.ReadFile(filepath.Join(repo.MetadataDir, "snapshot.json"))
	require.NoError(t, err)
	require.Equal(t, loggedSnapshot, rogueSnapshot)

	// the first updater's verified metadata still answers target lookups
	info, err := updater.GetTargetInfo("file-1")
	require.NoError(t, err)
	require.NotNil(t, info)
}

// A proof whose checkpoint carries fewer witness cosignatures than the
// configured threshold does not verify: the log misbehaved, and the file
// counts as not verifiably logged (TAP 5.2, 5.5).
func TestTlogInsufficientWitnessCosignatures(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, fetcher := repo.updaterFor(t, tlogModeShortWitness)
	err := updater.Refresh()
	require.ErrorIs(t, err, tlog.ErrNotLogged)

	// a proof was served, but it does not carry both cosignatures, so the
	// snapshot was never cached
	assert.NotEmpty(t, fetcher.fetches)
	require.NoFileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))
}

// A new root that drops transparency_log is discarded: the update cycle
// aborts with the previous root still trusted, the rejected version is
// never persisted, and the client keeps refusing it until the repository
// stops serving it (TAP 5.3). Each refresh cycle is one updater: the
// trusted set refuses a second update cycle.
func TestTlogRootDroppingFieldRejected(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	repo.Simulator.MDRoot.Signed.TransparencyLog = nil
	repo.BumpVersion(metadata.ROOT)

	// a client updating against the repository rejects the new root and
	// aborts the cycle with the previous root still trusted
	retried, _ := repo.updaterFor(t, tlogModeFull)
	require.ErrorIs(t, retried.Refresh(), tlog.ErrInvalidField)
	require.Equal(t, int64(1), retried.trusted.Root.Signed.Version)

	// the rejected root was not persisted: a new updater still boots from
	// the logged root and fails again while the repository serves version 2
	rootOnDisk, err := os.ReadFile(filepath.Join(repo.MetadataDir, "root.json"))
	require.NoError(t, err)
	require.Equal(t, repo.Simulator.SignedRoots[0], rootOnDisk)

	again, _ := repo.updaterFor(t, tlogModeFull)
	require.ErrorIs(t, again.Refresh(), tlog.ErrInvalidField)

	// once the repository stops serving the rejected root, the next cycle
	// succeeds on the previous configuration
	repo.Simulator.MDRoot.Signed.TransparencyLog = repo.fixture.field
	repo.Simulator.SignedRoots = repo.Simulator.SignedRoots[:1]
	last, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, last.Refresh())
}

// A new root whose transparency_log field is invalid is discarded like a
// dropped one: the updater restores the previous root and a new cycle
// retries the same version, failing again while it is served (TAP 5.3).
func TestTlogRootWithInvalidFieldRetried(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	repo.Simulator.MDRoot.Signed.TransparencyLog = repo.fixture.lowThresholdField()
	repo.BumpVersion(metadata.ROOT)

	// a client updating against the repository rejects the invalid field
	// and aborts the cycle with the previous root still trusted
	retried, _ := repo.updaterFor(t, tlogModeFull)
	require.ErrorIs(t, retried.Refresh(), tlog.ErrInvalidField)
	require.Equal(t, int64(1), retried.trusted.Root.Signed.Version)

	// the repository still serves the same version, which the next cycle
	// rejects again
	again, _ := repo.updaterFor(t, tlogModeFull)
	require.ErrorIs(t, again.Refresh(), tlog.ErrInvalidField)
	require.Equal(t, int64(1), again.trusted.Root.Signed.Version)
}

// A bootstrap root whose transparency_log field is invalid does not stop
// the client from updating root and timestamp, but snapshot and targets
// metadata must not be used (TAP 5.3).
func TestTlogBootstrapInvalidFieldGatesSnapshot(t *testing.T) {
	tests := []struct {
		name  string
		field func(*tlogFixture) *metadata.TransparencyLog
	}{
		{"enabled with no logs", (*tlogFixture).emptyLogsField},
		{"two witnesses of one name", (*tlogFixture).duplicateWitnessNamesField},
		{"two logs with one origin", (*tlogFixture).duplicateOriginField},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newTlogRepository(t, nil)
			publishRootWithTlogField(t, repo.TestRepository, tt.field(repo.fixture))
			repo.UpdateSnapshot()

			updater, _ := repo.updaterFor(t, tlogModeFull)
			err := updater.Refresh()
			require.ErrorIs(t, err, tlog.ErrInvalidField)

			// timestamp updating is not gated by the field: it was loaded
			// and persisted before the gate stopped the cycle
			require.FileExists(t, filepath.Join(repo.MetadataDir, "timestamp.json"))
			require.NoFileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))
			require.NoFileExists(t, filepath.Join(repo.MetadataDir, "targets.json"))
		})
	}
}

// With logging disabled in the trusted root the updater behaves as before:
// the refresh succeeds and no proof is requested or published.
func TestTlogDisabledFieldNeverFetchesProofs(t *testing.T) {
	repo := newTlogRepository(t, func(b *simulator.SimulatorBuilder) *simulator.SimulatorBuilder {
		return b.WithTarget("file-1", []byte("data-1"))
	})
	publishRootWithTlogField(t, repo.TestRepository, repo.fixture.disabledField())
	repo.UpdateSnapshot()

	updater, fetcher := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	info, err := updater.GetTargetInfo("file-1")
	require.NoError(t, err)
	require.NotNil(t, info)

	assert.Empty(t, fetcher.fetches)
	assert.Empty(t, fetcher.files)
}

// When the proof of the current snapshot is published later, the next
// refresh cycle succeeds on unchanged versions (TAP 5.4).
func TestTlogProofPublishedAfterFailedRefresh(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, fetcher := repo.updaterFor(t, tlogModeWithheld)
	require.ErrorIs(t, updater.Refresh(), tlog.ErrNotLogged)
	require.NoFileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))

	// the repository then publishes the proofs of the same versions
	fetcher.mode = tlogModeFull
	require.NoError(t, updater.Refresh())
	require.FileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))
	require.FileExists(t, filepath.Join(repo.MetadataDir, "targets.json"))
}

// Unsafe local mode verifies the cached metadata against the proofs an
// earlier refresh persisted, without touching the network (TAP 5.5, 5.6).
func TestTlogUnsafeLocalModeUsesStoredProofs(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	unsafe, fetcher := repo.unsafeUpdaterFor(t)
	require.NoError(t, unsafe.Refresh())
	assert.Empty(t, fetcher.fetches)
}

// Without the stored proof, unsafe local mode fails closed: a cached file
// whose proof is gone counts as not verifiably logged (TAP 5.5, 5.6).
func TestTlogUnsafeLocalModeWithoutStoredProof(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())
	require.NoError(t, os.RemoveAll(filepath.Join(repo.MetadataDir, "tlog")))

	unsafe, _ := repo.unsafeUpdaterFor(t)
	err := unsafe.Refresh()
	require.ErrorIs(t, err, tlog.ErrNotLogged)
}

// A delegated role whose proof is withheld cannot be validated, but it does
// not abort the update cycle: the target search reports the target as not
// found (TAP 5.6.7).
func TestTlogWithheldDelegatedProofNotFound(t *testing.T) {
	repo := newTlogRepository(t, nil)
	delegate(repo.TestRepository, metadata.TARGETS, "role1", "foo/*")
	repo.AddTarget("role1", []byte("the-data"), "foo/file")
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeWithheldDelegated)
	require.NoError(t, updater.Refresh())

	_, err := updater.GetTargetInfo("foo/file")
	require.Error(t, err)
	require.ErrorContains(t, err, "not found")

	// the top-level roles were fine: snapshot and targets are trusted and
	// cached, only the delegated file's proof failed
	require.FileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))
	require.FileExists(t, filepath.Join(repo.MetadataDir, "targets.json"))
}

// An invalid stored proof counts as absent: the remote proof is fetched
// instead, and the corrupted stored copy is repaired with the fetched one.
func TestTlogStoredProofFallsBackToRemote(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())
	snapshotProof := persistedProofName(t, repo.TestRepository, metadata.SNAPSHOT, repo.GetVersion(metadata.SNAPSHOT))
	require.NoError(t, os.WriteFile(filepath.Join(repo.MetadataDir, snapshotProof), []byte("corrupt"), 0644))

	again, fetcher := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, again.Refresh())
	require.Contains(t, fetcher.fetches, snapshotProof)
	data, err := os.ReadFile(filepath.Join(repo.MetadataDir, snapshotProof))
	require.NoError(t, err)
	require.NotEqual(t, "corrupt", string(data))
}

// The TAP's P bounds stored proofs too: with a limit below the proof size
// the stored proof is treated as absent, so unsafe local mode fails closed,
// while with the default limit the same proof verifies offline.
func TestTlogOversizeStoredProofTreatedAsAbsent(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	cfg, err := repo.GetUnsafeUpdaterConfig()
	require.NoError(t, err)
	cfg.TransparencyProofMaxBytes = 1
	cfg.Fetcher = newTlogFetcher(repo.Simulator, cfg.RemoteMetadataURL, repo.fixture, tlogModePlain)
	unsafe, err := New(cfg)
	require.NoError(t, err)
	require.ErrorIs(t, unsafe.Refresh(), tlog.ErrNotLogged)

	// the default limit leaves the stored proof usable
	again, _ := repo.unsafeUpdaterFor(t)
	require.NoError(t, again.Refresh())
}

// A proof that cannot be persisted does not fail the refresh: the file is
// trusted from its verified proof, and the next cycle fetches the proof
// again.
func TestTlogPersistProofFailureNonFatal(t *testing.T) {
	repo := newTlogRepository(t, nil)
	repo.UpdateSnapshot()

	// a regular file where the proof cache directory belongs fails every
	// proof write on every platform: the write cannot create its directory
	proofPath := filepath.Join(repo.MetadataDir, "tlog")
	require.NoError(t, os.WriteFile(proofPath, []byte("occupied"), 0644))

	updater, _ := repo.updaterFor(t, tlogModeFull)
	require.NoError(t, updater.Refresh())

	// the metadata was cached despite the failed proof writes
	require.FileExists(t, filepath.Join(repo.MetadataDir, "snapshot.json"))
	require.FileExists(t, filepath.Join(repo.MetadataDir, "targets.json"))
	st, err := os.Stat(proofPath)
	require.NoError(t, err)
	require.False(t, st.IsDir())
}
