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
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/theupdateframework/go-tuf/v2/internal/testutils/simulator"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog/memlog"
)

// Fixed names and time for the transparency log fixtures: every test builds
// the same log over the same keys, so a failure reproduces exactly.
const (
	tlogOriginName   = "log2026.example.com"
	tlogWitness1Name = "witness1.example.org"
	tlogWitness2Name = "witness2.example.net"
)

var tlogFixedNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// tlogMode selects what the test fetcher does with the files LogFile returns.
type tlogMode int

const (
	// tlogModeFull publishes every file LogFile returns.
	tlogModeFull tlogMode = iota
	// tlogModeWithheld logs entries but publishes no proof files: how a
	// repository that hides a file's proof looks to the client.
	tlogModeWithheld
	// tlogModeShortWitness publishes proofs from which one witness
	// cosignature was removed: how a misbehaving log looks to the client.
	tlogModeShortWitness
	// tlogModePlain never logs: the repository acts as if logging were off.
	tlogModePlain
	// tlogModeWithheldDelegated publishes proofs for top-level metadata but
	// withholds the proofs of delegated roles.
	tlogModeWithheldDelegated
)

// tlogFixture holds the transparency log side of a test repository: Ed25519
// keys derived from fixed seeds, the in-memory log, the ECDSA P-384
// submitter and the transparency_log field the tests inject into root
// metadata.
type tlogFixture struct {
	submitter    *tlog.Submitter
	submitterKey *metadata.Key
	field        *metadata.TransparencyLog
	logVkey      string
	witness1Vkey string
	witness2Vkey string
}

func newTlogFixture(t *testing.T) *tlogFixture {
	t.Helper()
	logPub, logPriv := tlogEd25519Key("go-tuf tlog test: log key")
	w1Pub, w1Priv := tlogEd25519Key("go-tuf tlog test: witness 1 key")
	w2Pub, w2Priv := tlogEd25519Key("go-tuf tlog test: witness 2 key")

	fx := &tlogFixture{
		logVkey:      tlogVkeyText(tlogOriginName, tlog.SigTypeEd25519Note, logPub),
		witness1Vkey: tlogVkeyText(tlogWitness1Name, tlog.SigTypeEd25519Cosign, w1Pub),
		witness2Vkey: tlogVkeyText(tlogWitness2Name, tlog.SigTypeEd25519Cosign, w2Pub),
	}

	memLog, err := memlog.New(memlog.Options{
		Kind:    tlog.KindRekorV2,
		LogKeys: []memlog.Key{{Vkey: fx.logVkey, Signer: logPriv}},
		Witnesses: []memlog.Witness{
			{Name: tlogWitness1Name, Keys: []memlog.Key{{Vkey: fx.witness1Vkey, Signer: w1Priv}}},
			{Name: tlogWitness2Name, Keys: []memlog.Key{{Vkey: fx.witness2Vkey, Signer: w2Priv}}},
		},
		WitnessThreshold: 2,
		Now:              func() time.Time { return tlogFixedNow },
	})
	require.NoError(t, err)

	submitterSigner := tlogECDSAP384Key(t, "go-tuf tlog test: submitter key")
	submitterKey, err := metadata.KeyFromPublicKey(submitterSigner.Public())
	require.NoError(t, err)
	fx.submitterKey = submitterKey

	cfg, err := tlog.NewConfig(&metadata.RootType{TransparencyLog: fx.validField()})
	require.NoError(t, err)
	fx.submitter, err = tlog.NewSubmitter(cfg, memLog, submitterKey, submitterSigner)
	require.NoError(t, err)

	fx.field = fx.validField()
	return fx
}

// tlogVkeyText renders a c2sp.org/signed-note verifier key string
// "<name>+<key ID>+<base64(type || public key)>".
func tlogVkeyText(name string, sigType byte, pub []byte) string {
	return fmt.Sprintf("%s+%08x+%s", name, tlog.ComputeKeyID(name, sigType, pub),
		base64.StdEncoding.EncodeToString(append([]byte{sigType}, pub...)))
}

// tlogEd25519Key derives a fixed Ed25519 key pair from a label.
func tlogEd25519Key(label string) (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := sha256.Sum256([]byte(label))
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

// tlogECDSAP384Key derives a fixed P-384 key from a label, so no test
// depends on random key generation.
func tlogECDSAP384Key(t *testing.T, label string) *ecdsa.PrivateKey {
	sum := sha512.Sum512([]byte(label))
	d := new(big.Int).Mod(new(big.Int).SetBytes(sum[:]), elliptic.P384().Params().N)
	// ParseRawPrivateKey takes the scalar as a fixed-length big-endian
	// integer and derives the public point itself.
	raw := make([]byte, 48)
	d.FillBytes(raw)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), raw)
	require.NoError(t, err)
	return priv
}

func (fx *tlogFixture) validLog() metadata.Log {
	return metadata.Log{
		Kind:             tlog.KindRekorV2,
		Vkeys:            []string{fx.logVkey},
		Witnesses:        fx.witnesses(),
		WitnessThreshold: tlogInt64Ptr(2),
	}
}

func (fx *tlogFixture) witnesses() []metadata.Witness {
	return []metadata.Witness{
		{Name: tlogWitness1Name, Vkeys: []string{fx.witness1Vkey}},
		{Name: tlogWitness2Name, Vkeys: []string{fx.witness2Vkey}},
	}
}

func (fx *tlogFixture) validField() *metadata.TransparencyLog {
	return fx.fieldWith([]metadata.Log{fx.validLog()})
}

func (fx *tlogFixture) fieldWith(logs []metadata.Log) *metadata.TransparencyLog {
	return &metadata.TransparencyLog{
		Enabled:    tlogBoolPtr(true),
		Logs:       logs,
		Submitters: []*metadata.Key{fx.submitterKey},
	}
}

// disabledField enables nothing: the other members are ignored and the
// updater must not verify or fetch any proof.
func (fx *tlogFixture) disabledField() *metadata.TransparencyLog {
	return &metadata.TransparencyLog{
		Enabled:    tlogBoolPtr(false),
		Logs:       []metadata.Log{fx.validLog()},
		Submitters: []*metadata.Key{fx.submitterKey},
	}
}

// emptyLogsField is enabled but lists no logs, which breaks the first
// validity rule for an enabled field.
func (fx *tlogFixture) emptyLogsField() *metadata.TransparencyLog {
	return &metadata.TransparencyLog{
		Enabled:    tlogBoolPtr(true),
		Submitters: []*metadata.Key{fx.submitterKey},
	}
}

// lowThresholdField requires 1 of 2 witnesses, outside the (n/2, n] rule.
func (fx *tlogFixture) lowThresholdField() *metadata.TransparencyLog {
	log := fx.validLog()
	log.WitnessThreshold = tlogInt64Ptr(1)
	return fx.fieldWith([]metadata.Log{log})
}

// duplicateWitnessNamesField lists two witnesses named alike with different
// keys, which breaks the per-log witness name rule.
func (fx *tlogFixture) duplicateWitnessNamesField() *metadata.TransparencyLog {
	_, w2Priv := tlogEd25519Key("go-tuf tlog test: witness 2 key")
	secondVkey := tlogVkeyText(tlogWitness1Name, tlog.SigTypeEd25519Cosign, w2Priv.Public().(ed25519.PublicKey))
	log := metadata.Log{
		Kind:  tlog.KindRekorV2,
		Vkeys: []string{fx.logVkey},
		Witnesses: []metadata.Witness{
			{Name: tlogWitness1Name, Vkeys: []string{fx.witness1Vkey}},
			{Name: tlogWitness1Name, Vkeys: []string{secondVkey}},
		},
		WitnessThreshold: tlogInt64Ptr(2),
	}
	return fx.fieldWith([]metadata.Log{log})
}

// duplicateOriginField lists two logs whose vkeys share one origin name,
// which breaks the one-origin-per-name rule.
func (fx *tlogFixture) duplicateOriginField() *metadata.TransparencyLog {
	w1Pub, _ := tlogEd25519Key("go-tuf tlog test: witness 1 key")
	secondLogVkey := tlogVkeyText(tlogOriginName, tlog.SigTypeEd25519Note, w1Pub)
	logs := []metadata.Log{
		{
			Kind:             tlog.KindRekorV2,
			Vkeys:            []string{fx.logVkey},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: tlogInt64Ptr(0),
		},
		{
			Kind:             tlog.KindRekorV2,
			Vkeys:            []string{secondLogVkey},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: tlogInt64Ptr(0),
		},
	}
	return fx.fieldWith(logs)
}

func tlogBoolPtr(b bool) *bool { return &b }

func tlogInt64Ptr(i int64) *int64 { return &i }

// tlogRepo is a test repository whose bootstrap root carries a
// transparency_log field.
type tlogRepo struct {
	*simulator.TestRepository
	fixture *tlogFixture
}

// newTlogRepository builds a repository with the fixture's valid field in
// root. configure may adjust the simulator builder first.
func newTlogRepository(t *testing.T,
	configure func(*simulator.SimulatorBuilder) *simulator.SimulatorBuilder) *tlogRepo {
	t.Helper()
	return newTlogRepositoryWithField(t, nil, configure)
}

// newTlogRepositoryWithField builds a repository whose bootstrap root
// carries field, or the fixture's valid field when it is nil.
func newTlogRepositoryWithField(t *testing.T, field *metadata.TransparencyLog,
	configure func(*simulator.SimulatorBuilder) *simulator.SimulatorBuilder) *tlogRepo {
	t.Helper()
	if configure == nil {
		configure = func(b *simulator.SimulatorBuilder) *simulator.SimulatorBuilder { return b }
	}
	fx := newTlogFixture(t)
	repo := simulator.NewTestRepositoryWithBuilder(t, configure(simulator.NewSimulator()))
	if field == nil {
		field = fx.field
	}
	publishRootWithTlogField(t, repo, field)
	return &tlogRepo{TestRepository: repo, fixture: fx}
}

// publishRootWithTlogField re-signs the current root version with field set
// and overwrites the root the client boots from. It replicates
// RepositorySimulator.PublishRoot in place, because the bootstrap root
// version must keep mapping to the first served root.
func publishRootWithTlogField(t *testing.T, repo *simulator.TestRepository, field *metadata.TransparencyLog) {
	t.Helper()
	sim := repo.Simulator
	sim.MDRoot.Signed.TransparencyLog = field
	sim.MDRoot.ClearSignatures()
	for _, signer := range sim.Signers[metadata.ROOT] {
		if _, err := sim.MDRoot.Sign(*signer); err != nil {
			t.Fatalf("failed to sign root: %v", err)
		}
	}
	rootBytes, err := sim.MDRoot.MarshalJSON()
	require.NoError(t, err)
	sim.SignedRoots = [][]byte{rootBytes}
	rootPath := filepath.Join(repo.MetadataDir, "root.json")
	if err := os.WriteFile(rootPath, rootBytes, 0644); err != nil {
		t.Fatalf("failed to write root.json: %v", err)
	}
	repo.RootBytes = rootBytes
}

// updaterFor returns an updater whose fetcher serves tlog/ files per mode.
func (r *tlogRepo) updaterFor(t *testing.T, mode tlogMode) (*Updater, *tlogFetcher) {
	t.Helper()
	cfg, err := r.GetUpdaterConfig()
	require.NoError(t, err)
	fetcher := newTlogFetcher(r.Simulator, cfg.RemoteMetadataURL, r.fixture, mode)
	cfg.Fetcher = fetcher
	updater, err := New(cfg)
	require.NoError(t, err)
	return updater, fetcher
}

// unsafeUpdaterFor returns an unsafe-local-mode updater over the same
// directories. Its fetcher never serves anything: unsafe mode reads proofs
// from local storage only.
func (r *tlogRepo) unsafeUpdaterFor(t *testing.T) (*Updater, *tlogFetcher) {
	t.Helper()
	cfg, err := r.GetUnsafeUpdaterConfig()
	require.NoError(t, err)
	fetcher := newTlogFetcher(r.Simulator, cfg.RemoteMetadataURL, r.fixture, tlogModePlain)
	cfg.Fetcher = fetcher
	updater, err := New(cfg)
	require.NoError(t, err)
	return updater, fetcher
}

// tlogFetcher wraps the simulator fetcher and serves the tlog/ files a
// repository would publish next to its metadata. The simulator only
// implements fetcher.Fetcher, so the updater reaches it through
// DownloadFile, which this type shadows: paths under tlog/ come from the
// in-memory map, everything else is delegated, and metadata that must be
// logged is logged before the bytes are returned.
type tlogFetcher struct {
	*simulator.RepositorySimulator
	// base mirrors what the updater prefixes to file names: on Windows
	// paths ensureTrailingSlash appends the OS separator, not "/"
	base    string
	fixture *tlogFixture
	mode    tlogMode
	files   map[string][]byte
	fetches []string
}

func newTlogFetcher(sim *simulator.RepositorySimulator, metadataURL string,
	fixture *tlogFixture, mode tlogMode) *tlogFetcher {
	return &tlogFetcher{
		RepositorySimulator: sim,
		base:                ensureTrailingSlash(metadataURL),
		fixture:             fixture,
		mode:                mode,
		files:               map[string][]byte{},
	}
}

func (f *tlogFetcher) DownloadFile(urlPath string, maxLength int64, timeout time.Duration) ([]byte, error) {
	name := strings.TrimPrefix(urlPath, f.base)
	if strings.HasPrefix(name, "tlog/") {
		f.fetches = append(f.fetches, name)
		data, ok := f.files[name]
		if !ok {
			return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound, URL: urlPath}
		}
		return data, nil
	}
	data, err := f.RepositorySimulator.DownloadFile(urlPath, maxLength, timeout)
	if err != nil || len(data) == 0 || f.mode == tlogModePlain {
		return data, err
	}
	if err := f.logFetchedMetadata(name, data); err != nil {
		return nil, err
	}
	return data, nil
}

// logFetchedMetadata logs the metadata file just served when the
// repository's own configuration requires an entry for it: snapshot.json
// always, and a targets file only when the snapshot does not pin it by
// sha256 hash. This mirrors updater.needsProof against the repository's own
// snapshot.
func (f *tlogFetcher) logFetchedMetadata(name string, data []byte) error {
	field := f.MDRoot.Signed.TransparencyLog
	if field == nil || field.Enabled == nil || !*field.Enabled || f.fixture == nil {
		return nil
	}
	role, ok := tlogRoleOfMetadataURL(name)
	if !ok {
		return nil
	}
	version, ok := f.roleVersion(role)
	if !ok {
		return nil
	}
	if role != metadata.SNAPSHOT && !f.roleNeedsProof(role) {
		return nil
	}
	files, err := f.fixture.submitter.LogFile(context.Background(), role+".json", version, data)
	if err != nil {
		return fmt.Errorf("test repository failed to log %s: %w", role, err)
	}
	for fileName, file := range files {
		if f.mode == tlogModeWithheld && strings.HasSuffix(fileName, ".tlog-proof") {
			continue
		}
		if f.mode == tlogModeWithheldDelegated && strings.HasSuffix(fileName, ".tlog-proof") &&
			role != metadata.SNAPSHOT && role != metadata.TARGETS {
			continue
		}
		if f.mode == tlogModeShortWitness && strings.HasSuffix(fileName, ".tlog-proof") {
			stripped, err := stripWitnessCosignature(file, tlogWitness2Name)
			if err != nil {
				return fmt.Errorf("test repository failed to weaken the proof of %s: %w", role, err)
			}
			file = stripped
		}
		f.files[fileName] = file
	}
	return nil
}

// tlogRoleOfMetadataURL extracts the role name from the metadata path
// relative to the metadata URL: "2.snapshot.json" is the snapshot role,
// "1.role1.json" the role1 role. It also accepts the name with the
// "metadata/" directory kept, as the raw repository path has it.
func tlogRoleOfMetadataURL(name string) (string, bool) {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	base, ok := strings.CutSuffix(name, ".json")
	if !ok {
		return "", false
	}
	role := base
	if i := strings.Index(role, "."); i >= 0 {
		role = role[i+1:]
	}
	return role, true
}

// roleVersion reports the version of the metadata the simulator serves for
// role, or false for roles that are never logged (root, timestamp).
func (f *tlogFetcher) roleVersion(role string) (int64, bool) {
	switch role {
	case metadata.SNAPSHOT:
		return f.MDSnapshot.Signed.Version, true
	case metadata.TARGETS:
		return f.MDTargets.Signed.Version, true
	default:
		md, ok := f.MDDelegates[role]
		if !ok {
			return 0, false
		}
		return md.Signed.Version, true
	}
}

// roleNeedsProof reports whether the repository's snapshot lists role
// without a sha256 hash, like updater.needsProof does for the trusted one.
func (f *tlogFetcher) roleNeedsProof(role string) bool {
	meta, ok := f.MDSnapshot.Signed.Meta[role+".json"]
	if !ok || meta == nil {
		return false
	}
	_, ok = meta.Hashes["sha256"]
	return !ok
}

// stripWitnessCosignature removes witness's signature line from a proof, so
// the checkpoint no longer carries that witness's cosignature.
func stripWitnessCosignature(proof []byte, witness string) ([]byte, error) {
	parsed, err := tlog.ParseProof(proof)
	if err != nil {
		return nil, err
	}
	sigs := make([]tlog.NoteSig, 0, len(parsed.Note.Sigs))
	for _, sig := range parsed.Note.Sigs {
		if sig.Name == witness {
			continue
		}
		sigs = append(sigs, sig)
	}
	return tlog.BuildProof(parsed.Extra, parsed.Index, parsed.Path,
		tlog.BuildSignedNote(parsed.Note.Text, sigs)), nil
}
