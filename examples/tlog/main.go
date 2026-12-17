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

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/theupdateframework/go-tuf/v2/examples/repository/repository"
	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/config"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog/memlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog/rekorlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog/sigsumlog"
	"github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

// A TUF repository example with transparency logging of metadata, following
// the draft TAP at
// https://github.com/kipz/taps-opk/blob/kipz/tlog-tap/tap_transparency_log.md.
//
// The example is offline and deterministic by default (-log=mem): it builds
// a small repository in a temporary directory, whose root metadata lists one
// rekor-v2 transparency log with three Ed25519 witnesses and an ECDSA P-384
// submitter key. The snapshot metadata and a delegated targets role are
// logged through an in-memory log, and the proof files are published under
// tlog/. An updater then refreshes against the directory, verifies both
// proofs, and looks up the target in the delegated role. The top-level
// "targets.json" is pinned by sha256 in the snapshot, so it needs no proof
// of its own.
//
// With -log=rekor or -log=sigsum the same metadata is logged through the
// live production logs (rekor v2 at log2025-1.rekor.sigstore.dev, and the
// sigsum test log barreleye at test.sigsum.org/barreleye), which needs
// network access and takes longer: the rekor log blocks the request until
// the entry is sequenced, and the sigsum log is polled until the leaf is
// committed and the witnesses have cosigned.

func main() {
	logMode := flag.String("log", "mem", "transparency log to log through: mem, rekor or sigsum")
	flag.Parse()
	switch *logMode {
	case "mem", "rekor", "sigsum":
	default:
		panic(fmt.Sprintf("tlog example: unknown -log mode %q, want mem, rekor or sigsum", *logMode))
	}

	tmpDir, err := os.MkdirTemp("", "tuf-tlog-example")
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "creating a temporary folder failed", err))
	}
	repoDir := filepath.Join(tmpDir, "repository")
	cacheDir := filepath.Join(tmpDir, "cache")
	for _, dir := range []string{repoDir, cacheDir} {
		err = os.MkdirAll(dir, 0700)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "creating a folder failed", err))
		}
	}

	// Log and submitter keys
	// ======================
	// In the mem mode the log signs its checkpoints with a generated
	// Ed25519 key (signed-note signature type 0x01), three witnesses
	// co-sign the checkpoints with Ed25519 cosignature keys (type 0x04),
	// and an ECDSA P-384 key signs the log entries. In the live modes the
	// log and witness keys are the real logs' public keys, held as
	// verifier keys.
	logName := "log.example.com"
	witnessNames := []string{"witness1.example.org", "witness2.example.net", "witness3.example.com"}

	var logVkey string
	var witnessVkeys []string
	var witnessKeys []memlog.Witness
	var submitterPrivate crypto.Signer
	var logPrivate ed25519.PrivateKey
	var submitterKey *metadata.Key

	switch *logMode {
	case "mem":
		logPublic, logPrivateGenerated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "log key generation failed", err))
		}
		logPrivate = logPrivateGenerated
		logVkey = vkeyString(logName, tlog.SigTypeEd25519Note, logPublic)

		for _, name := range witnessNames {
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				panic(fmt.Sprintln("tlog example:", "witness key generation failed", err))
			}
			vkey := vkeyString(name, tlog.SigTypeEd25519Cosign, public)
			witnessVkeys = append(witnessVkeys, vkey)
			witnessKeys = append(witnessKeys, memlog.Witness{
				Name: name,
				Keys: []memlog.Key{{Vkey: vkey, Signer: private}},
			})
		}

		submitterECDSA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "submitter key generation failed", err))
		}
		submitterPrivate = submitterECDSA
	case "rekor":
		// The production log key is the PKIX_ED25519 key for
		// log2025-1.rekor.sigstore.dev from sigstore's trusted root. The
		// log's envelope carries witness cosignatures from keys that are
		// not in this root, and the verifier ignores unknown signature
		// lines, so the example lists no witnesses and uses threshold 0.
		// A root that wanted to enforce witnesses would list the public
		// keys each witness publishes (the sigstore witness policy, or the
		// sigsum services list) with a threshold above half their number.
		logVkey = vkeyString(rekorOrigin, tlog.SigTypeEd25519Note, rekorLogKey())

		submitterECDSA, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "submitter key generation failed", err))
		}
		submitterPrivate = submitterECDSA
	case "sigsum":
		// The barreleye test log key and its three test witnesses, from
		// the sigsum services list; the origin is derived from the key.
		logKey := sigsumLogKey()
		sum := sha256.Sum256(logKey)
		sigsumOrigin := "sigsum.org/v1/tree/" + hex.EncodeToString(sum[:])
		logVkey = vkeyString(sigsumOrigin, tlog.SigTypeEd25519Note, logKey)
		for _, witness := range sigsumWitnesses {
			witnessVkeys = append(witnessVkeys, vkeyString(witness.name, tlog.SigTypeEd25519Cosign, witness.key))
		}

		_, submitterEd, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "submitter key generation failed", err))
		}
		submitterPrivate = submitterEd
	}
	submitterKey, err = metadata.KeyFromPublicKey(submitterPrivate.Public())
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "submitter key conversion failed", err))
	}

	// Repository metadata
	// ===================
	// The repository is built with the metadata API the same way the
	// basic_repository example does it, plus the transparency_log field in
	// root. There is one delegated targets role that holds the example's
	// one target file.
	roles := repository.New()
	keys := map[string]ed25519.PrivateKey{}

	// the target file the delegated role protects
	targetPath := "hello.txt"
	targetFile := filepath.Join(tmpDir, "hello.txt")
	err = os.WriteFile(targetFile, []byte("hello, transparency log\n"), 0644)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "writing the target file failed", err))
	}
	targetFileInfo, err := metadata.TargetFile().FromFile(targetFile, "sha256")
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "generating target file info failed", err))
	}

	delegateeName := "go-scripts"
	delegatee := metadata.Targets(helperExpireIn(7))
	delegatee.Signed.Targets[targetPath] = targetFileInfo
	roles.SetTargets(delegateeName, delegatee)

	roles.SetTargets("targets", metadata.Targets(helperExpireIn(365)))
	roles.SetSnapshot(metadata.Snapshot(helperExpireIn(7)))
	roles.SetTimestamp(metadata.Timestamp(helperExpireIn(1)))
	roles.SetRoot(metadata.Root(helperExpireIn(365)))

	// one Ed25519 key per role; the delegated role's key is authorized by
	// the delegating targets role, the others by root
	for _, name := range []string{"targets", "snapshot", "timestamp", "root", delegateeName} {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "key generation failed", err))
		}
		keys[name] = private
		key, err := metadata.KeyFromPublicKey(private.Public())
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "key conversion failed", err))
		}
		if name == delegateeName {
			continue
		}
		err = roles.Root().Signed.AddKey(key, name)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "adding key to root failed", err))
		}
	}

	// The transparency_log field: in the mem mode one rekor-v2 log, all
	// three witnesses with a threshold of 2, and the ECDSA submitter key;
	// in the live modes the real log's key and the witnesses the example
	// trusts.
	enabled := true
	witnessThreshold := int64(2)
	liveLog := metadata.Log{}
	switch *logMode {
	case "mem":
		liveLog = metadata.Log{
			Kind:             tlog.KindRekorV2,
			Vkeys:            []string{logVkey},
			WitnessThreshold: &witnessThreshold,
		}
		for i, name := range witnessNames {
			liveLog.Witnesses = append(liveLog.Witnesses, metadata.Witness{
				Name:  name,
				Vkeys: []string{witnessVkeys[i]},
			})
		}
	case "rekor":
		zero := int64(0)
		liveLog = metadata.Log{
			Kind:             tlog.KindRekorV2,
			Vkeys:            []string{logVkey},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: &zero,
		}
	case "sigsum":
		liveLog = metadata.Log{
			Kind:             tlog.KindSigsumV1,
			Vkeys:            []string{logVkey},
			Witnesses:        sigsumWitnessField(),
			WitnessThreshold: &witnessThreshold,
		}
	}
	roles.Root().Signed.TransparencyLog = &metadata.TransparencyLog{
		Enabled:    &enabled,
		Logs:       []metadata.Log{liveLog},
		Submitters: []*metadata.Key{submitterKey},
	}

	// Delegate to go-scripts
	delegateeKey, err := metadata.KeyFromPublicKey(keys[delegateeName].Public())
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "key conversion failed", err))
	}
	delegateeKeyID, err := delegateeKey.ID()
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "failed to get key ID", err))
	}
	roles.Targets("targets").Signed.Delegations = &metadata.Delegations{
		Keys: map[string]*metadata.Key{
			delegateeKeyID: delegateeKey,
		},
		Roles: []metadata.DelegatedRole{
			{
				Name:        delegateeName,
				KeyIDs:      []string{delegateeKeyID},
				Threshold:   1,
				Terminating: true,
				Paths:       []string{"*"},
			},
		},
	}

	// Sign and serialize the metadata
	// ===============================
	// The top-level targets and the delegated role are signed and written
	// first: the snapshot pins targets.json by sha256 hash, which is what
	// makes its proof unnecessary.
	sign := func(name string) {
		signer, err := signature.LoadSigner(keys[name], crypto.Hash(0))
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "loading a signer failed", err))
		}
		var err2 error
		switch name {
		case "targets":
			_, err2 = roles.Targets("targets").Sign(signer)
		case "snapshot":
			_, err2 = roles.Snapshot().Sign(signer)
		case "timestamp":
			_, err2 = roles.Timestamp().Sign(signer)
		case "root":
			_, err2 = roles.Root().Sign(signer)
		case delegateeName:
			_, err2 = roles.Targets(delegateeName).Sign(signer)
		}
		if err2 != nil {
			panic(fmt.Sprintln("tlog example:", "signing", name, "failed", err2))
		}
	}
	sign("targets")
	sign(delegateeName)
	targetsBytes, err := roles.Targets("targets").ToBytes(true)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "serializing targets failed", err))
	}
	delegateeBytes, err := roles.Targets(delegateeName).ToBytes(true)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "serializing the delegated role failed", err))
	}

	// The snapshot pins targets.json with its sha256 hash and lists
	// go-scripts.json without a hash, which is what makes the delegated
	// role's proof required (TAP "Logged metadata")
	targetsDigest := sha256.Sum256(targetsBytes)
	roles.Snapshot().Signed.Meta["targets.json"] = &metadata.MetaFiles{
		Version: 1,
		Length:  int64(len(targetsBytes)),
		Hashes:  metadata.Hashes{"sha256": targetsDigest[:]},
	}
	roles.Snapshot().Signed.Meta[delegateeName+".json"] = metadata.MetaFile(1)
	sign("snapshot")
	snapshotBytes, err := roles.Snapshot().ToBytes(true)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "serializing snapshot failed", err))
	}

	roles.Timestamp().Signed.Meta["snapshot.json"] = metadata.MetaFile(1)
	sign("timestamp")
	timestampBytes, err := roles.Timestamp().ToBytes(true)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "serializing timestamp failed", err))
	}

	sign("root")
	rootBytes, err := roles.Root().ToBytes(true)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "serializing root failed", err))
	}

	// The metadata files, written only after the proofs are published:
	// "<version>.<role>.json", except for timestamp
	metadataFiles := map[string][]byte{
		"1.root.json":       rootBytes,
		"timestamp.json":    timestampBytes,
		"1.snapshot.json":   snapshotBytes,
		"1.targets.json":    targetsBytes,
		"1.go-scripts.json": delegateeBytes,
	}

	// Check the delegated role names
	// ==============================
	// The TAP forbids delegated role names that begin with tlog/ or equal
	// a top-level role name while logging is enabled, because they would
	// collide with the published tlog/ paths (TAP "Repository
	// operations").
	for _, name := range []string{"targets", delegateeName} {
		if err := tlog.ValidateDelegations(roles.Targets(name)); err != nil {
			panic(fmt.Sprintln("tlog example:", "delegated role name check failed", err))
		}
	}

	// Log the metadata
	// ================
	// The snapshot is always logged. The delegated role is listed in the
	// snapshot without a sha256 hash, so it needs an entry of its own. The
	// submitter logs each file through the in-memory log and the repository
	// publishes everything LogFile returns under tlog/, before the metadata
	// that refers to the file (TAP "Repository operations").
	tlogConfig, err := tlog.NewConfig(&roles.Root().Signed)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "building the log configuration failed", err))
	}
	loggingStart := time.Now()
	var submitLog tlog.Log
	switch *logMode {
	case "mem":
		memoryLog, err := memlog.New(memlog.Options{
			Kind:             tlog.KindRekorV2,
			LogKeys:          []memlog.Key{{Vkey: logVkey, Signer: logPrivate}},
			Witnesses:        witnessKeys,
			WitnessThreshold: 2,
		})
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "creating the log failed", err))
		}
		submitLog = memoryLog
	case "rekor":
		live, err := rekorlog.New(rekorlog.Options{BaseURL: rekorBaseURL, Origin: rekorOrigin})
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "creating the log failed", err))
		}
		submitLog = live
	case "sigsum":
		live, err := sigsumlog.New(sigsumlog.Options{
			BaseURL:   sigsumBaseURL,
			LogKey:    sigsumLogKey(),
			Witnesses: sigsumWitnessList(),
		})
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "creating the log failed", err))
		}
		submitLog = live
	}
	submitter, err := tlog.NewSubmitter(tlogConfig, submitLog, submitterKey, submitterPrivate)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "creating the submitter failed", err))
	}
	loggedFiles := []struct {
		path string
		data []byte
	}{
		{path: delegateeName + ".json", data: delegateeBytes},
		{path: "snapshot.json", data: snapshotBytes},
	}
	for _, file := range loggedFiles {
		if *logMode != "mem" {
			fmt.Printf("Logging %s through the %s log\n", file.path, *logMode)
		}
		files, err := submitter.LogFile(context.Background(), file.path, 1, file.data)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "logging", file.path, "failed", err))
		}
		if *logMode != "mem" {
			fmt.Printf("The log sequenced %s in %s\n", file.path, time.Since(loggingStart).Round(time.Millisecond))
			loggingStart = time.Now()
		}
		for name, data := range files {
			if *logMode != "mem" {
				fmt.Println("Publishing", name)
			}
			fullPath := filepath.Join(repoDir, name)
			err = os.MkdirAll(filepath.Dir(fullPath), 0700)
			if err != nil {
				panic(fmt.Sprintln("tlog example:", "creating the tlog folder failed", err))
			}
			err = os.WriteFile(fullPath, data, 0644)
			if err != nil {
				panic(fmt.Sprintln("tlog example:", "writing", name, "failed", err))
			}
		}
	}

	// Publish the metadata
	// ====================
	// The proofs are already under tlog/, so the TAP's rule that a proof
	// MUST be available before the metadata that refers to the file holds.
	for name, data := range metadataFiles {
		err = os.WriteFile(filepath.Join(repoDir, name), data, 0644)
		if err != nil {
			panic(fmt.Sprintln("tlog example:", "writing metadata failed", err))
		}
	}

	// Run the updater against the repository directory
	// ================================================
	// A small fetcher serves the files from the directory, so the example
	// needs no network. Logging is on, so the updater verifies the proof
	// of the snapshot and of the delegated role, and fetches no proof for
	// the pinned targets.json.
	fetcher := &localFetcher{dir: repoDir}
	updaterConfig, err := config.New("https://tuf.example.com/metadata/", rootBytes)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "creating the updater config failed", err))
	}
	updaterConfig.Fetcher = fetcher
	updaterConfig.LocalMetadataDir = filepath.Join(cacheDir, "metadata")
	updaterConfig.LocalTargetsDir = filepath.Join(cacheDir, "targets")
	// the client rejects a cosignature timestamp in the future, which the
	// TAP lets it do
	updaterConfig.TransparencyRejectFutureCosignatures = true

	up, err := updater.New(updaterConfig)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "creating the updater failed", err))
	}
	err = up.Refresh()
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "refresh failed", err))
	}
	targetInfo, err := up.GetTargetInfo(targetPath)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "looking up the target failed", err))
	}

	fmt.Println("Refresh succeeded: the proof for snapshot.json verified")
	proofsFetched := 0
	for _, name := range fetcher.served {
		if strings.HasPrefix(name, "tlog/") && strings.HasSuffix(name, ".tlog-proof") {
			proofsFetched++
			fmt.Println("Fetched and verified proof", name)
		}
	}
	fmt.Printf("Found target %s (length %d) in role %s: its proof verified\n", targetPath, targetInfo.Length, delegateeName)
	if proofsFetched != 2 {
		panic(fmt.Sprintf("tlog example: expected 2 proof fetches, got %d", proofsFetched))
	}
	fmt.Println("No proof fetched for targets.json: the snapshot pins it by sha256")
	fmt.Println("Done! Repository files location:", repoDir)
}

// vkeyString builds a c2sp.org/signed-note verifier key string:
// "<name>+<key ID>+<base64(type byte || public key)>", with the key ID
// computed as the signed-note spec defines.
func vkeyString(name string, sigType byte, keyData []byte) string {
	keyID := tlog.ComputeKeyID(name, sigType, keyData)
	data := append([]byte{sigType}, keyData...)
	return fmt.Sprintf("%s+%08x+%s", name, keyID, base64.StdEncoding.EncodeToString(data))
}

// Live-log values: the rekor v2 production log's key is the PKIX_ED25519
// key for log2025-1.rekor.sigstore.dev from sigstore's trusted root, and
// the sigsum values are the barreleye test log's key and its three test
// witnesses from the sigsum services list. All were validated against
// captured tree heads when this example was written.
const (
	rekorBaseURL = "https://log2025-1.rekor.sigstore.dev"
	rekorOrigin  = "log2025-1.rekor.sigstore.dev"
	// The trusted root's PKIX_ED25519 SPKI for the log key; the raw key
	// is its last 32 bytes.
	rekorSPKI = "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244="

	sigsumBaseURL = "https://test.sigsum.org/barreleye"
)

// rekorLogKey decodes the trusted root's SPKI into the 32-byte log key.
func rekorLogKey() []byte {
	spki, err := base64.StdEncoding.DecodeString(rekorSPKI)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "decoding the rekor log key failed", err))
	}
	return spki[len(spki)-32:]
}

// sigsumLogKey decodes the barreleye log key.
func sigsumLogKey() []byte {
	key, err := hex.DecodeString("4644af2abd40f4895a003bca350f9d5912ab301a49c77f13e5b6d905c20a5fe6")
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "decoding the sigsum log key failed", err))
	}
	return key
}

// sigsumWitnesses are the barreleye test witnesses with their raw keys.
var sigsumWitnesses = []struct {
	name string
	key  []byte
}{
	{"poc.sigsum.org/nisse", mustHex("1c25f8a44c635457e2e391d1efbca7d4c2951a0aef06225a881e46b98962ac6c")},
	{"rgdd.se/poc-witness", mustHex("28c92a5a3a054d317c86fc2eeb6a7ab2054d6217100d0be67ded5b74323c5806")},
	{"witness1.smartit.nu/witness1", mustHex("f4855a0f46e8a3e23bb40faf260ee57ab8a18249fa402f2ca2d28a60e1a3130e")},
}

func mustHex(s string) []byte {
	key, err := hex.DecodeString(s)
	if err != nil {
		panic(fmt.Sprintln("tlog example:", "decoding a witness key failed", err))
	}
	return key
}

// sigsumWitnessField builds the witnesses of root's transparency_log field.
func sigsumWitnessField() []metadata.Witness {
	var out []metadata.Witness
	for _, witness := range sigsumWitnesses {
		out = append(out, metadata.Witness{
			Name:  witness.name,
			Vkeys: []string{vkeyString(witness.name, tlog.SigTypeEd25519Cosign, witness.key)},
		})
	}
	return out
}

// sigsumWitnessList builds the cosignature conversion list for the log.
func sigsumWitnessList() []sigsumlog.Witness {
	var out []sigsumlog.Witness
	for _, witness := range sigsumWitnesses {
		out = append(out, sigsumlog.Witness{Name: witness.name, Key: ed25519.PublicKey(witness.key)})
	}
	return out
}

// localFetcher serves metadata and proof files from a directory: the path
// of the requested URL selects the file under dir. A missing file is
// reported as an HTTP 404, which the updater treats as "no newer root
// metadata available" during loadRoot.
type localFetcher struct {
	dir    string
	served []string
}

func (f *localFetcher) DownloadFile(urlPath string, maxLength int64, _ time.Duration) ([]byte, error) {
	parsed, err := url.Parse(urlPath)
	if err != nil {
		return nil, err
	}
	name := strings.TrimPrefix(parsed.Path, "/metadata/")
	f.served = append(f.served, name)
	data, err := os.ReadFile(filepath.Join(f.dir, filepath.FromSlash(name)))
	if err != nil {
		return nil, &metadata.ErrDownloadHTTP{StatusCode: http.StatusNotFound, URL: urlPath}
	}
	if int64(len(data)) > maxLength {
		return nil, fmt.Errorf("%s is longer than the maximum of %d bytes", name, maxLength)
	}
	return data, nil
}

// helperExpireIn returns time offset by days
func helperExpireIn(days int) time.Time {
	return time.Now().AddDate(0, 0, days).UTC().Truncate(time.Second)
}
