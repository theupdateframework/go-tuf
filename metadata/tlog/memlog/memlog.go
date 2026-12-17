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

// Package memlog is a reference in-memory transparency log for tests and
// the example. It implements tlog.Log, holds an RFC 6962 tree, and
// produces checkpoints signed by its log keys and co-signed by its
// witnesses, so a proof from it passes real verification.
package memlog

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// Key is one log or witness key: the vkey text plus the private half.
type Key struct {
	Vkey   string // parsed with tlog.ParseVKey; the name must match its use
	Signer crypto.Signer
}

// Witness is one witness with its cosignature keys.
type Witness struct {
	Name string
	Keys []Key // cosignature types only (0x04, 0x06)
}

// Options configures a log.
type Options struct {
	Kind             string // one of the three kind names
	LogKeys          []Key
	Witnesses        []Witness
	WitnessThreshold int
	Now              func() time.Time // default time.Now; used for cosignature timestamps
}

// keyPair is a parsed key with its signer.
type keyPair struct {
	vkey   *tlog.VKey
	signer crypto.Signer
}

// witnessKeys is one witness with its parsed keys.
type witnessKeys struct {
	name string
	keys []keyPair
}

// Log implements tlog.Log over an in-memory RFC 6962 tree.
type Log struct {
	kind      tlog.Kind
	origin    string
	logKeys   []keyPair
	witnesses []witnessKeys
	threshold int
	tree      *tlog.Tree
	now       func() time.Time
}

// New builds a log. It enforces the same shape rules the TAP puts on the
// configuration: all log vkeys share the name, which is the origin (for
// sigsum-v1 the origin is derived as the kind's rule requires and the
// vkey name must match it); witness vkeys carry the witness name and are
// of cosignature types only; and the witness threshold satisfies the TAP
// rule.
func New(opts Options) (*Log, error) {
	kind, ok := tlog.KindByName(opts.Kind)
	if !ok {
		return nil, fmt.Errorf("memlog: unknown log kind %q", opts.Kind)
	}
	if len(opts.LogKeys) == 0 {
		return nil, errors.New("memlog: no log keys")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	log := &Log{kind: kind, threshold: opts.WitnessThreshold, tree: tlog.NewTree(), now: now}

	var origin string
	for i, key := range opts.LogKeys {
		vk, err := tlog.ParseVKey(key.Vkey)
		if err != nil {
			return nil, fmt.Errorf("memlog: log key %d: %w", i, err)
		}
		if !tlog.CheckKeyMaterial(vk) {
			return nil, fmt.Errorf("memlog: log key %d: key ID, key length or name does not match its signature type", i)
		}
		if i == 0 {
			origin = vk.Name
		} else if vk.Name != origin {
			return nil, fmt.Errorf("memlog: log key %d has name %q, expected the origin %q", i, vk.Name, origin)
		}
		if err := matchSigner(vk, key.Signer); err != nil {
			return nil, fmt.Errorf("memlog: log key %d: %w", i, err)
		}
		log.logKeys = append(log.logKeys, keyPair{vkey: vk, signer: key.Signer})
	}
	log.origin = origin
	// For sigsum-v1 the origin is derived from the key; the kind's origin
	// rule is the check.
	if err := kind.CheckOrigin(vkeysOf(log.logKeys)); err != nil {
		return nil, fmt.Errorf("memlog: %w", err)
	}

	n := len(opts.Witnesses)
	if log.threshold < 0 || (log.threshold != 0 && (log.threshold <= n/2 || log.threshold > n)) {
		return nil, fmt.Errorf("memlog: witness threshold %d breaks the TAP rule for %d witnesses", log.threshold, n)
	}
	for i, w := range opts.Witnesses {
		if w.Name == "" || len(w.Keys) == 0 {
			return nil, fmt.Errorf("memlog: witness %d has no name or no keys", i)
		}
		parsed := witnessKeys{name: w.Name}
		for j, key := range w.Keys {
			vk, err := tlog.ParseVKey(key.Vkey)
			if err != nil {
				return nil, fmt.Errorf("memlog: witness %q key %d: %w", w.Name, j, err)
			}
			if vk.Name != w.Name {
				return nil, fmt.Errorf("memlog: witness %q key %d has name %q", w.Name, j, vk.Name)
			}
			if vk.Type != tlog.SigTypeEd25519Cosign && vk.Type != tlog.SigTypeMLDSA44Cosign {
				return nil, fmt.Errorf("memlog: witness %q key %d is not a cosignature key", w.Name, j)
			}
			if !tlog.CheckKeyMaterial(vk) {
				return nil, fmt.Errorf("memlog: witness %q key %d: key ID, key length or name does not match its signature type", w.Name, j)
			}
			if err := matchSigner(vk, key.Signer); err != nil {
				return nil, fmt.Errorf("memlog: witness %q key %d: %w", w.Name, j, err)
			}
			parsed.keys = append(parsed.keys, keyPair{vkey: vk, signer: key.Signer})
		}
		log.witnesses = append(log.witnesses, parsed)
	}
	return log, nil
}

// Kind returns the log's kind.
func (l *Log) Kind() string { return l.kind.Name() }

// Origin returns the log's origin.
func (l *Log) Origin() string { return l.origin }

// Size returns the current tree size.
func (l *Log) Size() uint64 { return l.tree.Size() }

// vkeysOf extracts the parsed vkeys.
func vkeysOf(keys []keyPair) []*tlog.VKey {
	out := make([]*tlog.VKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.vkey)
	}
	return out
}

// matchSigner checks that the signer's public half is the vkey's key data.
func matchSigner(vk *tlog.VKey, signer crypto.Signer) error {
	pub := signer.Public()
	switch vk.Type {
	case tlog.SigTypeEd25519Note, tlog.SigTypeEd25519Cosign:
		pk, ok := pub.(ed25519.PublicKey)
		if !ok || string(pk) != string(vk.KeyData) {
			return errors.New("the signer's public key does not match the vkey")
		}
	case tlog.SigTypeMLDSA44Cosign:
		pk, ok := pub.(*mldsa.PublicKey)
		if !ok || string(pk.Bytes()) != string(vk.KeyData) {
			return errors.New("the signer's public key does not match the vkey")
		}
	default:
		return fmt.Errorf("unsupported signature type %#02x", vk.Type)
	}
	return nil
}

// Submit appends the entry's leaf hash, builds the checkpoint note, signs
// it with each log key (0x01 over the note text, 0x04 and 0x06 as
// cosignatures with the current timestamp), has every witness co-sign, and
// returns the tlog-proof file. When entry.SubmitterKey is set, the leaf
// hash is recomputed through the kind's verify path and a mismatch rejects
// the entry, which catches submitter-side bugs in tests.
func (l *Log) Submit(_ context.Context, entry *tlog.Entry) ([]byte, error) {
	if entry.Kind != l.kind.Name() {
		return nil, fmt.Errorf("memlog: entry kind %q does not match the log kind %q", entry.Kind, l.kind.Name())
	}
	if len(entry.LeafHash) != 32 {
		return nil, fmt.Errorf("memlog: entry leaf hash is %d bytes, expected 32", len(entry.LeafHash))
	}
	if entry.SubmitterKey != nil {
		sk, err := tlog.NewSubmitterKey(entry.SubmitterKey)
		if err != nil {
			return nil, fmt.Errorf("memlog: entry submitter key: %w", err)
		}
		recomputed, err := l.kind.VerifyLeaf(entry.Statement, entry.Extra, []*tlog.SubmitterKey{sk})
		if err != nil {
			return nil, fmt.Errorf("memlog: entry does not verify under its submitter key: %w", err)
		}
		if string(recomputed) != string(entry.LeafHash) {
			return nil, errors.New("memlog: entry leaf hash does not match the one its submitter key produces")
		}
	}
	index := l.tree.Append(entry.LeafHash)
	size := l.tree.Size()
	rootHash := l.tree.RootHash()
	text := tlog.BuildCheckpointText(l.origin, size, rootHash)

	var sigs []tlog.NoteSig
	ts := uint64(l.now().Unix())
	for i, key := range l.logKeys {
		sig, err := signForCheckpoint(key, l.origin, size, rootHash, ts)
		if err != nil {
			return nil, fmt.Errorf("memlog: signing with log key %d: %w", i, err)
		}
		sigs = append(sigs, sig)
	}
	for _, w := range l.witnesses {
		for ki, key := range w.keys {
			sig, err := signForCheckpoint(key, l.origin, size, rootHash, ts)
			if err != nil {
				return nil, fmt.Errorf("memlog: signing with witness %q key %d: %w", w.name, ki, err)
			}
			sigs = append(sigs, sig)
		}
	}
	note := tlog.BuildSignedNote(text, sigs)
	return tlog.BuildProof(entry.Extra, index, l.tree.InclusionProof(index), note), nil
}

// signForCheckpoint produces the signature line of one log or witness key
// for the checkpoint. Type 0x01 signs the note text; types 0x04 and 0x06
// produce a timestamped cosignature whose body carries the timestamp.
func signForCheckpoint(key keyPair, origin string, size uint64, rootHash []byte, ts uint64) (tlog.NoteSig, error) {
	switch key.vkey.Type {
	case tlog.SigTypeEd25519Note:
		sig, err := key.signer.Sign(nil, []byte(tlog.BuildCheckpointText(origin, size, rootHash)), crypto.Hash(0))
		if err != nil {
			return tlog.NoteSig{}, err
		}
		return tlog.NoteSig{Name: key.vkey.Name, KeyID: key.vkey.KeyID, Body: sig}, nil
	case tlog.SigTypeEd25519Cosign:
		msg, err := tlog.Ed25519CosignatureMessage(origin, size, rootHash, nil, ts)
		if err != nil {
			return tlog.NoteSig{}, err
		}
		sig, err := key.signer.Sign(nil, msg, crypto.Hash(0))
		if err != nil {
			return tlog.NoteSig{}, err
		}
		return tlog.NoteSig{Name: key.vkey.Name, KeyID: key.vkey.KeyID, Body: withTimestamp(ts, sig)}, nil
	default:
		msg, err := tlog.MLDSA44CosignatureMessage(key.vkey.Name, ts, origin, 0, size, rootHash)
		if err != nil {
			return tlog.NoteSig{}, err
		}
		sig, err := key.signer.Sign(nil, msg, nil)
		if err != nil {
			return tlog.NoteSig{}, err
		}
		return tlog.NoteSig{Name: key.vkey.Name, KeyID: key.vkey.KeyID, Body: withTimestamp(ts, sig)}, nil
	}
}

// withTimestamp prefixes a signature with its 8-byte big-endian timestamp.
func withTimestamp(ts uint64, sig []byte) []byte {
	body := make([]byte, 8, 8+len(sig))
	binary.BigEndian.PutUint64(body, ts)
	return append(body, sig...)
}
