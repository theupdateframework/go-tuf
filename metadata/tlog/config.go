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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// ErrInvalidField is wrapped into every error that reports the
// transparency_log field of a root as invalid.
var ErrInvalidField = errors.New("tlog: transparency_log field is invalid")

// Submitter keytypes and schemes, per log kind.
const (
	// keytypes
	SubmitterKeyTypeECDSA    = "ecdsa"
	SubmitterKeyTypeEd25519  = "ed25519"
	SubmitterTypeIdleafMLDSA = "idleaf-ml-dsa"
	// schemes
	SubmitterSchemeECDSAP256     = "ecdsa-sha2-nistp256"
	SubmitterSchemeECDSAP384     = "ecdsa-sha2-nistp384"
	SubmitterSchemeECDSAP521     = "ecdsa-sha2-nistp521"
	SubmitterSchemeEd25519       = "ed25519"
	SubmitterSchemeIdleafMLDSA44 = "idleaf-draft-ml-dsa-44"
)

// Config is a validated transparency_log configuration with the key sets
// the verifier needs.
type Config struct {
	enabled    bool
	logs       []*logConfig
	submitters []*SubmitterKey
}

// logConfig is one listed log with its parsed and supported keys.
type logConfig struct {
	kind      Kind // nil for a kind this client does not support
	origin    string
	vkeys     []*VKey // all listed log keys, in listed order
	supported []*VKey // the log keys this client can verify with
	witnesses []*witnessConfig
	threshold int64
}

// witnessConfig is one listed witness with its parsed and supported keys.
type witnessConfig struct {
	name      string
	vkeys     []*VKey // all listed witness keys, in listed order
	supported []*VKey // the witness keys this client can verify with
}

// SubmitterKey is a supported submitter key with its parsed material.
type SubmitterKey struct {
	Key    *metadata.Key
	scheme string // one of the SubmitterScheme constants

	ed25519Pub ed25519.PublicKey // set for SubmitterSchemeEd25519
	ecdsaPub   *ecdsa.PublicKey  // set for the ECDSA schemes
	ecdsaSPKI  []byte            // DER SPKI, unchanged from the key's PEM
	mldsaPub   *mldsa.PublicKey  // set for SubmitterSchemeIdleafMLDSA44
	owner      []byte            // the 1312-byte encoded ML-DSA-44 key
}

// Scheme returns the submitter scheme of the key.
func (k *SubmitterKey) Scheme() string { return k.scheme }

// NewConfig validates the transparency_log field of root and precomputes
// the supported key sets. A root with no field yields a disabled Config and
// no error. A field that is invalid, including one that does not decode,
// yields ErrInvalidField wrapped with the reason, which names the first
// broken rule of the TAP's Validity section.
func NewConfig(root *metadata.RootType) (*Config, error) {
	cfg := &Config{}
	if root == nil || root.TransparencyLog == nil {
		return cfg, nil
	}
	field := root.TransparencyLog
	// Rule 1: the field member did not decode.
	if err := field.ParseErr(); err != nil {
		return nil, fmt.Errorf("%w: rule 1: field does not decode: %v", ErrInvalidField, err)
	}
	// Rule 2: enabled is missing.
	if field.Enabled == nil {
		return nil, fmt.Errorf("%w: rule 2: enabled is missing", ErrInvalidField)
	}
	if !*field.Enabled {
		// Logging is off; the other members are ignored.
		return cfg, nil
	}
	cfg.enabled = true

	// Rule 3: logs or submitters missing or empty.
	if len(field.Logs) == 0 || len(field.Submitters) == 0 {
		return nil, fmt.Errorf("%w: rule 3: logs and submitters must be present and non-empty when enabled", ErrInvalidField)
	}
	// Rule 4: a defined member, other than monitoring_url, is missing; a
	// log or witness with no keys counts here too. A kind member that is
	// present but empty is not missing: it is a valid field whose kind is
	// then unsupported (rule 4 only rejects a missing member).
	for i := range field.Logs {
		log := &field.Logs[i]
		if !log.KindDefined() {
			return nil, fmt.Errorf("%w: rule 4: log %d is missing kind", ErrInvalidField, i)
		}
		if log.Vkeys == nil {
			return nil, fmt.Errorf("%w: rule 4: log %d is missing vkeys", ErrInvalidField, i)
		}
		if len(log.Vkeys) == 0 {
			return nil, fmt.Errorf("%w: rule 4: log %d has no vkeys", ErrInvalidField, i)
		}
		if log.Witnesses == nil {
			return nil, fmt.Errorf("%w: rule 4: log %d is missing witnesses", ErrInvalidField, i)
		}
		if log.WitnessThreshold == nil {
			return nil, fmt.Errorf("%w: rule 4: log %d is missing witness_threshold", ErrInvalidField, i)
		}
		for j := range log.Witnesses {
			w := &log.Witnesses[j]
			if w.Name == "" {
				return nil, fmt.Errorf("%w: rule 4: witness %d of log %d is missing name", ErrInvalidField, j, i)
			}
			if w.Vkeys == nil {
				return nil, fmt.Errorf("%w: rule 4: witness %d of log %d is missing vkeys", ErrInvalidField, j, i)
			}
			if len(w.Vkeys) == 0 {
				return nil, fmt.Errorf("%w: rule 4: witness %d of log %d has no vkeys", ErrInvalidField, j, i)
			}
		}
	}
	// Rule 5: every vkey in the field parses.
	logVKeys := make([][]*VKey, len(field.Logs))
	witnessVKeys := make([][][]*VKey, len(field.Logs))
	for i := range field.Logs {
		log := &field.Logs[i]
		logVKeys[i] = make([]*VKey, len(log.Vkeys))
		for j, s := range log.Vkeys {
			vk, err := ParseVKey(s)
			if err != nil {
				return nil, fmt.Errorf("%w: rule 5: vkey of log %d: %v", ErrInvalidField, i, err)
			}
			logVKeys[i][j] = vk
		}
		witnessVKeys[i] = make([][]*VKey, len(log.Witnesses))
		for j := range log.Witnesses {
			w := &log.Witnesses[j]
			parsed := make([]*VKey, len(w.Vkeys))
			for k, s := range w.Vkeys {
				vk, err := ParseVKey(s)
				if err != nil {
					return nil, fmt.Errorf("%w: rule 5: vkey of witness %q of log %d: %v", ErrInvalidField, w.Name, i, err)
				}
				parsed[k] = vk
			}
			witnessVKeys[i][j] = mergeVKeys(parsed)
		}
	}
	// Rule 6: a log's vkeys all share one name, the origin.
	origins := make([]string, len(field.Logs))
	for i := range field.Logs {
		origin := logVKeys[i][0].Name
		for _, vk := range logVKeys[i] {
			if vk.Name != origin {
				return nil, fmt.Errorf("%w: rule 6: vkeys of log %d do not all share one name", ErrInvalidField, i)
			}
		}
		origins[i] = origin
	}
	// Rule 7: a witness's vkeys all carry the witness's name.
	for i := range field.Logs {
		for j := range field.Logs[i].Witnesses {
			w := &field.Logs[i].Witnesses[j]
			for _, vk := range witnessVKeys[i][j] {
				if vk.Name != w.Name {
					return nil, fmt.Errorf("%w: rule 7: vkeys of witness %q of log %d do not all carry its name", ErrInvalidField, w.Name, i)
				}
			}
		}
	}
	// Rule 8: a witness has a vkey of the type reserved for logs.
	for i := range field.Logs {
		for j := range field.Logs[i].Witnesses {
			for _, vk := range witnessVKeys[i][j] {
				if vk.Type == SigTypeEd25519Note {
					return nil, fmt.Errorf("%w: rule 8: witness %q of log %d has a vkey of the log-only type 0x01", ErrInvalidField, field.Logs[i].Witnesses[j].Name, i)
				}
			}
		}
	}
	// Rule 9: two vkeys in the field share a name and key ID with
	// different key data.
	seen := make(map[string][]byte)
	for i := range field.Logs {
		for _, vk := range logVKeys[i] {
			if err := checkVKeyDuplicate(seen, vk, fmt.Sprintf("log %d", i)); err != nil {
				return nil, fmt.Errorf("%w: rule 9: %v", ErrInvalidField, err)
			}
		}
		for j := range field.Logs[i].Witnesses {
			for _, vk := range witnessVKeys[i][j] {
				if err := checkVKeyDuplicate(seen, vk, fmt.Sprintf("witness %q of log %d", field.Logs[i].Witnesses[j].Name, i)); err != nil {
					return nil, fmt.Errorf("%w: rule 9: %v", ErrInvalidField, err)
				}
			}
		}
	}
	// Rule 10: two logs share an origin.
	for i := 0; i < len(origins); i++ {
		for j := i + 1; j < len(origins); j++ {
			if origins[i] == origins[j] {
				return nil, fmt.Errorf("%w: rule 10: logs %d and %d share the origin %q", ErrInvalidField, i, j, origins[i])
			}
		}
	}
	// Rule 11: two witnesses of one log share a name or share key data
	// (compared after the type byte).
	for i := range field.Logs {
		names := make(map[string]bool)
		keyData := make(map[string]bool)
		for j := range field.Logs[i].Witnesses {
			w := &field.Logs[i].Witnesses[j]
			if names[w.Name] {
				return nil, fmt.Errorf("%w: rule 11: log %d has two witnesses named %q", ErrInvalidField, i, w.Name)
			}
			names[w.Name] = true
			for _, vk := range witnessVKeys[i][j] {
				key := string(vk.KeyData)
				if keyData[key] {
					return nil, fmt.Errorf("%w: rule 11: log %d has two witnesses with the same public key", ErrInvalidField, i)
				}
				keyData[key] = true
			}
		}
	}
	// Rule 12: the threshold is 0, or in (n/2, n].
	for i := range field.Logs {
		t := *field.Logs[i].WitnessThreshold
		n := int64(len(field.Logs[i].Witnesses))
		if t < 0 || (t != 0 && (t <= n/2 || t > n)) {
			return nil, fmt.Errorf("%w: rule 12: witness_threshold %d of log %d breaks the rule for %d witnesses", ErrInvalidField, t, i, n)
		}
	}
	// Rule 13: the same key data (after the type byte) is used as both a
	// log key and a witness key anywhere in the field.
	logKeyData := make(map[string]bool)
	for i := range field.Logs {
		for _, vk := range logVKeys[i] {
			logKeyData[string(vk.KeyData)] = true
		}
	}
	for i := range field.Logs {
		for j := range field.Logs[i].Witnesses {
			for _, vk := range witnessVKeys[i][j] {
				if logKeyData[string(vk.KeyData)] {
					return nil, fmt.Errorf("%w: rule 13: a public key of log %d is also a witness key", ErrInvalidField, i)
				}
			}
		}
	}

	// The field is valid. Build the per-log configurations and the
	// supported key sets.
	for i := range field.Logs {
		log := &field.Logs[i]
		lc := &logConfig{
			origin:    origins[i],
			vkeys:     logVKeys[i],
			threshold: *log.WitnessThreshold,
		}
		lc.kind, _ = KindByName(log.Kind)
		lc.supported = supportedLogKeys(lc.kind, lc.vkeys)
		for j := range log.Witnesses {
			wc := &witnessConfig{name: log.Witnesses[j].Name, vkeys: witnessVKeys[i][j]}
			wc.supported = supportedWitnessKeys(wc.vkeys)
			lc.witnesses = append(lc.witnesses, wc)
		}
		cfg.logs = append(cfg.logs, lc)
	}
	for _, key := range field.Submitters {
		sk, err := NewSubmitterKey(key)
		if err != nil {
			// A key that does not decode under its keytype and scheme is
			// unsupported, not invalid (TAP "Unsupported keys").
			continue
		}
		if submitterOverlaps(cfg.logs, root, sk) {
			continue
		}
		cfg.submitters = append(cfg.submitters, sk)
	}
	return cfg, nil
}

// mergeVKeys merges vkeys with the same name, key ID and key data, which a
// field may list more than once.
func mergeVKeys(vkeys []*VKey) []*VKey {
	merged := make([]*VKey, 0, len(vkeys))
	seen := make(map[string]bool)
	for _, vk := range vkeys {
		key := fmt.Sprintf("%s/%08x/%x", vk.Name, vk.KeyID, vk.KeyData)
		if seen[key] {
			continue
		}
		seen[key] = true
		merged = append(merged, vk)
	}
	return merged
}

func checkVKeyDuplicate(seen map[string][]byte, vk *VKey, where string) error {
	id := fmt.Sprintf("%s/%08x", vk.Name, vk.KeyID)
	// rule 9 speaks of key data only: the key ID already pins the type, so
	// two keys that share a name, key ID and data are the same key even if
	// the type bytes differ
	if prev, ok := seen[id]; ok {
		if !bytes.Equal(prev, vk.KeyData) {
			return fmt.Errorf("vkeys of %s and another key share the name %q and key ID %08x with different key data", where, vk.Name, vk.KeyID)
		}
		return nil
	}
	seen[id] = bytes.Clone(vk.KeyData)
	return nil
}

// supportedLogKeys filters the log keys a client can verify with: the type
// must be allowed for the kind, the key ID must be the one the signature
// type defines, the key length must match the type, and an ML-DSA-44 key
// name must fit the one-byte length prefix of the cosignature message.
func supportedLogKeys(kind Kind, vkeys []*VKey) []*VKey {
	var supported []*VKey
	for _, vk := range vkeys {
		if kind != nil && !kind.AllowedLogTypes()[vk.Type] {
			continue
		}
		if !CheckKeyMaterial(vk) {
			continue
		}
		supported = append(supported, vk)
	}
	return supported
}

// supportedWitnessKeys filters the witness keys a client can verify with:
// cosignature types only, with the same key ID, length and name rules.
func supportedWitnessKeys(vkeys []*VKey) []*VKey {
	var supported []*VKey
	for _, vk := range vkeys {
		if vk.Type != SigTypeEd25519Cosign && vk.Type != SigTypeMLDSA44Cosign {
			continue
		}
		if !CheckKeyMaterial(vk) {
			continue
		}
		supported = append(supported, vk)
	}
	return supported
}

// submitterOverlaps reports whether the submitter key's raw public key
// bytes match a log key, a witness key, or a key in root's keys (TAP
// "Unsupported keys"). Only keys the client can decode take part: it
// cannot compare the raw bytes of a key of a type it does not support.
func submitterOverlaps(logs []*logConfig, root *metadata.RootType, sk *SubmitterKey) bool {
	algo, raw := rawSubmitterBytes(sk)
	if algo == "" {
		return false
	}
	for _, lc := range logs {
		for _, vk := range lc.vkeys {
			if a, r := rawVKeyBytes(vk); a == algo && string(r) == string(raw) {
				return true
			}
		}
		for _, w := range lc.witnesses {
			for _, vk := range w.vkeys {
				if a, r := rawVKeyBytes(vk); a == algo && string(r) == string(raw) {
					return true
				}
			}
		}
	}
	for _, key := range root.Keys {
		if a, r := rawMetadataKeyBytes(key); a == algo && string(r) == string(raw) {
			return true
		}
	}
	return false
}

// rawVKeyBytes returns the raw public key bytes of a vkey: the 32-byte key
// for the Ed25519 types, the 1312-byte encoded key for ML-DSA-44, and
// nothing for a type the client cannot decode.
func rawVKeyBytes(vk *VKey) (string, []byte) {
	switch vk.Type {
	case SigTypeEd25519Note, SigTypeEd25519Cosign:
		return "ed25519", vk.KeyData
	case SigTypeMLDSA44Cosign:
		return "mldsa44", vk.KeyData
	}
	return "", nil
}

// rawSubmitterBytes returns the raw public key bytes of a supported
// submitter key: the 32-byte key for Ed25519, the curve name and
// uncompressed point for ECDSA, and the 1312-byte encoded key for
// ML-DSA-44.
func rawSubmitterBytes(sk *SubmitterKey) (string, []byte) {
	switch {
	case sk.ed25519Pub != nil:
		return "ed25519", []byte(sk.ed25519Pub)
	case sk.ecdsaPub != nil:
		ech, err := sk.ecdsaPub.ECDH()
		if err != nil {
			return "", nil
		}
		return "ecdsa-" + sk.ecdsaPub.Curve.Params().Name, ech.Bytes()
	case sk.mldsaPub != nil:
		return "mldsa44", sk.owner
	}
	return "", nil
}

// rawMetadataKeyBytes returns the raw public key bytes of a root key, when
// its keytype is one the client decodes for this comparison.
func rawMetadataKeyBytes(key *metadata.Key) (string, []byte) {
	switch key.Type {
	case metadata.KeyTypeEd25519:
		pub, err := hex.DecodeString(key.Value.PublicKey)
		if err != nil || len(pub) != ed25519KeySize {
			return "", nil
		}
		return "ed25519", pub
	case metadata.KeyTypeECDSA_SHA2_P256, metadata.KeyTypeECDSA_SHA2_P256_COMPAT:
		pub, _, err := parseSPKI(key.Value.PublicKey)
		if err != nil {
			return "", nil
		}
		if ek, ok := pub.(*ecdsa.PublicKey); ok {
			ech, err := ek.ECDH()
			if err != nil {
				return "", nil
			}
			return "ecdsa-" + ek.Curve.Params().Name, ech.Bytes()
		}
		return "", nil
	case metadata.KeyTypeMLDSA:
		pub, _, err := parseSPKI(key.Value.PublicKey)
		if err != nil {
			return "", nil
		}
		if mk, ok := pub.(*mldsa.PublicKey); ok {
			if mk.Parameters() == mldsa.MLDSA44() {
				return "mldsa44", mk.Bytes()
			}
			// Other parameter sets cannot match a supported submitter
			// key, which is always ML-DSA-44.
			return "mldsa-other", mk.Bytes()
		}
		return "", nil
	}
	return "", nil
}

// NewSubmitterKey parses a submitter key under its own keytype and scheme.
// It errors for a keytype or scheme no kind lists for submitter keys, or
// for key material that does not match them, which makes the key
// unsupported rather than the field invalid.
func NewSubmitterKey(key *metadata.Key) (*SubmitterKey, error) {
	if key == nil {
		return nil, fmt.Errorf("submitter key is missing")
	}
	sk := &SubmitterKey{Key: key}
	switch key.Type {
	case SubmitterKeyTypeEd25519:
		if key.Scheme != SubmitterSchemeEd25519 {
			return nil, fmt.Errorf("ed25519 submitter key has scheme %q", key.Scheme)
		}
		pub, err := hex.DecodeString(key.Value.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("ed25519 submitter key is not hex: %w", err)
		}
		if len(pub) != ed25519KeySize {
			return nil, fmt.Errorf("ed25519 submitter key has %d bytes, expected %d", len(pub), ed25519KeySize)
		}
		sk.scheme = SubmitterSchemeEd25519
		sk.ed25519Pub = ed25519.PublicKey(pub)
		return sk, nil
	case SubmitterKeyTypeECDSA:
		pub, der, err := parseSPKI(key.Value.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("ecdsa submitter key: %w", err)
		}
		ecdsaKey, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("ecdsa submitter key is not an ECDSA SPKI")
		}
		// A compressed point or a non-canonical SPKI re-marshals
		// differently, which makes the key unsupported.
		remarshalled, err := x509.MarshalPKIXPublicKey(ecdsaKey)
		if err != nil || string(remarshalled) != string(der) {
			return nil, fmt.Errorf("ecdsa submitter key SPKI is not canonical")
		}
		scheme, curveOK := ecdsaSchemeForCurve(ecdsaKey.Curve)
		if !curveOK {
			return nil, fmt.Errorf("ecdsa submitter key is on an unsupported curve")
		}
		if key.Scheme != scheme {
			return nil, fmt.Errorf("ecdsa submitter key on %s has scheme %q", ecdsaKey.Curve.Params().Name, key.Scheme)
		}
		sk.scheme = key.Scheme
		sk.ecdsaPub = ecdsaKey
		sk.ecdsaSPKI = der
		return sk, nil
	case SubmitterTypeIdleafMLDSA:
		if key.Scheme != SubmitterSchemeIdleafMLDSA44 {
			return nil, fmt.Errorf("idleaf-ml-dsa submitter key has scheme %q", key.Scheme)
		}
		pub, _, err := parseSPKI(key.Value.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("idleaf-ml-dsa submitter key: %w", err)
		}
		mldsaKey, ok := pub.(*mldsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("idleaf-ml-dsa submitter key is not an ML-DSA SPKI")
		}
		if mldsaKey.Parameters() != mldsa.MLDSA44() {
			return nil, fmt.Errorf("idleaf-ml-dsa submitter key is not ML-DSA-44")
		}
		owner := mldsaKey.Bytes()
		if len(owner) != mldsa44KeySize {
			return nil, fmt.Errorf("idleaf-ml-dsa submitter key has %d owner bytes, expected %d", len(owner), mldsa44KeySize)
		}
		sk.scheme = SubmitterSchemeIdleafMLDSA44
		sk.mldsaPub = mldsaKey
		sk.owner = owner
		return sk, nil
	default:
		return nil, fmt.Errorf("unsupported submitter keytype %q", key.Type)
	}
}

// ecdsaSchemeForCurve maps an elliptic curve to its TUF scheme name.
func ecdsaSchemeForCurve(curve elliptic.Curve) (string, bool) {
	switch curve {
	case elliptic.P256():
		return SubmitterSchemeECDSAP256, true
	case elliptic.P384():
		return SubmitterSchemeECDSAP384, true
	case elliptic.P521():
		return SubmitterSchemeECDSAP521, true
	}
	return "", false
}

// parseSPKI decodes a PEM public key to its DER SPKI bytes and the parsed
// key.
func parseSPKI(pemText string) (crypto.PublicKey, []byte, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, nil, fmt.Errorf("no PUBLIC KEY PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return pub, block.Bytes, nil
}

// Enabled reports whether logging is on.
func (c *Config) Enabled() bool { return c.enabled }

// Submitters returns the supported submitter keys, in listed order.
func (c *Config) Submitters() []SubmitterKey {
	out := make([]SubmitterKey, 0, len(c.submitters))
	for _, sk := range c.submitters {
		out = append(out, *sk)
	}
	return out
}
