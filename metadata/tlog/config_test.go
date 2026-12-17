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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// tKey pairs a verifier key with the signer that owns it.
type tKey struct {
	name    string
	sigType byte
	pub     []byte
	signer  crypto.Signer
}

func (k tKey) vkeyText() string { return vkeyString(k.name, k.sigType, k.pub) }

func (k tKey) id() uint32 { return ComputeKeyID(k.name, k.sigType, k.pub) }

// vkeyTextWithID builds a vkey text that states id instead of the key's own
// key ID, to build rule violations.
func vkeyTextWithID(name string, id uint32, sigType byte, keyData []byte) string {
	return fmt.Sprintf("%s+%08x+%s", name, id,
		base64.StdEncoding.EncodeToString(append([]byte{sigType}, keyData...)))
}

func newEd25519TKey(t *testing.T, name string, sigType byte) tKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return tKey{name: name, sigType: sigType, pub: pub, signer: priv}
}

func newMLDSA44TKey(t *testing.T, name string) tKey {
	t.Helper()
	pub, priv := newMLDSA44Key(t)
	return tKey{name: name, sigType: SigTypeMLDSA44Cosign, pub: pub.Bytes(), signer: priv}
}

// newECDSASubmitter returns a rekor-v2 submitter key of the given curve.
func newECDSASubmitter(t *testing.T, curve elliptic.Curve, scheme string) (*metadata.Key, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	return &metadata.Key{
		Type:   SubmitterKeyTypeECDSA,
		Scheme: scheme,
		Value:  metadata.KeyVal{PublicKey: pemSPKI(t, key.Public())},
	}, key
}

func newEd25519Submitter(t *testing.T) (*metadata.Key, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return &metadata.Key{
		Type:   SubmitterKeyTypeEd25519,
		Scheme: SubmitterSchemeEd25519,
		Value:  metadata.KeyVal{PublicKey: hex.EncodeToString(pub)},
	}, priv
}

func newMLDSASubmitter(t *testing.T) (*metadata.Key, *mldsa.PrivateKey) {
	t.Helper()
	_, priv := newMLDSA44Key(t)
	return &metadata.Key{
		Type:   SubmitterTypeIdleafMLDSA,
		Scheme: SubmitterSchemeIdleafMLDSA44,
		Value:  metadata.KeyVal{PublicKey: pemSPKI(t, priv.Public())},
	}, priv
}

// pemSPKI returns the PEM SPKI encoding metadata keys use.
func pemSPKI(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// testField holds the keys of one valid rekor-v2 configuration, so verify,
// client and memlog tests can sign checkpoints the configuration accepts.
type testField struct {
	origin string

	logKey  tKey // type 0x01, name = origin
	witness tKey // type 0x04, name = witness name

	submitter    *metadata.Key // ecdsa P-384
	submitterKey *ecdsa.PrivateKey

	root *metadata.RootType
}

const witnessName = "witness.example.org"

// newRekorTestField returns a valid field with one rekor-v2 log (one 0x01
// log key), one Ed25519 witness with threshold 1, and one P-384 submitter.
func newRekorTestField(t *testing.T) *testField {
	t.Helper()
	origin := "log2025-1.rekor.sigstore.dev"
	f := &testField{origin: origin}
	f.logKey = newEd25519TKey(t, origin, SigTypeEd25519Note)
	f.witness = newEd25519TKey(t, witnessName, SigTypeEd25519Cosign)
	f.submitter, f.submitterKey = newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
	field := f.newField()
	f.root = newRoot(field, []*metadata.Key{f.submitter})
	return f
}

// newField returns the TransparencyLog for the test keys.
func (f *testField) newField() *metadata.TransparencyLog {
	return &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             KindRekorV2,
			Vkeys:            []string{f.logKey.vkeyText()},
			Witnesses:        []metadata.Witness{{Name: f.witness.name, Vkeys: []string{f.witness.vkeyText()}}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{f.submitter},
	}
}

func newRoot(field *metadata.TransparencyLog, submitters []*metadata.Key) *metadata.RootType {
	return &metadata.RootType{
		Type:            metadata.ROOT,
		SpecVersion:     "1.0",
		Version:         1,
		Expires:         time.Now().Add(24 * time.Hour).UTC(),
		Keys:            map[string]*metadata.Key{},
		Roles:           map[string]*metadata.Role{},
		TransparencyLog: field,
	}
}

func boolPtr(b bool) *bool    { return &b }
func int64Ptr(i int64) *int64 { return &i }

// signCheckpointNote signs a checkpoint the way memlog does: the log keys
// with type 0x01 over the note text, the witness keys with their
// cosignature message and timestamp. It returns the raw signed note bytes
// and the parsed note.
func signCheckpointNote(logKeys, witnessKeys []tKey, origin string,
	size uint64, rootHash []byte, ts int64) (*SignedNote, error) {
	text := BuildCheckpointText(origin, size, rootHash)
	sigs := make([]NoteSig, 0, len(logKeys)+len(witnessKeys))
	for _, key := range logKeys {
		if key.sigType != SigTypeEd25519Note {
			return nil, errors.New("test bug: log key is not of the note type")
		}
		sig, err := key.signer.Sign(rand.Reader, []byte(text), crypto.Hash(0))
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, NoteSig{Name: key.name, KeyID: key.id(), Body: sig})
	}
	for _, key := range witnessKeys {
		msg, err := Ed25519CosignatureMessage(origin, size, rootHash, nil, uint64(ts))
		if err != nil {
			return nil, err
		}
		sig, err := key.signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if err != nil {
			return nil, err
		}
		body := make([]byte, 8, 8+len(sig))
		binary.BigEndian.PutUint64(body, uint64(ts))
		body = append(body, sig...)
		sigs = append(sigs, NoteSig{Name: key.name, KeyID: key.id(), Body: body})
	}
	note, err := ParseSignedNote(BuildSignedNote(text, sigs))
	if err != nil {
		return nil, err
	}
	return note, nil
}

// mustSignCheckpointNote is signCheckpointNote for tests that cannot fail.
func mustSignCheckpointNote(t *testing.T, logKeys, witnessKeys []tKey, origin string,
	size uint64, rootHash []byte, ts int64) *SignedNote {
	t.Helper()
	note, err := signCheckpointNote(logKeys, witnessKeys, origin, size, rootHash, ts)
	if err != nil {
		t.Fatalf("sign checkpoint: %v", err)
	}
	return note
}

// rootFromJSON unmarshals a root whose field must not decode.
func rootFromJSON(t *testing.T, fieldJSON string) *metadata.RootType {
	t.Helper()
	data := fmt.Sprintf(`{"_type":"root","spec_version":"1.0","consistent_snapshot":false,"version":1,
		"expires":"2030-01-01T00:00:00Z","keys":{},"roles":{},"transparency_log":%s}`, fieldJSON)
	var root metadata.RootType
	if err := json.Unmarshal([]byte(data), &root); err != nil {
		t.Fatalf("root unmarshal: %v", err)
	}
	return &root
}

func TestConfigNilAndAbsent(t *testing.T) {
	// A nil root and a root without the field are disabled, with no error.
	for label, root := range map[string]*metadata.RootType{
		"nil root":  nil,
		"no field":  {Type: metadata.ROOT, Version: 1},
		"nil field": {Type: metadata.ROOT, Version: 1, TransparencyLog: nil},
	} {
		cfg, err := NewConfig(root)
		if err != nil {
			t.Errorf("%s: %v", label, err)
		}
		if cfg.Enabled() {
			t.Errorf("%s: enabled", label)
		}
		if len(cfg.Submitters()) != 0 {
			t.Errorf("%s: submitters returned", label)
		}
	}
}

func TestConfigRule1FieldDoesNotDecode(t *testing.T) {
	root := rootFromJSON(t, `"not an object"`)
	if root.TransparencyLog.ParseErr() == nil {
		t.Fatalf("test bug: parse error not recorded")
	}
	_, err := NewConfig(root)
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 1") {
		t.Errorf("error = %v, want ErrInvalidField naming rule 1", err)
	}
}

func TestConfigRule2EnabledMissing(t *testing.T) {
	field := &metadata.TransparencyLog{}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 2") {
		t.Errorf("error = %v, want rule 2", err)
	}
}

func TestConfigDisabledIgnoresOtherMembers(t *testing.T) {
	// enabled false with nothing else set is a valid disabled field.
	field := &metadata.TransparencyLog{Enabled: boolPtr(false)}
	cfg, err := NewConfig(newRoot(field, nil))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if cfg.Enabled() {
		t.Errorf("enabled with enabled=false")
	}
	// enabled false ignores an otherwise broken rest: empty logs would be
	// rule 3 if enabled were true.
	field = &metadata.TransparencyLog{Enabled: boolPtr(false), Logs: []metadata.Log{{}}}
	if _, err := NewConfig(newRoot(field, nil)); err != nil {
		t.Errorf("disabled field with broken members: %v", err)
	}
}

func TestConfigRule3LogsOrSubmittersEmpty(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	for label, field := range map[string]*metadata.TransparencyLog{
		"no logs":       {Enabled: boolPtr(true), Submitters: []*metadata.Key{{}}},
		"empty logs":    {Enabled: boolPtr(true), Logs: []metadata.Log{}, Submitters: []*metadata.Key{{}}},
		"no submitters": {Enabled: boolPtr(true), Logs: []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{logKey.vkeyText()}}}},
	} {
		if _, err := NewConfig(newRoot(field, nil)); !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 3") {
			t.Errorf("%s: error = %v, want rule 3", label, err)
		}
	}
}

// TestConfigRule4KindMemberPresence checks rule 4 against JSON-decoded
// logs: a missing kind member is invalid, while a kind member that is
// present but empty is a valid field whose kind is then unsupported.
func TestConfigRule4KindMemberPresence(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	witKey := newEd25519TKey(t, "witness.example.org", SigTypeEd25519Cosign)
	logJSON := func(kind string) []byte {
		member := ""
		if kind != "" {
			member = `"kind":` + kind + `,`
		}
		return []byte(fmt.Sprintf(`{%s"vkeys":[%q],"witnesses":[{"name":%q,"vkeys":[%q]}],"witness_threshold":1}`,
			member, logKey.vkeyText(), witKey.name, witKey.vkeyText()))
	}

	var noKind metadata.Log
	if err := json.Unmarshal(logJSON(""), &noKind); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	field := &metadata.TransparencyLog{Enabled: boolPtr(true), Logs: []metadata.Log{noKind},
		Submitters: []*metadata.Key{{}}}
	if _, err := NewConfig(newRoot(field, nil)); !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 4") {
		t.Errorf("a log with no kind member: error = %v, want rule 4", err)
	}

	var emptyKind metadata.Log
	if err := json.Unmarshal(logJSON(`""`), &emptyKind); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	field = &metadata.TransparencyLog{Enabled: boolPtr(true), Logs: []metadata.Log{emptyKind},
		Submitters: []*metadata.Key{{}}}
	cfg, err := NewConfig(newRoot(field, nil))
	if err != nil {
		t.Fatalf("a log with an empty kind member: NewConfig: %v", err)
	}
	if !cfg.Enabled() {
		t.Error("a log with an empty kind member: the field should stay valid and enabled")
	}
}

func TestConfigRule4MissingMembers(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	witKey := newEd25519TKey(t, "witness.example.org", SigTypeEd25519Cosign)
	fullLog := metadata.Log{
		Kind:             KindRekorV2,
		Vkeys:            []string{logKey.vkeyText()},
		Witnesses:        []metadata.Witness{{Name: witKey.name, Vkeys: []string{witKey.vkeyText()}}},
		WitnessThreshold: int64Ptr(1),
	}
	cases := map[string]func(f *metadata.TransparencyLog){
		"no kind":          func(f *metadata.TransparencyLog) { f.Logs[0].Kind = "" },
		"no vkeys":         func(f *metadata.TransparencyLog) { f.Logs[0].Vkeys = nil },
		"empty vkeys":      func(f *metadata.TransparencyLog) { f.Logs[0].Vkeys = []string{} },
		"no witnesses":     func(f *metadata.TransparencyLog) { f.Logs[0].Witnesses = nil },
		"no threshold":     func(f *metadata.TransparencyLog) { f.Logs[0].WitnessThreshold = nil },
		"witness no name":  func(f *metadata.TransparencyLog) { f.Logs[0].Witnesses[0].Name = "" },
		"witness no vkeys": func(f *metadata.TransparencyLog) { f.Logs[0].Witnesses[0].Vkeys = nil },
		"witness empty vkeys": func(f *metadata.TransparencyLog) {
			f.Logs[0].Witnesses[0].Vkeys = []string{}
		},
	}
	for label, break_ := range cases {
		field := &metadata.TransparencyLog{Enabled: boolPtr(true), Logs: []metadata.Log{fullLog},
			Submitters: []*metadata.Key{{}}}
		break_(field)
		if _, err := NewConfig(newRoot(field, nil)); !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 4") {
			t.Errorf("%s: error = %v, want rule 4", label, err)
		}
	}
}

func TestConfigRule5BadVKey(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	cases := map[string]func(f *metadata.TransparencyLog){
		"log vkey": func(f *metadata.TransparencyLog) { f.Logs[0].Vkeys[0] = "bad vkey" },
		"witness vkey": func(f *metadata.TransparencyLog) {
			f.Logs[0].Witnesses[0].Vkeys[0] = "bad vkey"
		},
	}
	for label, break_ := range cases {
		field := &metadata.TransparencyLog{
			Enabled: boolPtr(true),
			Logs: []metadata.Log{{
				Kind:             KindRekorV2,
				Vkeys:            []string{logKey.vkeyText()},
				Witnesses:        []metadata.Witness{{Name: "witness.example.org", Vkeys: []string{witnessVKey(t)}}},
				WitnessThreshold: int64Ptr(0),
			}},
			Submitters: []*metadata.Key{{}},
		}
		break_(field)
		if _, err := NewConfig(newRoot(field, nil)); !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 5") {
			t.Errorf("%s: error = %v, want rule 5", label, err)
		}
	}
}

func witnessVKey(t *testing.T) string {
	t.Helper()
	return newEd25519TKey(t, "witness.example.org", SigTypeEd25519Cosign).vkeyText()
}

func TestConfigRule6LogKeysDoNotShareName(t *testing.T) {
	a := newEd25519TKey(t, "origin-a.example.com", SigTypeEd25519Note)
	b := newEd25519TKey(t, "origin-b.example.com", SigTypeEd25519Note)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             KindRekorV2,
			Vkeys:            []string{a.vkeyText(), b.vkeyText()},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: int64Ptr(0),
		}},
		Submitters: []*metadata.Key{{}},
	}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 6") {
		t.Errorf("error = %v, want rule 6", err)
	}
}

func TestConfigRule7WitnessKeyNameMismatch(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	mislabeled := newEd25519TKey(t, "other.example.org", SigTypeEd25519Cosign)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:  KindRekorV2,
			Vkeys: []string{logKey.vkeyText()},
			Witnesses: []metadata.Witness{{
				Name: "witness.example.org",
				Vkeys: []string{
					witnessVKey(t),
					// same name+ID as its own key would be, but the name
					// does not carry the witness's name
					mislabeled.vkeyText(),
				},
			}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{{}},
	}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 7") {
		t.Errorf("error = %v, want rule 7", err)
	}
}

func TestConfigRule8WitnessWithLogTypeKey(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	noteType := newEd25519TKey(t, "witness.example.org", SigTypeEd25519Note)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:  KindRekorV2,
			Vkeys: []string{logKey.vkeyText()},
			Witnesses: []metadata.Witness{{
				Name:  "witness.example.org",
				Vkeys: []string{noteType.vkeyText()},
			}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{{}},
	}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 8") {
		t.Errorf("error = %v, want rule 8", err)
	}
}

func TestConfigRule9SameNameAndIDDifferentData(t *testing.T) {
	origin := "origin.example.com"
	a := newEd25519TKey(t, origin, SigTypeEd25519Note)
	b := newEd25519TKey(t, origin, SigTypeEd25519Note)
	// The second vkey states a's key ID with b's key data: same name and
	// key ID, different key data.
	forged := vkeyTextWithID(origin, a.id(), SigTypeEd25519Note, b.pub)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             KindRekorV2,
			Vkeys:            []string{a.vkeyText(), forged},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: int64Ptr(0),
		}},
		Submitters: []*metadata.Key{{}},
	}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 9") {
		t.Errorf("error = %v, want rule 9", err)
	}
}

func TestConfigRule9SameKeyListedTwiceOK(t *testing.T) {
	origin := "origin.example.com"
	a := newEd25519TKey(t, origin, SigTypeEd25519Note)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             KindRekorV2,
			Vkeys:            []string{a.vkeyText(), a.vkeyText()},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: int64Ptr(0),
		}},
		Submitters: []*metadata.Key{{}},
	}
	if _, err := NewConfig(newRoot(field, nil)); err != nil {
		t.Errorf("the same vkey listed twice: %v", err)
	}
}

func TestConfigRule10TwoLogsShareOrigin(t *testing.T) {
	origin := "origin.example.com"
	a := newEd25519TKey(t, origin, SigTypeEd25519Note)
	b := newEd25519TKey(t, origin, SigTypeEd25519Note)
	log := func(vk string) metadata.Log {
		return metadata.Log{Kind: KindRekorV2, Vkeys: []string{vk},
			Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}
	}
	field := &metadata.TransparencyLog{
		Enabled:    boolPtr(true),
		Logs:       []metadata.Log{log(a.vkeyText()), log(b.vkeyText())},
		Submitters: []*metadata.Key{{}},
	}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 10") {
		t.Errorf("error = %v, want rule 10", err)
	}
}

func TestConfigRule11WitnessesShareNameOrKeyData(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	// Two witnesses share a name.
	w1 := newEd25519TKey(t, "witness.example.org", SigTypeEd25519Cosign)
	w2 := newEd25519TKey(t, "witness.example.org", SigTypeEd25519Cosign)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:  KindRekorV2,
			Vkeys: []string{logKey.vkeyText()},
			Witnesses: []metadata.Witness{
				{Name: w1.name, Vkeys: []string{w1.vkeyText()}},
				{Name: w2.name, Vkeys: []string{w2.vkeyText()}},
			},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{{}},
	}
	if _, err := NewConfig(newRoot(field, nil)); !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 11") {
		t.Errorf("same name: error = %v, want rule 11", err)
	}
	// Two witnesses of different names share the same key data. Their key
	// IDs differ because the name differs.
	shared := newEd25519TKey(t, "witness-a.example.org", SigTypeEd25519Cosign)
	relabeled := vkeyTextWithID("witness-b.example.org", ComputeKeyID("witness-b.example.org", SigTypeEd25519Cosign, shared.pub), SigTypeEd25519Cosign, shared.pub)
	field = &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:  KindRekorV2,
			Vkeys: []string{logKey.vkeyText()},
			Witnesses: []metadata.Witness{
				{Name: "witness-a.example.org", Vkeys: []string{shared.vkeyText()}},
				{Name: "witness-b.example.org", Vkeys: []string{relabeled}},
			},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{{}},
	}
	if _, err := NewConfig(newRoot(field, nil)); !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 11") {
		t.Errorf("same key data: error = %v, want rule 11", err)
	}
}

func TestConfigRule12Threshold(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	witnesses := func(n int) []metadata.Witness {
		out := make([]metadata.Witness, n)
		for i := range out {
			w := newEd25519TKey(t, fmt.Sprintf("witness-%d.example.org", i), SigTypeEd25519Cosign)
			out[i] = metadata.Witness{Name: w.name, Vkeys: []string{w.vkeyText()}}
		}
		return out
	}
	cases := map[string]struct {
		n         int
		threshold int64
		ok        bool
	}{
		"t 0 with n 2":      {2, 0, true},
		"t 2 of n 2":        {2, 2, true},
		"t 1 of n 2":        {2, 1, false},
		"t 2 of n 3":        {3, 2, true},
		"t 1 of n 3":        {3, 1, false},
		"t 3 of n 3":        {3, 3, true},
		"t 4 of n 3":        {3, 4, false},
		"t 1 of n 1":        {1, 1, true},
		"t 0 with n 0":      {0, 0, true},
		"negative with n 1": {1, -1, false},
	}
	for label, tc := range cases {
		field := &metadata.TransparencyLog{
			Enabled: boolPtr(true),
			Logs: []metadata.Log{{
				Kind:             KindRekorV2,
				Vkeys:            []string{logKey.vkeyText()},
				Witnesses:        witnesses(tc.n),
				WitnessThreshold: int64Ptr(tc.threshold),
			}},
			Submitters: []*metadata.Key{{}},
		}
		_, err := NewConfig(newRoot(field, nil))
		if tc.ok && err != nil {
			t.Errorf("%s: %v", label, err)
		}
		if !tc.ok && (!errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 12")) {
			t.Errorf("%s: error = %v, want rule 12", label, err)
		}
	}
}

func TestConfigRule13KeyDataLogAndWitness(t *testing.T) {
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	// One cosignature key appears as a log key (0x04 is allowed for
	// rekor-v2 log keys) and as a witness key, with different names.
	dual := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Cosign)
	witnessLine := vkeyTextWithID("witness.example.org",
		ComputeKeyID("witness.example.org", SigTypeEd25519Cosign, dual.pub), SigTypeEd25519Cosign, dual.pub)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:  KindRekorV2,
			Vkeys: []string{logKey.vkeyText(), dual.vkeyText()},
			Witnesses: []metadata.Witness{{
				Name:  "witness.example.org",
				Vkeys: []string{witnessLine},
			}},
			WitnessThreshold: int64Ptr(1),
		}},
		Submitters: []*metadata.Key{{}},
	}
	_, err := NewConfig(newRoot(field, nil))
	if !errors.Is(err, ErrInvalidField) || !strings.Contains(err.Error(), "rule 13") {
		t.Errorf("error = %v, want rule 13", err)
	}
}

func TestConfigRulesApplyToUnknownKind(t *testing.T) {
	// Rules 1 to 13 apply to a log of a kind this client does not support.
	logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
	field := &metadata.TransparencyLog{
		Enabled: boolPtr(true),
		Logs: []metadata.Log{{
			Kind:             "log-v9",
			Vkeys:            []string{logKey.vkeyText()},
			Witnesses:        []metadata.Witness{},
			WitnessThreshold: int64Ptr(0),
		}},
		Submitters: []*metadata.Key{{}},
	}
	cfg, err := NewConfig(newRoot(field, nil))
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	// The log is listed but has no supported keys.
	if !cfg.Enabled() {
		t.Errorf("enabled")
	}
}

func TestConfigUnsupportedKeys(t *testing.T) {
	t.Run("submitter matching a root key", func(t *testing.T) {
		rootKey, _ := newEd25519Submitter(t)
		// A root key of keytype ed25519 with the same raw public bytes.
		rootKeys := map[string]*metadata.Key{"k1": {
			Type:   metadata.KeyTypeEd25519,
			Scheme: metadata.KeySchemeEd25519,
			Value:  metadata.KeyVal{PublicKey: rootKey.Value.PublicKey},
		}}
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs:       []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note).vkeyText()}, Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{rootKey}}
		root := newRoot(field, nil)
		root.Keys = rootKeys
		cfg, err := NewConfig(root)
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if len(cfg.Submitters()) != 0 {
			t.Errorf("submitter matching a root key was accepted")
		}
	})

	t.Run("submitter matching a log key", func(t *testing.T) {
		origin := "origin.example.com"
		logKey := newEd25519TKey(t, origin, SigTypeEd25519Cosign)
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{logKey.vkeyText()}, Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{{
				Type:   SubmitterKeyTypeEd25519,
				Scheme: SubmitterSchemeEd25519,
				Value:  metadata.KeyVal{PublicKey: hex.EncodeToString(logKey.pub)},
			}}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if len(cfg.Submitters()) != 0 {
			t.Errorf("submitter matching a log key was accepted")
		}
	})

	t.Run("submitter matching a witness key", func(t *testing.T) {
		logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
		witKey := newEd25519TKey(t, "witness.example.org", SigTypeEd25519Cosign)
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{
				Kind:             KindRekorV2,
				Vkeys:            []string{logKey.vkeyText()},
				Witnesses:        []metadata.Witness{{Name: witKey.name, Vkeys: []string{witKey.vkeyText()}}},
				WitnessThreshold: int64Ptr(1),
			}},
			Submitters: []*metadata.Key{{
				Type:   SubmitterKeyTypeEd25519,
				Scheme: SubmitterSchemeEd25519,
				Value:  metadata.KeyVal{PublicKey: hex.EncodeToString(witKey.pub)},
			}}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if len(cfg.Submitters()) != 0 {
			t.Errorf("submitter matching a witness key was accepted")
		}
	})

	t.Run("sigsum log with a cosignature-type log key", func(t *testing.T) {
		// sigsum-v1 allows only 0x01 log keys, so a 0x04 key is unsupported
		// but the field stays valid.
		origin := "sigsum.org/v1/tree/" + strings.Repeat("a", 64)
		logKey := newEd25519TKey(t, origin, SigTypeEd25519Cosign)
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{Kind: KindSigsumV1, Vkeys: []string{logKey.vkeyText()},
				Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{{}}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if !cfg.Enabled() {
			t.Errorf("the field should still be valid")
		}
	})

	t.Run("vkey with a wrong stated key ID", func(t *testing.T) {
		logKey := newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note)
		wrong := vkeyTextWithID(logKey.name, 0xdeadbeef, SigTypeEd25519Note, logKey.pub)
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{wrong},
				Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{{}}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if !cfg.Enabled() {
			t.Errorf("the field should still be valid")
		}
	})

	t.Run("vkey with the wrong key length", func(t *testing.T) {
		origin := "origin.example.com"
		short := make([]byte, 31)
		text := fmt.Sprintf("%s+%08x+%s", origin, ComputeKeyID(origin, SigTypeEd25519Note, short),
			base64.StdEncoding.EncodeToString(append([]byte{SigTypeEd25519Note}, short...)))
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{text},
				Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{{}}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if !cfg.Enabled() {
			t.Errorf("the field should still be valid")
		}
	})

	t.Run("255-byte names", func(t *testing.T) {
		origin := strings.Repeat("a", 255)
		witName := strings.Repeat("b", 255)
		logKey := newEd25519TKey(t, origin, SigTypeEd25519Note)
		witKey := newMLDSA44TKey(t, witName)
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{Kind: KindRekorV2,
				Vkeys:            []string{logKey.vkeyText()},
				Witnesses:        []metadata.Witness{{Name: witName, Vkeys: []string{witKey.vkeyText()}}},
				WitnessThreshold: int64Ptr(1)}},
			Submitters: []*metadata.Key{{}}}
		if _, err := NewConfig(newRoot(field, nil)); err != nil {
			t.Errorf("255-byte names rejected: %v", err)
		}
	})

	t.Run("256-byte ML-DSA name is unsupported not invalid", func(t *testing.T) {
		origin := strings.Repeat("a", 256)
		logKey := newMLDSA44TKey(t, origin)
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs: []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{logKey.vkeyText()},
				Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{{}}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if !cfg.Enabled() {
			t.Errorf("the field should still be valid")
		}
	})

	t.Run("supported submitter keys are kept in order", func(t *testing.T) {
		sub1, _ := newEd25519Submitter(t)
		sub2, _ := newMLDSASubmitter(t)
		sub3, _ := newECDSASubmitter(t, elliptic.P256(), SubmitterSchemeECDSAP256)
		broken := &metadata.Key{Type: "ed25519", Scheme: "ed25519", Value: metadata.KeyVal{PublicKey: "zz"}}
		unknown := &metadata.Key{Type: "rsa", Scheme: "rsassa-pss-sha256", Value: metadata.KeyVal{PublicKey: ""}}
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs:       []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note).vkeyText()}, Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{sub1, broken, sub2, unknown, sub3}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		got := cfg.Submitters()
		if len(got) != 3 {
			t.Fatalf("got %d submitters, want 3", len(got))
		}
		if got[0].Scheme() != SubmitterSchemeEd25519 || got[1].Scheme() != SubmitterSchemeIdleafMLDSA44 || got[2].Scheme() != SubmitterSchemeECDSAP256 {
			t.Errorf("schemes = %s, %s, %s", got[0].Scheme(), got[1].Scheme(), got[2].Scheme())
		}
	})

	t.Run("unsupported submitter schemes and curves", func(t *testing.T) {
		// An ECDSA key whose scheme does not match its curve.
		p256, _ := newECDSASubmitter(t, elliptic.P256(), SubmitterSchemeECDSAP384)
		// A P-224 key, on a curve no scheme lists.
		p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p224Key := &metadata.Key{Type: SubmitterKeyTypeECDSA, Scheme: SubmitterSchemeECDSAP256,
			Value: metadata.KeyVal{PublicKey: pemSPKI(t, p224.Public())}}
		// An ed25519 key with the wrong scheme.
		wrongScheme, _ := newEd25519Submitter(t)
		wrongScheme.Scheme = "ed25519-v2"
		// A compressed ECDSA point does not re-marshall to the same SPKI.
		p384Key, p384Priv := newECDSASubmitter(t, elliptic.P384(), SubmitterSchemeECDSAP384)
		compressedDER, err := x509.MarshalPKIXPublicKey(&p384Priv.PublicKey)
		if err == nil {
			// MarshalPKIXPublicKey always writes an uncompressed point, so
			// build a compressed SPKI by hand instead: swap the 0x04 tag
			// for 0x02 or 0x03 in the point octets.
			der := append([]byte{}, compressedDER...)
			for i := 0; i < len(der)-65; i++ {
				if der[i] == 0x04 && i+65 <= len(der) {
					if der[i+1] == byte(p384Priv.Y.Bit(0)) {
						der[i] = 0x03
					} else {
						der[i] = 0x02
					}
					break
				}
			}
			p384Key.Value.PublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		}
		field := &metadata.TransparencyLog{Enabled: boolPtr(true),
			Logs:       []metadata.Log{{Kind: KindRekorV2, Vkeys: []string{newEd25519TKey(t, "origin.example.com", SigTypeEd25519Note).vkeyText()}, Witnesses: []metadata.Witness{}, WitnessThreshold: int64Ptr(0)}},
			Submitters: []*metadata.Key{p256, p224Key, wrongScheme, p384Key}}
		cfg, err := NewConfig(newRoot(field, nil))
		if err != nil {
			t.Fatalf("NewConfig: %v", err)
		}
		if len(cfg.Submitters()) != 0 {
			t.Errorf("unsupported submitter keys were accepted: %v", cfg.Submitters())
		}
	})
}
