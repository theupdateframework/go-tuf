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

package metadata

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"strings"
)

// The following marshal/unmarshal methods override the default behavior for for each TUF type
// in order to support unrecognized fields

// unmarshalExact works like json.Unmarshal for a pointer to a struct, but
// matches JSON names to fields exactly. encoding/json also accepts a name that
// differs from a field's name only by case; such a member is an unrecognized
// field, so it is left out when decoding into v.
func unmarshalExact(data []byte, v any) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return json.Unmarshal(data, v)
	}
	t := reflect.TypeOf(v).Elem()
	dropped := false
	for i := range t.NumField() {
		field, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if field == "-" {
			continue
		}
		for name := range members {
			if name != field && strings.EqualFold(name, field) {
				delete(members, name)
				dropped = true
			}
		}
	}
	if dropped {
		var err error
		if data, err = json.Marshal(members); err != nil {
			return err
		}
	}
	return json.Unmarshal(data, v)
}

func (signed RootType) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(signed.UnrecognizedFields) != 0 {
		maps.Copy(dict, signed.UnrecognizedFields)
	}
	dict["_type"] = signed.Type
	dict["spec_version"] = signed.SpecVersion
	dict["consistent_snapshot"] = signed.ConsistentSnapshot
	dict["version"] = signed.Version
	dict["expires"] = signed.Expires
	dict["keys"] = signed.Keys
	dict["roles"] = signed.Roles
	if signed.TransparencyLog != nil {
		dict["transparency_log"] = signed.TransparencyLog
	}
	return json.Marshal(dict)
}

func (signed *RootType) UnmarshalJSON(data []byte) error {
	type Alias RootType
	var s Alias
	if err := unmarshalExact(data, &s); err != nil {
		return err
	}
	*signed = RootType(s)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "_type")
	delete(dict, "spec_version")
	delete(dict, "consistent_snapshot")
	delete(dict, "version")
	delete(dict, "expires")
	delete(dict, "keys")
	delete(dict, "roles")
	delete(dict, "transparency_log")
	signed.UnrecognizedFields = dict
	return nil
}

func (t TransparencyLog) MarshalJSON() ([]byte, error) {
	// The field did not decode, so it is invalid; re-emit the bytes it was
	// loaded from so re-signing preserves it as TAP 6 requires.
	if t.parseErr != nil {
		return t.raw, nil
	}
	dict := map[string]any{}
	if len(t.UnrecognizedFields) != 0 {
		maps.Copy(dict, t.UnrecognizedFields)
	}
	// leave absent members absent, so a decoded field round-trips unchanged
	if t.Enabled != nil {
		dict["enabled"] = *t.Enabled
	}
	if t.Logs != nil {
		dict["logs"] = t.Logs
	}
	if t.Submitters != nil {
		dict["submitters"] = t.Submitters
	}
	return json.Marshal(dict)
}

func (t *TransparencyLog) UnmarshalJSON(data []byte) error {
	// Deliberately never fails: a member with a wrong JSON type must not fail
	// the whole root unmarshal, because the client has to keep the root (and
	// keep updating root) while treating the field as invalid (TAP step after
	// 5.3.5). The field is then re-emitted verbatim from raw.
	raw := json.RawMessage(bytes.Clone(data))
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil || members == nil {
		*t = TransparencyLog{raw: raw, parseErr: &ErrValue{Msg: "transparency_log is not a JSON object"}}
		return nil
	}
	type Alias TransparencyLog
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		*t = TransparencyLog{raw: raw, parseErr: err}
		return nil
	}
	*t = TransparencyLog(a)
	t.raw = raw

	// json.Unmarshal into a map cannot fail here: the bytes decoded as a
	// JSON object above
	var dict map[string]any
	_ = json.Unmarshal(data, &dict)
	delete(dict, "enabled")
	delete(dict, "logs")
	delete(dict, "submitters")
	t.UnrecognizedFields = dict
	return nil
}

// ParseErr returns nil when the field decoded, and the decoding error when
// it did not (which makes the field invalid per the TAP).
func (t *TransparencyLog) ParseErr() error {
	if t == nil {
		// an absent field has not failed to decode
		return nil
	}
	return t.parseErr
}

func (log Log) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(log.UnrecognizedFields) != 0 {
		maps.Copy(dict, log.UnrecognizedFields)
	}
	// emit a member only when the log carries one: a decoded log that
	// omits a member re-marshals without it (TAP 6)
	if log.KindDefined() {
		dict["kind"] = log.Kind
	}
	if log.Vkeys != nil || log.vkeysSet {
		dict["vkeys"] = log.Vkeys
	}
	if log.Witnesses != nil || log.witnessesSet {
		dict["witnesses"] = log.Witnesses
	}
	if log.WitnessThreshold != nil || log.thresholdSet {
		dict["witness_threshold"] = log.WitnessThreshold
	}
	return json.Marshal(dict)
}

func (log *Log) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	kindSet, vkeysSet, witnessesSet, thresholdSet := false, false, false, false
	if err := json.Unmarshal(data, &members); err == nil && members != nil {
		_, kindSet = members["kind"]
		_, vkeysSet = members["vkeys"]
		_, witnessesSet = members["witnesses"]
		_, thresholdSet = members["witness_threshold"]
	}
	type Alias Log
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*log = Log(a)
	log.kindSet = kindSet
	log.vkeysSet = vkeysSet
	log.witnessesSet = witnessesSet
	log.thresholdSet = thresholdSet

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "kind")
	delete(dict, "vkeys")
	delete(dict, "witnesses")
	delete(dict, "witness_threshold")
	log.UnrecognizedFields = dict
	return nil
}

func (w Witness) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(w.UnrecognizedFields) != 0 {
		maps.Copy(dict, w.UnrecognizedFields)
	}
	if w.Name != "" || w.nameSet {
		dict["name"] = w.Name
	}
	if w.Vkeys != nil || w.vkeysSet {
		dict["vkeys"] = w.Vkeys
	}
	// monitoring_url is optional: emit it when set, and also when the
	// decoded JSON carried it empty, so the value survives a round trip
	if w.MonitoringURL != "" || w.monitoringURLSet {
		dict["monitoring_url"] = w.MonitoringURL
	}
	return json.Marshal(dict)
}

func (w *Witness) UnmarshalJSON(data []byte) error {
	var members map[string]json.RawMessage
	nameSet, vkeysSet, monitoringURLSet := false, false, false
	if err := json.Unmarshal(data, &members); err == nil && members != nil {
		_, nameSet = members["name"]
		_, vkeysSet = members["vkeys"]
		_, monitoringURLSet = members["monitoring_url"]
	}
	type Alias Witness
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*w = Witness(a)
	w.nameSet = nameSet
	w.vkeysSet = vkeysSet
	w.monitoringURLSet = monitoringURLSet

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "name")
	delete(dict, "vkeys")
	delete(dict, "monitoring_url")
	w.UnrecognizedFields = dict
	return nil
}

func (signed SnapshotType) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(signed.UnrecognizedFields) != 0 {
		maps.Copy(dict, signed.UnrecognizedFields)
	}
	dict["_type"] = signed.Type
	dict["spec_version"] = signed.SpecVersion
	dict["version"] = signed.Version
	dict["expires"] = signed.Expires
	dict["meta"] = signed.Meta
	return json.Marshal(dict)
}

func (signed *SnapshotType) UnmarshalJSON(data []byte) error {
	type Alias SnapshotType
	var s Alias
	if err := unmarshalExact(data, &s); err != nil {
		return err
	}
	*signed = SnapshotType(s)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "_type")
	delete(dict, "spec_version")
	delete(dict, "version")
	delete(dict, "expires")
	delete(dict, "meta")
	signed.UnrecognizedFields = dict
	return nil
}

func (signed TimestampType) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(signed.UnrecognizedFields) != 0 {
		maps.Copy(dict, signed.UnrecognizedFields)
	}
	dict["_type"] = signed.Type
	dict["spec_version"] = signed.SpecVersion
	dict["version"] = signed.Version
	dict["expires"] = signed.Expires
	dict["meta"] = signed.Meta
	return json.Marshal(dict)
}

func (signed *TimestampType) UnmarshalJSON(data []byte) error {
	type Alias TimestampType
	var s Alias
	if err := unmarshalExact(data, &s); err != nil {
		return err
	}
	*signed = TimestampType(s)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "_type")
	delete(dict, "spec_version")
	delete(dict, "version")
	delete(dict, "expires")
	delete(dict, "meta")
	signed.UnrecognizedFields = dict
	return nil
}

func (signed TargetsType) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(signed.UnrecognizedFields) != 0 {
		maps.Copy(dict, signed.UnrecognizedFields)
	}
	dict["_type"] = signed.Type
	dict["spec_version"] = signed.SpecVersion
	dict["version"] = signed.Version
	dict["expires"] = signed.Expires
	dict["targets"] = signed.Targets
	if signed.Delegations != nil {
		dict["delegations"] = signed.Delegations
	}
	return json.Marshal(dict)
}

func (signed *TargetsType) UnmarshalJSON(data []byte) error {
	type Alias TargetsType
	var s Alias
	if err := unmarshalExact(data, &s); err != nil {
		return err
	}
	*signed = TargetsType(s)

	// populate the path field for each target
	for name, targetFile := range signed.Targets {
		if targetFile != nil {
			targetFile.Path = name
		}
	}

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "_type")
	delete(dict, "spec_version")
	delete(dict, "version")
	delete(dict, "expires")
	delete(dict, "targets")
	delete(dict, "delegations")
	signed.UnrecognizedFields = dict
	return nil
}

func (signed MetaFiles) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(signed.UnrecognizedFields) != 0 {
		maps.Copy(dict, signed.UnrecognizedFields)
	}
	// length and hashes are optional
	if signed.Length != 0 {
		dict["length"] = signed.Length
	}
	if len(signed.Hashes) != 0 {
		dict["hashes"] = signed.Hashes
	}
	dict["version"] = signed.Version
	return json.Marshal(dict)
}

func (signed *MetaFiles) UnmarshalJSON(data []byte) error {
	type Alias MetaFiles
	var s Alias
	if err := unmarshalExact(data, &s); err != nil {
		return err
	}
	*signed = MetaFiles(s)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "length")
	delete(dict, "hashes")
	delete(dict, "version")
	signed.UnrecognizedFields = dict
	return nil
}

func (signed TargetFiles) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(signed.UnrecognizedFields) != 0 {
		maps.Copy(dict, signed.UnrecognizedFields)
	}
	dict["length"] = signed.Length
	dict["hashes"] = signed.Hashes
	if signed.Custom != nil {
		dict["custom"] = signed.Custom
	}
	return json.Marshal(dict)
}

func (signed *TargetFiles) UnmarshalJSON(data []byte) error {
	type Alias TargetFiles
	var s Alias
	if err := unmarshalExact(data, &s); err != nil {
		return err
	}
	*signed = TargetFiles(s)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "length")
	delete(dict, "hashes")
	delete(dict, "custom")
	signed.UnrecognizedFields = dict
	return nil
}

func (key Key) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(key.UnrecognizedFields) != 0 {
		maps.Copy(dict, key.UnrecognizedFields)
	}
	dict["keytype"] = key.Type
	dict["scheme"] = key.Scheme
	dict["keyval"] = key.Value
	return json.Marshal(dict)
}

func (key *Key) UnmarshalJSON(data []byte) error {
	type Alias Key
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	// nolint
	*key = Key(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "keytype")
	delete(dict, "scheme")
	delete(dict, "keyval")
	key.UnrecognizedFields = dict
	return nil
}

func (meta Metadata[T]) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(meta.UnrecognizedFields) != 0 {
		maps.Copy(dict, meta.UnrecognizedFields)
	}
	dict["signed"] = meta.Signed
	dict["signatures"] = meta.Signatures
	return json.Marshal(dict)
}

// UnmarshalJSON decodes the JSON representation, including unrecognized fields.
// Call [Metadata.Validate] before using the decoded metadata.
func (meta *Metadata[T]) UnmarshalJSON(data []byte) error {
	tmp := any(new(T))
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	switch tmp.(type) {
	case *RootType:
		dict := struct {
			Signed     RootType    `json:"signed"`
			Signatures []Signature `json:"signatures"`
		}{}
		if err := unmarshalExact(data, &dict); err != nil {
			return err
		}
		var i any = dict.Signed
		meta.Signed = i.(T)
		meta.Signatures = dict.Signatures
	case *SnapshotType:
		dict := struct {
			Signed     SnapshotType `json:"signed"`
			Signatures []Signature  `json:"signatures"`
		}{}
		if err := unmarshalExact(data, &dict); err != nil {
			return err
		}
		var i any = dict.Signed
		meta.Signed = i.(T)
		meta.Signatures = dict.Signatures
	case *TimestampType:
		dict := struct {
			Signed     TimestampType `json:"signed"`
			Signatures []Signature   `json:"signatures"`
		}{}
		if err := unmarshalExact(data, &dict); err != nil {
			return err
		}
		var i any = dict.Signed
		meta.Signed = i.(T)
		meta.Signatures = dict.Signatures
	case *TargetsType:
		dict := struct {
			Signed     TargetsType `json:"signed"`
			Signatures []Signature `json:"signatures"`
		}{}
		if err := unmarshalExact(data, &dict); err != nil {
			return err
		}
		var i any = dict.Signed
		meta.Signed = i.(T)
		meta.Signatures = dict.Signatures
	default:
		return &ErrValue{Msg: "unrecognized metadata type"}
	}
	delete(m, "signed")
	delete(m, "signatures")
	meta.UnrecognizedFields = m
	return nil
}

func (s Signature) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(s.UnrecognizedFields) != 0 {
		maps.Copy(dict, s.UnrecognizedFields)
	}
	dict["keyid"] = s.KeyID
	dict["sig"] = s.Signature
	return json.Marshal(dict)
}

func (s *Signature) UnmarshalJSON(data []byte) error {
	type Alias Signature
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*s = Signature(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "keyid")
	delete(dict, "sig")
	s.UnrecognizedFields = dict
	return nil
}

func (kv KeyVal) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(kv.UnrecognizedFields) != 0 {
		maps.Copy(dict, kv.UnrecognizedFields)
	}
	dict["public"] = kv.PublicKey
	return json.Marshal(dict)
}

func (kv *KeyVal) UnmarshalJSON(data []byte) error {
	type Alias KeyVal
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*kv = KeyVal(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "public")
	kv.UnrecognizedFields = dict
	return nil
}

func (role Role) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(role.UnrecognizedFields) != 0 {
		maps.Copy(dict, role.UnrecognizedFields)
	}
	dict["keyids"] = role.KeyIDs
	dict["threshold"] = role.Threshold
	return json.Marshal(dict)
}

func (role *Role) UnmarshalJSON(data []byte) error {
	type Alias Role
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*role = Role(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "keyids")
	delete(dict, "threshold")
	role.UnrecognizedFields = dict
	return nil
}

func (d Delegations) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(d.UnrecognizedFields) != 0 {
		maps.Copy(dict, d.UnrecognizedFields)
	}
	// only one is allowed
	dict["keys"] = d.Keys
	if d.Roles != nil {
		dict["roles"] = d.Roles
	} else if d.SuccinctRoles != nil {
		dict["succinct_roles"] = d.SuccinctRoles
	}
	return json.Marshal(dict)
}

func (d *Delegations) UnmarshalJSON(data []byte) error {
	type Alias Delegations
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*d = Delegations(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "keys")
	delete(dict, "roles")
	delete(dict, "succinct_roles")
	d.UnrecognizedFields = dict
	return nil
}

func (role DelegatedRole) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(role.UnrecognizedFields) != 0 {
		maps.Copy(dict, role.UnrecognizedFields)
	}
	dict["name"] = role.Name
	dict["keyids"] = role.KeyIDs
	dict["threshold"] = role.Threshold
	dict["terminating"] = role.Terminating
	// make sure we have only one of the two (per spec)
	if role.Paths != nil && role.PathHashPrefixes != nil {
		return nil, &ErrValue{Msg: "failed to marshal: not allowed to have both \"paths\" and \"path_hash_prefixes\" present"}
	}
	if role.Paths != nil {
		dict["paths"] = role.Paths
	} else if role.PathHashPrefixes != nil {
		dict["path_hash_prefixes"] = role.PathHashPrefixes
	}
	return json.Marshal(dict)
}

func (role *DelegatedRole) UnmarshalJSON(data []byte) error {
	type Alias DelegatedRole
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*role = DelegatedRole(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "name")
	delete(dict, "keyids")
	delete(dict, "threshold")
	delete(dict, "terminating")
	delete(dict, "paths")
	delete(dict, "path_hash_prefixes")
	role.UnrecognizedFields = dict
	return nil
}

func (role SuccinctRoles) MarshalJSON() ([]byte, error) {
	dict := map[string]any{}
	if len(role.UnrecognizedFields) != 0 {
		maps.Copy(dict, role.UnrecognizedFields)
	}
	dict["keyids"] = role.KeyIDs
	dict["threshold"] = role.Threshold
	dict["bit_length"] = role.BitLength
	dict["name_prefix"] = role.NamePrefix
	return json.Marshal(dict)
}

func (role *SuccinctRoles) UnmarshalJSON(data []byte) error {
	type Alias SuccinctRoles
	var a Alias
	if err := unmarshalExact(data, &a); err != nil {
		return err
	}
	*role = SuccinctRoles(a)

	var dict map[string]any
	if err := json.Unmarshal(data, &dict); err != nil {
		return err
	}
	delete(dict, "keyids")
	delete(dict, "threshold")
	delete(dict, "bit_length")
	delete(dict, "name_prefix")
	role.UnrecognizedFields = dict
	return nil
}

func (b *HexBytes) UnmarshalJSON(data []byte) error {
	if len(data) < 2 || len(data)%2 != 0 || data[0] != '"' || data[len(data)-1] != '"' {
		return errors.New("tuf: invalid JSON hex bytes")
	}
	res := make([]byte, hex.DecodedLen(len(data)-2))
	_, err := hex.Decode(res, data[1:len(data)-1])
	if err != nil {
		return err
	}
	*b = res
	return nil
}

func (b HexBytes) MarshalJSON() ([]byte, error) {
	res := make([]byte, hex.EncodedLen(len(b))+2)
	res[0] = '"'
	res[len(res)-1] = '"'
	hex.Encode(res[1:], b)
	return res, nil
}

func (b HexBytes) String() string {
	return hex.EncodeToString(b)
}
