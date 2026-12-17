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

package metadata

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rootWithTlogMember wraps a fragment appended after the roles object (for
// example `, "transparency_log": {...}`, or nothing for an absent field) into
// a root metadata envelope that FromBytes accepts.
func rootWithTlogMember(member string) []byte {
	return fmt.Appendf(nil, `{
		"signed": {
			"_type": "root",
			"spec_version": "1.0.37",
			"consistent_snapshot": true,
			"version": 1,
			"expires": "2038-01-01T00:00:00Z",
			"keys": {
				"keyid": {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": "pub"}}
			},
			"roles": {
				"root": {"keyids": ["keyid"], "threshold": 1},
				"snapshot": {"keyids": ["keyid"], "threshold": 1},
				"targets": {"keyids": ["keyid"], "threshold": 1},
				"timestamp": {"keyids": ["keyid"], "threshold": 1}
			}%s
		},
		"signatures": []
	}`, member)
}

// signedMember extracts one member of the signed portion as its raw JSON
// bytes, as it appears in data.
func signedMember(t *testing.T, data []byte, name string) (json.RawMessage, bool) {
	t.Helper()
	var envelope struct {
		Signed map[string]json.RawMessage `json:"signed"`
	}
	require.NoError(t, json.Unmarshal(data, &envelope))
	member, ok := envelope.Signed[name]
	return member, ok
}

// validTlog is a transparency_log field with an unknown member at the field,
// log and witness level.
const validTlog = `{"enabled":true,` +
	`"logs":[{"kind":"rekor-v2",` +
	`"vkeys":["log.example.com+cf119915+Abc"],` +
	`"witnesses":[{"name":"witness1.example.org",` +
	`"vkeys":["witness1.example.org+cc518da3+Bcd"],` +
	`"monitoring_url":"https://witness1.example.org",` +
	`"witness_extra":{"seen":1}}],` +
	`"witness_threshold":1,` +
	`"log_extra":"kept"}],` +
	`"submitters":[{"keytype":"ecdsa","scheme":"ecdsa-sha2-nistp384",` +
	`"keyval":{"public":"-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n"}}],` +
	`"field_extra":"kept"}`

func TestTransparencyLogRoundTripPreservesUnknownMembers(t *testing.T) {
	loaded, err := Root().FromBytes(rootWithTlogMember(`, "transparency_log":` + validTlog))
	require.NoError(t, err)

	tl := loaded.Signed.TransparencyLog
	require.NotNil(t, tl)
	assert.Nil(t, tl.ParseErr())
	require.NotNil(t, tl.Enabled)
	assert.True(t, *tl.Enabled)
	assert.Equal(t, map[string]any{"field_extra": "kept"}, tl.UnrecognizedFields)

	require.Len(t, tl.Logs, 1)
	log := tl.Logs[0]
	assert.Equal(t, "rekor-v2", log.Kind)
	assert.Equal(t, []string{"log.example.com+cf119915+Abc"}, log.Vkeys)
	require.NotNil(t, log.WitnessThreshold)
	assert.Equal(t, int64(1), *log.WitnessThreshold)
	assert.Equal(t, map[string]any{"log_extra": "kept"}, log.UnrecognizedFields)

	require.Len(t, log.Witnesses, 1)
	witness := log.Witnesses[0]
	assert.Equal(t, "witness1.example.org", witness.Name)
	assert.Equal(t, "https://witness1.example.org", witness.MonitoringURL)
	assert.Equal(t, map[string]any{"witness_extra": map[string]any{"seen": float64(1)}}, witness.UnrecognizedFields)

	require.Len(t, tl.Submitters, 1)
	assert.Equal(t, "ecdsa", tl.Submitters[0].Type)
	assert.Equal(t, "ecdsa-sha2-nistp384", tl.Submitters[0].Scheme)

	out, err := loaded.ToBytes(false)
	require.NoError(t, err)
	inMember, ok := signedMember(t, rootWithTlogMember(`, "transparency_log":`+validTlog), "transparency_log")
	require.True(t, ok)
	outMember, ok := signedMember(t, out, "transparency_log")
	require.True(t, ok)
	assert.JSONEq(t, string(inMember), string(outMember))
}

func TestTransparencyLogDisabledIgnoresOtherMembers(t *testing.T) {
	// enabled false: logging is off, the other members are ignored but
	// preserved
	member := `{"enabled":false,"mode":"off","notes":[1,2,3]}`
	loaded, err := Root().FromBytes(rootWithTlogMember(`, "transparency_log":` + member))
	require.NoError(t, err)

	tl := loaded.Signed.TransparencyLog
	require.NotNil(t, tl)
	assert.Nil(t, tl.ParseErr())
	require.NotNil(t, tl.Enabled)
	assert.False(t, *tl.Enabled)
	assert.Nil(t, tl.Logs)
	assert.Nil(t, tl.Submitters)
	assert.Equal(t, map[string]any{"mode": "off", "notes": []any{float64(1), float64(2), float64(3)}}, tl.UnrecognizedFields)

	out, err := loaded.ToBytes(false)
	require.NoError(t, err)
	outMember, ok := signedMember(t, out, "transparency_log")
	require.True(t, ok)
	assert.JSONEq(t, member, string(outMember))
}

func TestTransparencyLogInvalidDoesNotFailRoot(t *testing.T) {
	tests := []struct {
		name   string
		member string
	}{
		{
			name:   "logs is a number",
			member: `{"enabled":true,"logs":5}`,
		},
		{
			name:   "submitter element with numeric keytype",
			member: `{"enabled":true,"submitters":[{"keytype":5,"scheme":"ed25519","keyval":{"public":"pub"}}]}`,
		},
		{
			name:   "witness_threshold is a string",
			member: `{"enabled":true,"logs":[{"kind":"sigsum-v1","vkeys":["k+01020304+AA=="],"witnesses":[],"witness_threshold":"2"}]}`,
		},
		{
			name:   "vkeys element is a number",
			member: `{"enabled":true,"logs":[{"kind":"sigsum-v1","vkeys":[5],"witnesses":[],"witness_threshold":0}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loaded, err := Root().FromBytes(rootWithTlogMember(`, "transparency_log":` + tt.member))
			require.NoError(t, err)
			assert.Equal(t, int64(1), loaded.Signed.Version)

			tl := loaded.Signed.TransparencyLog
			require.NotNil(t, tl)
			assert.Error(t, tl.ParseErr())
		})
	}
}

func TestTransparencyLogInvalidSurvivesMarshalVerbatim(t *testing.T) {
	// compact and free of HTML-escapable characters, so that the re-marshalled
	// member can be compared byte for byte
	member := `{"enabled":true,"logs":7,"keep_me":1}`
	data := rootWithTlogMember(`, "transparency_log":` + member)
	loaded, err := Root().FromBytes(data)
	require.NoError(t, err)

	tl := loaded.Signed.TransparencyLog
	require.NotNil(t, tl)
	assert.Error(t, tl.ParseErr())
	assert.Equal(t, member, string(tl.raw))

	out, err := loaded.ToBytes(false)
	require.NoError(t, err)
	inMember, ok := signedMember(t, data, "transparency_log")
	require.True(t, ok)
	outMember, ok := signedMember(t, out, "transparency_log")
	require.True(t, ok)
	assert.Equal(t, string(inMember), string(outMember))
}

func TestTransparencyLogNilField(t *testing.T) {
	tests := []struct {
		name   string
		member string
	}{
		{
			name:   "explicit null",
			member: `, "transparency_log": null`,
		},
		{
			name:   "absent",
			member: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loaded, err := Root().FromBytes(rootWithTlogMember(tt.member))
			require.NoError(t, err)
			assert.Nil(t, loaded.Signed.TransparencyLog)

			out, err := loaded.ToBytes(false)
			require.NoError(t, err)
			_, ok := signedMember(t, out, "transparency_log")
			assert.False(t, ok)
		})
	}

	// a field set in Go is marshalled
	root := Root()
	root.Signed.TransparencyLog = &TransparencyLog{Enabled: new(bool)}
	out, err := root.ToBytes(false)
	require.NoError(t, err)
	_, ok := signedMember(t, out, "transparency_log")
	assert.True(t, ok)
}

func TestLogWitnessThresholdPresence(t *testing.T) {
	tests := []struct {
		name      string
		member    string
		wantNil   bool
		wantValue int64
	}{
		{
			// 0 is a legal threshold, so the value needs a presence signal
			name:      "explicit zero is present",
			member:    `{"enabled":true,"logs":[{"kind":"sigsum-v1","vkeys":["k+01020304+AA=="],"witnesses":[],"witness_threshold":0}]}`,
			wantNil:   false,
			wantValue: 0,
		},
		{
			// a missing threshold decodes; it is invalid later, per the TAP
			name:    "missing is nil",
			member:  `{"enabled":true,"logs":[{"kind":"sigsum-v1","vkeys":["k+01020304+AA=="],"witnesses":[]}]}`,
			wantNil: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tl TransparencyLog
			require.NoError(t, json.Unmarshal([]byte(tt.member), &tl))
			assert.Nil(t, tl.ParseErr())
			require.Len(t, tl.Logs, 1)
			if tt.wantNil {
				assert.Nil(t, tl.Logs[0].WitnessThreshold)
			} else {
				require.NotNil(t, tl.Logs[0].WitnessThreshold)
				assert.Equal(t, tt.wantValue, *tl.Logs[0].WitnessThreshold)
			}
		})
	}
}

func TestTransparencyLogUnmarshalNonObject(t *testing.T) {
	tests := []struct {
		name     string
		member   string
		wantJSON string
	}{
		{
			name:     "number",
			member:   `5`,
			wantJSON: `5`,
		},
		{
			name:     "string",
			member:   `"nope"`,
			wantJSON: `"nope"`,
		},
		{
			name:     "array",
			member:   `[]`,
			wantJSON: `[]`,
		},
		{
			name:     "boolean",
			member:   `true`,
			wantJSON: `true`,
		},
		{
			// for a pointer field encoding/json turns null into a nil pointer
			// without calling UnmarshalJSON; unmarshalled into a value it is
			// not an object either
			name:     "null",
			member:   `null`,
			wantJSON: `null`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tl TransparencyLog
			require.NoError(t, json.Unmarshal([]byte(tt.member), &tl))
			assert.Error(t, tl.ParseErr())
			assert.Nil(t, tl.Enabled)
			assert.Nil(t, tl.Logs)
			assert.Nil(t, tl.UnrecognizedFields)

			out, err := json.Marshal(&tl)
			require.NoError(t, err)
			assert.Equal(t, tt.wantJSON, string(out))
		})
	}

	// an empty object decodes to a field that is invalid only later, per the
	// TAP validity rules
	var tl TransparencyLog
	require.NoError(t, json.Unmarshal([]byte(`{}`), &tl))
	assert.Nil(t, tl.ParseErr())
	assert.Nil(t, tl.Enabled)
	out, err := json.Marshal(&tl)
	require.NoError(t, err)
	assert.JSONEq(t, `{}`, string(out))
}

// TestWitnessMonitoringURLPresence checks that monitoring_url survives a
// decode/marshal round trip when the JSON carries it empty, stays absent
// when the JSON does not carry it, and is not emitted for a Go-constructed
// witness with an empty URL.
func TestWitnessMonitoringURLPresence(t *testing.T) {
	var w Witness
	require.NoError(t, json.Unmarshal([]byte(`{"name":"w.example.org","vkeys":[],"monitoring_url":""}`), &w))
	out, err := json.Marshal(&w)
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"w.example.org","vkeys":[],"monitoring_url":""}`, string(out))

	w = Witness{}
	require.NoError(t, json.Unmarshal([]byte(`{"name":"w.example.org","vkeys":[]}`), &w))
	out, err = json.Marshal(&w)
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"w.example.org","vkeys":[]}`, string(out))

	out, err = json.Marshal(&Witness{Name: "w.example.org", Vkeys: []string{}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"w.example.org","vkeys":[]}`, string(out))

	w = Witness{}
	require.NoError(t, json.Unmarshal([]byte(`{"name":"w.example.org","vkeys":[],"monitoring_url":"https://monitor.example.org"}`), &w))
	assert.Equal(t, "https://monitor.example.org", w.MonitoringURL)
	out, err = json.Marshal(&w)
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"w.example.org","vkeys":[],"monitoring_url":"https://monitor.example.org"}`, string(out))
}

// TestLogAbsentMembersStayAbsent checks that a log or witness which
// decodes without a member re-marshals without it, so a field that
// fails a validity rule re-signs without invented members (TAP 6), and
// that a Go-constructed value emits every member it carries.
func TestLogAbsentMembersStayAbsent(t *testing.T) {
	logTests := []struct {
		name string
		json string
	}{
		{"log missing kind", `{"vkeys":["k+01020304+AA=="],"witnesses":[],"witness_threshold":0}`},
		{"log missing vkeys", `{"kind":"rekor-v2","witnesses":[],"witness_threshold":0}`},
		{"log missing witnesses", `{"kind":"rekor-v2","vkeys":["k+01020304+AA=="],"witness_threshold":0}`},
		{"log missing witness_threshold", `{"kind":"rekor-v2","vkeys":["k+01020304+AA=="],"witnesses":[]}`},
	}
	for _, tt := range logTests {
		t.Run(tt.name, func(t *testing.T) {
			var log Log
			require.NoError(t, json.Unmarshal([]byte(tt.json), &log))
			out, err := json.Marshal(&log)
			require.NoError(t, err)
			assert.JSONEq(t, tt.json, string(out))
		})
	}

	witnessTests := []struct {
		name string
		json string
	}{
		{"witness missing name", `{"vkeys":["k+01020304+AA=="]}`},
		{"witness missing vkeys", `{"name":"w.example.net"}`},
	}
	for _, tt := range witnessTests {
		t.Run(tt.name, func(t *testing.T) {
			var w Witness
			require.NoError(t, json.Unmarshal([]byte(tt.json), &w))
			out, err := json.Marshal(&w)
			require.NoError(t, err)
			assert.JSONEq(t, tt.json, string(out))
		})
	}

	// a field whose log fails a validity rule re-signs unchanged at the
	// member level
	var tl TransparencyLog
	require.NoError(t, json.Unmarshal([]byte(`{"enabled":true,"logs":[{"kind":"rekor-v2"}]}`), &tl))
	out, err := json.Marshal(&tl)
	require.NoError(t, err)
	assert.JSONEq(t, `{"enabled":true,"logs":[{"kind":"rekor-v2"}]}`, string(out))

	// a constructed log emits every member it carries, including a
	// threshold of 0
	threshold := int64(0)
	constructed := Log{
		Kind:             "rekor-v2",
		Vkeys:            []string{"k+01020304+AA=="},
		Witnesses:        []Witness{},
		WitnessThreshold: &threshold,
	}
	out, err = json.Marshal(&constructed)
	require.NoError(t, err)
	assert.JSONEq(t, `{"kind":"rekor-v2","vkeys":["k+01020304+AA=="],"witnesses":[],"witness_threshold":0}`, string(out))
}

// TestUnmarshalExactIsCaseSensitive checks that a member which differs from
// a field's name only by case is an unrecognized field: it must not
// populate the typed field, and it must survive a round trip.
func TestUnmarshalExactIsCaseSensitive(t *testing.T) {
	var w Witness
	require.NoError(t, json.Unmarshal([]byte(`{"name":"w.example.org","vkeys":[],"NAME":"other"}`), &w))
	assert.Equal(t, "w.example.org", w.Name)
	require.NotNil(t, w.UnrecognizedFields)
	assert.Contains(t, w.UnrecognizedFields, "NAME")
	out, err := json.Marshal(&w)
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"w.example.org","vkeys":[],"NAME":"other"}`, string(out))

	var tl TransparencyLog
	require.NoError(t, json.Unmarshal([]byte(`{"ENABLED":true}`), &tl))
	assert.Nil(t, tl.Enabled)
	require.NotNil(t, tl.UnrecognizedFields)
	assert.Contains(t, tl.UnrecognizedFields, "ENABLED")
}
