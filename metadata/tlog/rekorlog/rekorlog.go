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

// Package rekorlog implements tlog.Log against a rekor v2 log
// (sigstore/rekor-tiles) over its HTTP write API. The create-entry call
// blocks server-side until a checkpoint whose tree size includes the entry
// has been published, so Submit is one POST and one response parse: no
// polling and no tiles. The same wire protocol serves the experimental
// identity log (serve-identity), which answers with a C2SP tlog-proof
// instead of a TransparencyLogEntry.
package rekorlog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// submitPath is the one write endpoint both server modes expose.
const submitPath = "/api/v2/log/entries"

// defaultTimeout covers the server-side block on sequencing, which runs
// about 20 s on production; rekor-tiles CLIENTS.md asks for more.
const defaultTimeout = 90 * time.Second

// maxResponseBytes bounds the response body read.
const maxResponseBytes = 8 << 20

// hashSize is the length of an inclusion path element.
const hashSize = 32

// Options configures a rekor v2 log.
type Options struct {
	BaseURL string       // e.g. "https://log2025-1.rekor.sigstore.dev"
	Origin  string       // the checkpoint origin, e.g. "log2025-1.rekor.sigstore.dev"
	Client  *http.Client // default: 90 s timeout, the log blocks up to ~20 s
}

// Log implements tlog.Log for one rekor v2 (or identity) log.
type Log struct {
	kind   string
	opts   Options
	client *http.Client
}

// New returns a log of kind rekor-v2.
func New(opts Options) (*Log, error) {
	return newLog(tlog.KindRekorV2, opts)
}

// NewIdentity returns a log of kind idleaf-draft against a rekor
// serve-identity instance.
func NewIdentity(opts Options) (*Log, error) {
	return newLog(tlog.KindIdleafDraft, opts)
}

func newLog(kind string, opts Options) (*Log, error) {
	if opts.BaseURL == "" {
		return nil, errors.New("rekorlog: BaseURL is empty")
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return &Log{kind: kind, opts: opts, client: client}, nil
}

// Kind returns the log's kind.
func (l *Log) Kind() string { return l.kind }

// Origin returns the checkpoint origin.
func (l *Log) Origin() string { return l.opts.Origin }

// Submit posts the entry and assembles a tlog-proof from the response.
func (l *Log) Submit(ctx context.Context, entry *tlog.Entry) ([]byte, error) {
	if l.kind == tlog.KindIdleafDraft {
		return l.submitIdentity(ctx, entry)
	}
	return l.submitRekor(ctx, entry)
}

// submitRekor runs the hashedrekord flow: one POST, then the proof from
// the response's inclusion proof and checkpoint envelope.
func (l *Log) submitRekor(ctx context.Context, entry *tlog.Entry) ([]byte, error) {
	body, err := tlog.RekorV2Request(entry)
	if err != nil {
		return nil, err
	}
	respBody, err := l.post(ctx, submitPath, "application/json", body)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		LogIndex       json.RawMessage `json:"logIndex"`
		InclusionProof struct {
			Hashes     []string `json:"hashes"`
			Checkpoint struct {
				Envelope string `json:"envelope"`
			} `json:"checkpoint"`
		} `json:"inclusionProof"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("rekorlog: the response does not parse as a TransparencyLogEntry: %w", err)
	}
	index, err := parseLogIndex(parsed.LogIndex)
	if err != nil {
		return nil, fmt.Errorf("rekorlog: bad logIndex: %w", err)
	}
	path := make([][]byte, 0, len(parsed.InclusionProof.Hashes))
	for i, h := range parsed.InclusionProof.Hashes {
		b, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("rekorlog: inclusionProof.hashes[%d]: %w", i, err)
		}
		if len(b) != hashSize {
			return nil, fmt.Errorf("rekorlog: inclusionProof.hashes[%d] has %d bytes, expected %d", i, len(b), hashSize)
		}
		path = append(path, b)
	}
	envelope := parsed.InclusionProof.Checkpoint.Envelope
	if envelope == "" {
		return nil, errors.New("rekorlog: the response carries no checkpoint envelope")
	}
	note, err := tlog.ParseSignedNote([]byte(envelope))
	if err != nil {
		return nil, fmt.Errorf("rekorlog: the checkpoint envelope is not a signed note: %w", err)
	}
	cp, err := tlog.ParseCheckpoint(note.Text)
	if err != nil {
		return nil, fmt.Errorf("rekorlog: the envelope's checkpoint does not parse: %w", err)
	}
	if cp.Origin != l.opts.Origin {
		return nil, fmt.Errorf("rekorlog: the envelope's checkpoint has origin %q, expected %q", cp.Origin, l.opts.Origin)
	}
	if len(cp.Extensions) != 0 {
		// The TAP's proof format forbids extension lines, so a checkpoint
		// with them cannot be published.
		return nil, fmt.Errorf("rekorlog: the envelope's checkpoint has %d extension line(s), which a published proof cannot carry", len(cp.Extensions))
	}
	// rootHash and treeSize of the response are ignored: the envelope is
	// the authority, as rekor-tiles CLIENTS.md instructs clients.
	return tlog.BuildProof(entry.Extra, index, path, []byte(envelope)), nil
}

// submitIdentity runs the identity-log flow: the response body is a C2SP
// tlog-proof. When the proof has no extra line (the entry carried no
// name-value pairs) it gets one with the signature; a proof that already
// has an extra line is returned unchanged.
func (l *Log) submitIdentity(ctx context.Context, entry *tlog.Entry) ([]byte, error) {
	body, err := tlog.IdleafRequest(entry)
	if err != nil {
		return nil, err
	}
	proof, err := l.post(ctx, submitPath, "application/json", body)
	if err != nil {
		return nil, err
	}
	p, err := tlog.ParseProof(proof)
	if err != nil {
		return nil, fmt.Errorf("rekorlog: the identity log returned an invalid proof: %w", err)
	}
	if p.Extra != nil {
		return proof, nil
	}
	note := tlog.BuildSignedNote(p.Note.Text, p.Note.Sigs)
	return tlog.BuildProof(entry.Extra, p.Index, p.Path, note), nil
}

// post sends one POST with ctx and returns the body of a 2xx response;
// any other status is an error carrying the status and the body.
func (l *Log) post(ctx context.Context, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(l.opts.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("rekorlog: building the request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("rekorlog: POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("rekorlog: reading the response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("rekorlog: POST %s returned %d: %s", path, resp.StatusCode, truncate(respBody))
	}
	return respBody, nil
}

// parseLogIndex accepts a protojson uint64, which arrives as a JSON
// string, and a plain JSON number. A JSON null is neither.
func parseLogIndex(raw json.RawMessage) (uint64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, errors.New("the response has no logIndex")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		index, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("logIndex %q: %w", s, err)
		}
		return index, nil
	}
	var n uint64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	return 0, fmt.Errorf("logIndex %s is neither a string nor a number", raw)
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 512 {
		return s[:512] + "..."
	}
	return s
}
