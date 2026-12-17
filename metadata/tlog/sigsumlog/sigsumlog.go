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

// Package sigsumlog implements tlog.Log against a Sigsum log protocol v1
// log. It adds the leaf, waits until the log commits it and a signed tree
// head that includes it, and converts the tree head into a C2SP checkpoint
// note. The conversion is byte-exact: a sigsum tree head is signed over
// origin\nsize\nbase64(root)\n (log.md section 2.2.2) and a sigsum
// cosignature over the same five lines as a c2sp.org/tlog-cosignature
// Ed25519 message (log.md section 2.2.3).
package sigsumlog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// treeNamePrefix is the fixed origin prefix of the sigsum protocol.
const treeNamePrefix = "sigsum.org/v1/tree/"

// Defaults per the protocol's latency on live logs.
const (
	defaultTimeout   = 30 * time.Second
	defaultPoll      = 3 * time.Second
	defaultDeadline  = 2 * time.Minute
	maxResponseBytes = 8 << 20
)

// Witness maps a live sigsum cosignature to the witness as listed in
// root's transparency_log field. The name is the vkey name; a cosignature
// matches by SHA-256(Key) equal to its key hash.
type Witness struct {
	Name string
	Key  ed25519.PublicKey
}

// Options configures a sigsum v1 log.
type Options struct {
	BaseURL      string            // e.g. "https://test.sigsum.org/barreleye"
	LogKey       ed25519.PublicKey // the log's 32-byte key
	Witnesses    []Witness         // cosignature conversion; may be empty
	Client       *http.Client      // default: 30 s timeout
	PollInterval time.Duration     // default 3 s
	// Deadline bounds the whole submission, from the first add-leaf to the
	// last poll (default 2 m). At the deadline a held inclusion proof is
	// returned even when witnesses are missing, and without one the last
	// error is.
	Deadline time.Duration
	// Now overrides the clock the deadline is measured against; default
	// time.Now. Tests set it to a controllable clock.
	Now func() time.Time
}

// Log implements tlog.Log for one sigsum v1 log.
type Log struct {
	opts   Options
	client *http.Client
	origin string
	now    func() time.Time
}

// New returns a log for opts. The origin is derived from the log key.
func New(opts Options) (*Log, error) {
	if opts.BaseURL == "" {
		return nil, errors.New("sigsumlog: BaseURL is empty")
	}
	if len(opts.LogKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("sigsumlog: the log key has %d bytes, expected %d", len(opts.LogKey), ed25519.PublicKeySize)
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = defaultPoll
	}
	if opts.Deadline <= 0 {
		opts.Deadline = defaultDeadline
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	for _, w := range opts.Witnesses {
		if w.Name == "" {
			return nil, errors.New("sigsumlog: a witness has no name")
		}
		if len(w.Key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("sigsumlog: witness %q has a %d-byte key, expected %d", w.Name, len(w.Key), ed25519.PublicKeySize)
		}
	}
	sum := sha256.Sum256(opts.LogKey)
	return &Log{
		opts:   opts,
		client: client,
		origin: treeNamePrefix + hex.EncodeToString(sum[:]),
		now:    now,
	}, nil
}

// Kind returns the log's kind.
func (l *Log) Kind() string { return tlog.KindSigsumV1 }

// Origin returns sigsum.org/v1/tree/HEX(SHA-256(LogKey)).
func (l *Log) Origin() string { return l.origin }

// treeHead is a verified get-tree-head response.
type treeHead struct {
	size   uint64
	root   []byte
	sig    []byte
	cosigs []treeCosig
}

// treeCosig is one cosignature line of a tree head.
type treeCosig struct {
	keyHash   []byte // 32 bytes: SHA-256 of the witness's public key
	timestamp int64
	sig       []byte // 64 bytes
}

// headProof is a tree head with the inclusion proof of one leaf in it.
type headProof struct {
	head  *treeHead
	index uint64
	path  [][]byte
}

// Submit adds the entry and waits for a tree head that includes it and
// satisfies the witnesses. One deadline, computed once at entry, bounds
// everything: the add-leaf retries and the poll loop. A get-tree-head or
// get-inclusion error during the polling does not end the submission; the
// loop keeps polling until the deadline and reports the last error only if
// the leaf never appeared. At the deadline the held proof is returned when
// the leaf is included, even with witnesses missing: Submitter.LogFile
// re-verifies the threshold and fails the publish if it is unmet.
func (l *Log) Submit(ctx context.Context, entry *tlog.Entry) ([]byte, error) {
	deadline := l.now().Add(l.opts.Deadline)
	if err := l.addLeaf(ctx, entry, deadline); err != nil {
		return nil, err
	}
	var best *headProof
	var lastErr error
	for {
		head, err := l.getTreeHead(ctx)
		if err != nil {
			lastErr = fmt.Errorf("sigsumlog: get-tree-head: %w", err)
		} else if index, path, included, err := l.inclusion(ctx, head, entry.LeafHash); err != nil {
			lastErr = err
		} else if included {
			best = &headProof{head: head, index: index, path: path}
			if l.witnessesComplete(head) {
				return l.buildProof(best, entry.Extra), nil
			}
		}
		if !l.now().Before(deadline) {
			break
		}
		if err := l.sleep(ctx, l.opts.PollInterval); err != nil {
			return nil, err
		}
	}
	if best != nil {
		return l.buildProof(best, entry.Extra), nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("sigsumlog: the leaf did not appear in a tree head within %s", l.opts.Deadline)
}

// sleep waits for d, or returns early when ctx is done.
func (l *Log) sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// addLeaf posts the add-leaf request until the log commits the leaf, or
// until deadline passes. The body is key=value lines: url.Values would
// join the pairs with '&', which the log answers with 400 unexpected EOF.
func (l *Log) addLeaf(ctx context.Context, entry *tlog.Entry, deadline time.Time) error {
	e := sha256.Sum256(entry.Statement)
	pub, err := submitterKeyHex(entry.SubmitterKey)
	if err != nil {
		return err
	}
	if len(entry.Extra) != ed25519.SignatureSize {
		return fmt.Errorf("sigsumlog: the entry signature has %d bytes, expected %d", len(entry.Extra), ed25519.SignatureSize)
	}
	body := "message=" + hex.EncodeToString(e[:]) +
		"\nsignature=" + hex.EncodeToString(entry.Extra) +
		"\npublic_key=" + pub + "\n"
	for {
		status, respBody, err := l.post(ctx, "/add-leaf", []byte(body))
		if err != nil {
			return err
		}
		switch status {
		case http.StatusOK:
			return nil
		case http.StatusAccepted:
			// Accepted but not committed: the log will include the leaf in
			// a later tree head.
			if !l.now().Before(deadline) {
				return fmt.Errorf("sigsumlog: the log did not commit the leaf within %s", l.opts.Deadline)
			}
			if err := l.sleep(ctx, l.opts.PollInterval); err != nil {
				return err
			}
		case http.StatusTooManyRequests:
			return fmt.Errorf("sigsumlog: the log rate-limited the submission (HTTP 429): %s", truncate(respBody))
		default:
			return fmt.Errorf("sigsumlog: add-leaf returned %d: %s", status, truncate(respBody))
		}
	}
}

// submitterKeyHex returns the submitter key's keyval.public re-encoded, so
// the request's case matches the log's canonical form.
func submitterKeyHex(key *metadata.Key) (string, error) {
	if key == nil {
		return "", errors.New("sigsumlog: the entry has no submitter key")
	}
	raw, err := hex.DecodeString(key.Value.PublicKey)
	if err != nil {
		return "", fmt.Errorf("sigsumlog: the submitter key's keyval.public is not hex: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return "", fmt.Errorf("sigsumlog: the submitter key has %d bytes, expected %d", len(raw), ed25519.PublicKeySize)
	}
	return hex.EncodeToString(raw), nil
}

// getTreeHead fetches and verifies one tree head. The signature is checked
// before anything else, so no proof is ever built from an unverified head.
func (l *Log) getTreeHead(ctx context.Context) (*treeHead, error) {
	status, body, err := l.get(ctx, "/get-tree-head")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("returned %d: %s", status, truncate(body))
	}
	head, err := parseTreeHead(body)
	if err != nil {
		return nil, err
	}
	text := tlog.BuildCheckpointText(l.origin, head.size, head.root)
	if !ed25519.Verify(l.opts.LogKey, []byte(text), head.sig) {
		return nil, fmt.Errorf("the tree head signature does not verify under the log key")
	}
	return head, nil
}

// parseTreeHead parses the key=value line format of get-tree-head.
func parseTreeHead(body []byte) (*treeHead, error) {
	head := &treeHead{}
	sizeSeen := false
	cosigKeys := make(map[string]bool)
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("get-tree-head: line %q is not key=value", line)
		}
		switch key {
		case "size":
			size, err := tlog.ParseDecimal(value, 63)
			if err != nil {
				return nil, fmt.Errorf("get-tree-head: bad size %q: %w", value, err)
			}
			head.size = size
			sizeSeen = true
		case "root_hash":
			root, err := hex.DecodeString(value)
			if err != nil || len(root) != sha256.Size {
				return nil, fmt.Errorf("get-tree-head: bad root_hash %q", value)
			}
			head.root = root
		case "signature":
			sig, err := hex.DecodeString(value)
			if err != nil || len(sig) != ed25519.SignatureSize {
				return nil, fmt.Errorf("get-tree-head: bad signature %q", value)
			}
			head.sig = sig
		case "cosignature":
			c, err := parseCosignature(value)
			if err != nil {
				return nil, fmt.Errorf("get-tree-head: %w", err)
			}
			if cosigKeys[string(c.keyHash)] {
				return nil, fmt.Errorf("get-tree-head: two cosignatures with key hash %x", c.keyHash)
			}
			cosigKeys[string(c.keyHash)] = true
			head.cosigs = append(head.cosigs, *c)
		}
	}
	if !sizeSeen {
		return nil, errors.New("get-tree-head: the response has no size")
	}
	if head.root == nil || head.sig == nil {
		return nil, errors.New("get-tree-head: the response has no root_hash or signature")
	}
	return head, nil
}

// parseCosignature parses "<key hash> <decimal timestamp> <hex sig>". The
// timestamp follows the strict decimal grammar and cannot exceed 2^63-1,
// so it fits the int64 the body encoding carries it as.
func parseCosignature(value string) (*treeCosig, error) {
	fields := strings.Fields(value)
	if len(fields) != 3 {
		return nil, fmt.Errorf("cosignature %q is not <key hash> <timestamp> <signature>", value)
	}
	keyHash, err := hex.DecodeString(fields[0])
	if err != nil || len(keyHash) != sha256.Size {
		return nil, fmt.Errorf("cosignature has bad key hash %q", fields[0])
	}
	ts, err := tlog.ParseDecimal(fields[1], 63)
	if err != nil {
		return nil, fmt.Errorf("cosignature has bad timestamp %q: %w", fields[1], err)
	}
	sig, err := hex.DecodeString(fields[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("cosignature has bad signature %q", fields[2])
	}
	return &treeCosig{keyHash: keyHash, timestamp: int64(ts), sig: sig}, nil
}

// inclusion returns the proof of leafHash in head. A head of size 1 is
// checked locally (log.md section 3.2): the leaf is included if its hash
// equals the root, at index 0 with an empty path. A 404 means the leaf is
// not in that tree, which the caller answers with a newer head.
func (l *Log) inclusion(ctx context.Context, head *treeHead, leafHash []byte) (uint64, [][]byte, bool, error) {
	if head.size == 0 {
		return 0, nil, false, nil
	}
	if head.size == 1 {
		if string(leafHash) == string(head.root) {
			return 0, nil, true, nil
		}
		return 0, nil, false, nil
	}
	index, path, included, err := l.fetchInclusionProof(ctx, head.size, leafHash)
	return index, path, included, err
}

// fetchInclusionProof gets the proof of leafHash in a tree of size. It
// returns the leaf index through the parsed body and reports inclusion.
func (l *Log) fetchInclusionProof(ctx context.Context, size uint64, leafHash []byte) (uint64, [][]byte, bool, error) {
	url := fmt.Sprintf("/get-inclusion-proof/%d/%s", size, hex.EncodeToString(leafHash))
	status, body, err := l.get(ctx, url)
	if err != nil {
		return 0, nil, false, err
	}
	if status == http.StatusNotFound {
		return 0, nil, false, nil
	}
	if status != http.StatusOK {
		return 0, nil, false, fmt.Errorf("sigsumlog: GET %s returned %d: %s", url, status, truncate(body))
	}
	index, path, err := parseInclusionProof(body)
	if err != nil {
		return 0, nil, false, fmt.Errorf("sigsumlog: %w", err)
	}
	return index, path, true, nil
}

// parseInclusionProof parses the leaf_index and node_hash lines.
func parseInclusionProof(body []byte) (uint64, [][]byte, error) {
	var index uint64
	var indexSeen bool
	var path [][]byte
	for _, line := range strings.Split(string(body), "\n") {
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return 0, nil, fmt.Errorf("get-inclusion-proof: line %q is not key=value", line)
		}
		switch key {
		case "leaf_index":
			n, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return 0, nil, fmt.Errorf("get-inclusion-proof: bad leaf_index %q", value)
			}
			index, indexSeen = n, true
		case "node_hash":
			h, err := hex.DecodeString(value)
			if err != nil || len(h) != sha256.Size {
				return 0, nil, fmt.Errorf("get-inclusion-proof: bad node_hash %q", value)
			}
			path = append(path, h)
		}
	}
	if !indexSeen {
		return 0, nil, errors.New("get-inclusion-proof: the response has no leaf_index")
	}
	return index, path, nil
}

// witnessesComplete reports whether every listed witness has a cosignature
// on the head. With no witnesses listed it is trivially true.
func (l *Log) witnessesComplete(head *treeHead) bool {
	for _, w := range l.opts.Witnesses {
		if !headHasCosig(head, w.Key) {
			return false
		}
	}
	return true
}

// headHasCosig reports whether the head carries a cosignature by the key.
func headHasCosig(head *treeHead, key ed25519.PublicKey) bool {
	sum := sha256.Sum256(key)
	for _, c := range head.cosigs {
		if string(c.keyHash) == string(sum[:]) {
			return true
		}
	}
	return false
}

// buildProof converts the tree head into a signed note and wraps it with
// the inclusion proof. The log's line is a type 0x01 note signature whose
// body is the tree head's 64-byte signature; each cosignature matching a
// listed witness becomes a type 0x04 line with body = 8-byte big-endian
// timestamp || signature. A cosignature is converted only when it verifies
// under the configured witness key: a line that would fail verification
// cannot count toward the threshold, so it is dropped (LogFile re-verifies
// the threshold either way). Unmapped cosignatures are dropped too.
func (l *Log) buildProof(hp *headProof, extra []byte) []byte {
	head := hp.head
	text := tlog.BuildCheckpointText(l.origin, head.size, head.root)
	sigs := []tlog.NoteSig{{
		Name:  l.origin,
		KeyID: tlog.ComputeKeyID(l.origin, tlog.SigTypeEd25519Note, l.opts.LogKey),
		Body:  head.sig,
	}}
	for _, c := range head.cosigs {
		for _, w := range l.opts.Witnesses {
			sum := sha256.Sum256(w.Key)
			if string(sum[:]) != string(c.keyHash) {
				continue
			}
			msg, err := tlog.Ed25519CosignatureMessage(l.origin, head.size, head.root, nil, uint64(c.timestamp))
			if err != nil || !ed25519.Verify(w.Key, msg, c.sig) {
				break
			}
			sigs = append(sigs, tlog.NoteSig{
				Name:  w.Name,
				KeyID: tlog.ComputeKeyID(w.Name, tlog.SigTypeEd25519Cosign, w.Key),
				Body:  binary.BigEndian.AppendUint64(nil, uint64(c.timestamp)),
			})
			last := &sigs[len(sigs)-1]
			last.Body = append(last.Body, c.sig...)
			break
		}
	}
	note := tlog.BuildSignedNote(text, sigs)
	return tlog.BuildProof(extra, hp.index, hp.path, note)
}

// get issues one GET with ctx against the log's base URL.
func (l *Log) get(ctx context.Context, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(l.opts.BaseURL, "/")+path, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("sigsumlog: building the request: %w", err)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("sigsumlog: GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("sigsumlog: reading the response: %w", err)
	}
	return resp.StatusCode, body, nil
}

// post issues one POST with ctx and the exact body bytes.
func (l *Log) post(ctx context.Context, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(l.opts.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("sigsumlog: building the request: %w", err)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("sigsumlog: POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return 0, nil, fmt.Errorf("sigsumlog: reading the response: %w", err)
	}
	return resp.StatusCode, respBody, nil
}

func truncate(b []byte) string {
	s := string(b)
	if len(s) > 512 {
		return s[:512] + "..."
	}
	return s
}
