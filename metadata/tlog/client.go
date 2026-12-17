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
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// DefaultProofMaxBytes is the default size limit P for a proof. A P of
// 64 KB leaves room for the post-quantum proof sizes.
const DefaultProofMaxBytes = 64 * 1024

// A Client verifies proofs for one trusted root configuration and owns the
// I/O policy: where proofs come from, the size limit, and the
// stored-proof retry. Construction never fails on the root's
// transparency_log field: an invalid field is carried by the client, which
// reports it through TrustedRootErr, keeps Enabled false, and refuses
// VerifyFile, so the updater can keep updating root while it cannot use
// snapshot or targets metadata.
type Client struct {
	cfg      *Config
	fieldErr error

	verifier *Verifier

	fetch  ProofFetcher
	stored ProofStore

	maxBytes     int64
	rejectFuture bool
	allowance    time.Duration
}

// ProofFetcher downloads a proof file by its repository-relative name
// ("tlog/HEX(S).tlog-proof"), reading at most maxBytes.
type ProofFetcher func(ctx context.Context, name string, maxBytes int64) ([]byte, error)

// ProofStore reads a stored proof by name. Return nil, false when absent.
type ProofStore func(ctx context.Context, name string) ([]byte, bool)

// A ClientOption configures a Client.
type ClientOption func(*Client)

// NewClient builds a client over root's transparency_log configuration.
// It errors on nil arguments and on a non-positive WithProofMaxBytes: a
// root whose field is invalid yields a client that carries the error (see
// TrustedRootErr).
func NewClient(root *metadata.RootType, fetch ProofFetcher, stored ProofStore,
	opts ...ClientOption) (*Client, error) {
	if root == nil {
		return nil, errors.New("tlog: nil root metadata")
	}
	if fetch == nil {
		return nil, errors.New("tlog: nil proof fetcher")
	}
	cfg, err := NewConfig(root)
	c := &Client{
		cfg:       cfg,
		fieldErr:  err,
		fetch:     fetch,
		stored:    stored,
		maxBytes:  DefaultProofMaxBytes,
		allowance: cosignatureFutureAllowance,
	}
	for _, opt := range opts {
		opt(c)
	}
	if c.maxBytes <= 0 {
		return nil, fmt.Errorf("tlog: proof max bytes %d is not positive", c.maxBytes)
	}
	c.verifier = NewVerifier(cfg)
	c.verifier.rejectFuture = c.rejectFuture
	c.verifier.allowance = c.allowance
	return c, nil
}

// WithProofMaxBytes sets P, the size limit for a proof download
// (default 64 KiB). A non-positive n fails NewClient.
func WithProofMaxBytes(n int64) ClientOption {
	return func(c *Client) { c.maxBytes = n }
}

// WithRejectFutureCosignatures rejects cosignature timestamps later than
// now plus the allowance (TAP "MAY").
func WithRejectFutureCosignatures(allowance time.Duration) ClientOption {
	return func(c *Client) {
		c.rejectFuture = true
		c.allowance = allowance
	}
}

// Enabled reports whether logging is on for the current configuration.
func (c *Client) Enabled() bool {
	return c.fieldErr == nil && c.cfg.Enabled()
}

// TrustedRootErr returns nil when the trusted root's field is valid or
// absent, and the validation error when it is invalid. It is the updater's
// gate for snapshot and targets metadata.
func (c *Client) TrustedRootErr() error {
	return c.fieldErr
}

// CheckNewRoot applies the TAP step after 5.3.5 to a candidate root that
// otherwise verified. It errors when the new root's field is invalid, or
// when the new root drops the field while the old had it.
func (c *Client) CheckNewRoot(prev, next *metadata.RootType) error {
	if next == nil {
		return errors.New("tlog: nil candidate root")
	}
	if prev != nil && prev.TransparencyLog != nil && next.TransparencyLog == nil {
		return fmt.Errorf("%w: step after 5.3.5 (root transition): root version %d removes transparency_log, which version %d has",
			ErrInvalidField, next.Version, prev.Version)
	}
	if _, err := NewConfig(next); err != nil {
		return err
	}
	return nil
}

// AdoptRoot switches to the accepted root's configuration, resetting any
// proof verified under the previous one.
func (c *Client) AdoptRoot(root *metadata.RootType) error {
	if root == nil {
		return errors.New("tlog: nil root metadata")
	}
	cfg, err := NewConfig(root)
	if err != nil {
		return err
	}
	c.cfg = cfg
	c.fieldErr = nil
	c.verifier = NewVerifier(cfg)
	c.verifier.rejectFuture = c.rejectFuture
	c.verifier.allowance = c.allowance
	return nil
}

// VerifyFile runs TAP proof verification steps 1 to 7 for one metadata
// file: build the statement (step 1, including the path checks), obtain
// the proof (step 2: stored first, then fetched; a stored proof that fails
// any later step is retried once from the fetcher), and verify it. On
// success it returns the accepted proof bytes so the caller can store
// them. It takes the file bytes and computes D itself, which keeps callers
// from re-hashing mistakes.
//
// With logging disabled it returns (nil, nil). With an invalid field it
// returns the carried error.
func (c *Client) VerifyFile(ctx context.Context, path string, version int64,
	fileBytes []byte) (proof []byte, err error) {
	if c.fieldErr != nil {
		return nil, c.fieldErr
	}
	if !c.cfg.Enabled() {
		return nil, nil
	}
	// Step 1: build the statement and compute S.
	digest := sha256.Sum256(fileBytes)
	statement, err := BuildStatement(path, version, digest[:])
	if err != nil {
		return nil, fmt.Errorf("%w: step 1 (build the statement): %w", ErrNotLogged, err)
	}
	statementDigest := StatementDigest(statement)
	name := ProofName(statementDigest)
	verify := func(proof []byte) error {
		return c.verifier.Verify(statement, path, version, digest[:], proof)
	}
	// Step 2: stored first, then fetch, verifying once more on failure.
	// The TAP's P bounds stored proofs too: an over-long one is treated as
	// absent, so the fetch is tried instead.
	if c.stored != nil {
		if storedProof, ok := c.stored(ctx, name); ok && int64(len(storedProof)) <= c.maxBytes {
			if err := verify(storedProof); err == nil {
				return storedProof, nil
			}
		}
	}
	proof, err = c.fetch(ctx, name, c.maxBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: step 2 (fetch %s): %w", ErrNotLogged, name, err)
	}
	if err := verify(proof); err != nil {
		return nil, err
	}
	return proof, nil
}
