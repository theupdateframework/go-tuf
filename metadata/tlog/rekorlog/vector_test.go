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

package rekorlog

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// Frozen production vectors from /tmp/opencode/tlog-live-vectors.txt,
// captured 2026-12-17 against log2025-1.rekor.sigstore.dev. These are the
// wire anchors: a corrupted transcription fails a signature or inclusion
// check, so the test confirms the embedded data.
const (
	// vectorRekorOrigin is the production origin.
	vectorRekorOrigin = "log2025-1.rekor.sigstore.dev"
	// vectorRekorSPKI is the trusted root's PKIX_ED25519 rawBytes for the
	// log2025-1 log key; the vkey carries the SPKI's last 32 bytes.
	vectorRekorSPKI = "MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244="
	// vectorRekorKeyID is the key ID on production checkpoints.
	vectorRekorKeyID = 0xcf119915
)

// vectorRekorResponse is a real 201 response to POST /api/v2/log/entries,
// verbatim (index 269478502, tree size 269478875).
const vectorRekorResponse = `{"logIndex":"269478502", "logId":{"keyId":"zxGZFVvd0FEmjR8WrFwMdcAJ9vtaY/QXf44Y1wUeP6A="}, "kindVersion":{"kind":"hashedrekord", "version":"0.0.2"}, "integratedTime":"0", "inclusionPromise":null, "inclusionProof":{"logIndex":"269478502", "rootHash":"9tj4XIX5fNmJkzcz4FEfKyjPobBX9RBaUylwcQNqdCo=", "treeSize":"269478875", "hashes":["3BoFygfjBB5693mlT3yzyGEa+nV8ZRKhfBM9pM9UjwY=", "ysr48cVzNXJ9bd1tp7v/gHR/6D2oolMujLdj/woKwKw=", "1L896Gc2erp+E6+WELF31sDWPsxdzVmsQ211O6Rh3JY=", "cJw/8ldM8uVosxnB+/UTajTwcEvmZo71JUTLuRsmu2E=", "I9EJZ07WZyoeS+q/QFBz1//HWu74H/inF6UlHXMcfAY=", "ac9EefvsC0BlfykWqk6xtFYtWGiVeV3cH3KNe4RxMwg=", "+6vBDeaDTJlxQs8Dg+dKdKZFxSbVkIBAWY/IT5vaBrQ=", "+JBg6XiZaXsAYJqAq4UipfSDTuGHCZQkVGJtXdP7oI8=", "OCs67Dlee1kRXG0LaSr952ACRH+r2ZjGkuQCoWWv/kk=", "WzFeqiY5q7VeUQABSuC1k6nagC7ZRX4OHiUGafBHyTs=", "adwGb8A+QEE52mcO0eWG6xA/y9Juan6lKijK8TGxpNI=", "CTBYlRtP3G3L7L8S+ebbo/g1AZvcKD6XB9I67sRuPwI=", "tnKDtAFxAzH7GrTJdKwBL1Gg09eXJAziMYmPFrx9LCM=", "bnNISDh6k6DyV+DXxLfzc1pspK1KjG6uScLuO9TvPXs=", "yV0BX6jkRIIa4s4LQ68sHjBubbK1Ua5k0kQD434UHGs=", "LdMQmtgXVdPzI+8A010NHawmhXbILXXqJtNlJX6pBSw=", "BbAKMNtvO9DBskv0M2MdBNeZ6Rdou7JL9buznhf+aPw=", "n/ygMS42hiX1mmU3T7FEORNOJSHcGXhYILi4UPlwtZg=", "Ud7BCCqDsNdSr/aITha7edXDgu9kHenDBWJpFSVbh10="], "checkpoint":{"envelope":"log2025-1.rekor.sigstore.dev\n269478875\n9tj4XIX5fNmJkzcz4FEfKyjPobBX9RBaUylwcQNqdCo=\n\n— log2025-1.rekor.sigstore.dev zxGZFfJ4kb0HI/ExqAppRVFdZY496OU85XeO6blWIZkKvarw3k0sxjlmoVnVusZnjaqEPcgOMB+H0gg/Rp69CK5pPAE=\n— witness.navigli.sunlight.geomys.org o+AP4gAAAABrJCSav7VLjqi82DQrnVAa0nBhHdTXE4hmoQk96Kl1SMETOpyUurCoodw4x3mPQ6sduZn7zypvasTXYTilWVusPHHeDQ==\n— witness.stagemole.eu Z/euoAAAAABrJCSaTef6cN4HCe5b0fwPuhBu6MTu3/FXd/w2/6yDkluW6XYuI8r3eATfeltLDs6m/Wo9cO2sfBXoeBxtWJ71TKu1Bw==\n— krabbel.ct.ipng.ch SxDb2AAAAABrJCSahajlQhRCLKUinxUZnER6WZvbDp4P1J7g35K8APBCfiTb4k3FHuz9zxzuUgz6dKYr1Cj3mzcEIym+QqzBwiitDg==\n— staging.witness.transparency.goog/ring-any-bells LhqNyQAAAABrJCSaZroh45zhEQNnsG5gdNaKPM3sPodLOuvpVBirrh4Yxo/5FAUMT3Q3+6BgQ5q0NPjUj/Hg5epvCQHkNFp6vbSLAw==\n"}}, "canonicalizedBody":"eyJhcGlWZXJzaW9uIjoiMC4wLjIiLCJraW5kIjoiaGFzaGVkcmVrb3JkIiwic3BlYyI6eyJoYXNoZWRSZWtvcmRWMDAyIjp7ImRhdGEiOnsiYWxnb3JpdGhtIjoiU0hBMl8yNTYiLCJkaWdlc3QiOiJLSVo1MUxKYWhnbHpNSUoyZzhzeVlKS3FnVzlyYVZkUUsrN1FTd203TndZPSJ9LCJzaWduYXR1cmUiOnsiY29udGVudCI6Ik1FWUNJUURhanNqZXVMYWNadlJyNlBlTWNzUms3YUhrR2trS0ExWEF2YXc2OVhQRGZBSWhBTDk1TC8xT001VGhhQUZZNXVuQjBtQUU5dXorcFMwaWZZMHM1V0hCU205ciIsInZlcmlmaWVyIjp7ImtleURldGFpbHMiOiJQS0lYX0VDRFNBX1AyNTZfU0hBXzI1NiIsInB1YmxpY0tleSI6eyJyYXdCeXRlcyI6Ik1Ga3dFd1lIS29aSXpqMENBUVlJS29aSXpqMERBUWNEUWdBRVV6Ly9kWXJHNVRUaGpEdGRHc3BGeDcrbEswY1pPWjV2S1IvOHUvL1NmTWVEb0ZKVXlGYXVWYkZxbGk1aG15SDJSZEhrcHZ6VG1hNktyMG5mekdzeGhnPT0ifX19fX19"}`

func TestRekorFrozenVector(t *testing.T) {
	// The log key, from the trusted root's SPKI, and its vkey.
	spki, err := base64.StdEncoding.DecodeString(vectorRekorSPKI)
	if err != nil {
		t.Fatalf("bad log SPKI: %v", err)
	}
	key := spki[len(spki)-32:]
	if tlog.ComputeKeyID(vectorRekorOrigin, tlog.SigTypeEd25519Note, key) != vectorRekorKeyID {
		t.Fatalf("the log key's key ID is not %08x", vectorRekorKeyID)
	}
	vk, err := tlog.ParseVKey(vkeyString(vectorRekorOrigin, tlog.SigTypeEd25519Note, key))
	if err != nil {
		t.Fatalf("ParseVKey: %v", err)
	}
	if !tlog.CheckKeyMaterial(vk) {
		t.Fatal("the log vkey is not supported key material")
	}
	if vk.KeyID != vectorRekorKeyID {
		t.Errorf("vkey key ID = %08x, want %08x", vk.KeyID, vectorRekorKeyID)
	}

	// The response, parsed the way the package parses it.
	var resp struct {
		LogIndex string `json:"logIndex"`
		LogID    struct {
			KeyID string `json:"keyId"`
		} `json:"logId"`
		InclusionProof struct {
			LogIndex   string   `json:"logIndex"`
			Hashes     []string `json:"hashes"`
			Checkpoint struct {
				Envelope string `json:"envelope"`
			} `json:"checkpoint"`
		} `json:"inclusionProof"`
		CanonicalizedBody string `json:"canonicalizedBody"`
	}
	if err := json.Unmarshal([]byte(vectorRekorResponse), &resp); err != nil {
		t.Fatalf("the frozen response does not parse: %v", err)
	}
	index, err := strconv.ParseUint(resp.LogIndex, 10, 64)
	if err != nil {
		t.Fatalf("bad logIndex %q: %v", resp.LogIndex, err)
	}
	var path [][]byte
	for i, h := range resp.InclusionProof.Hashes {
		b, err := base64.StdEncoding.DecodeString(h)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad path hash %d: %v", i, err)
		}
		path = append(path, b)
	}

	// The extra line is the entry's signature, from the canonicalized
	// body. rekor has been seen naming the kind key both hashedRekordV002
	// and hashedRekordV0_2, so accept either.
	rawBody, err := base64.StdEncoding.DecodeString(resp.CanonicalizedBody)
	if err != nil {
		t.Fatalf("bad canonicalizedBody: %v", err)
	}
	var body struct {
		Spec struct {
			HashedRekordV002 struct {
				Signature struct {
					Content string `json:"content"`
				} `json:"signature"`
			} `json:"hashedRekordV002"`
			HashedRekordV0Und2 struct {
				Signature struct {
					Content string `json:"content"`
				} `json:"signature"`
			} `json:"hashedRekordV0_2"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(rawBody, &body); err != nil {
		t.Fatalf("the canonicalized body does not parse: %v", err)
	}
	content := body.Spec.HashedRekordV002.Signature.Content
	if content == "" {
		content = body.Spec.HashedRekordV0Und2.Signature.Content
	}
	if content == "" {
		t.Fatal("the canonicalized body has no signature")
	}
	extra, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		t.Fatalf("bad signature content: %v", err)
	}
	// The signature verifies over the body's digest under the body's key.
	var bodyFull struct {
		Spec struct {
			HashedRekordV002 struct {
				Data struct {
					Digest string `json:"digest"`
				} `json:"data"`
				Signature struct {
					Verifier struct {
						PublicKey struct {
							RawBytes string `json:"rawBytes"`
						} `json:"publicKey"`
					} `json:"verifier"`
				} `json:"signature"`
			} `json:"hashedRekordV002"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(rawBody, &bodyFull); err != nil {
		t.Fatalf("the canonicalized body does not parse: %v", err)
	}
	digest, err := base64.StdEncoding.DecodeString(bodyFull.Spec.HashedRekordV002.Data.Digest)
	if err != nil {
		t.Fatalf("bad digest in the canonicalized body: %v", err)
	}
	subSPKI, err := base64.StdEncoding.DecodeString(bodyFull.Spec.HashedRekordV002.Signature.Verifier.PublicKey.RawBytes)
	if err != nil {
		t.Fatalf("bad submitter SPKI: %v", err)
	}
	subParsed, err := x509.ParsePKIXPublicKey(subSPKI)
	if err != nil {
		t.Fatalf("bad submitter key: %v", err)
	}
	subPub, ok := subParsed.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("the canonicalized body's submitter key is not ECDSA")
	}
	if !ecdsa.VerifyASN1(subPub, digest, extra) {
		t.Fatal("the canonicalized body's signature does not verify over its digest")
	}

	// Assemble the proof the way Submit does, and parse it back.
	proof := tlog.BuildProof(extra, index, path, []byte(resp.InclusionProof.Checkpoint.Envelope))
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Checkpoint.Origin != vectorRekorOrigin {
		t.Errorf("checkpoint origin = %q, want %q", p.Checkpoint.Origin, vectorRekorOrigin)
	}
	if p.Checkpoint.Size != 269478875 {
		t.Errorf("checkpoint size = %d, want 269478875", p.Checkpoint.Size)
	}
	if p.Index != 269478502 {
		t.Errorf("proof index = %d, want 269478502", p.Index)
	}
	if len(p.Path) != 19 {
		t.Errorf("path has %d hashes, want 19", len(p.Path))
	}
	if len(p.Checkpoint.Extensions) != 0 {
		t.Errorf("checkpoint has %d extension lines, want 0", len(p.Checkpoint.Extensions))
	}
	if len(p.Note.Sigs) != 5 {
		t.Errorf("note has %d signature lines, want 5 (log and 4 witnesses)", len(p.Note.Sigs))
	}

	// logId.keyId is the full 32-byte key ID hash; its first 4 bytes are
	// the note line's key ID.
	logID, err := base64.StdEncoding.DecodeString(resp.LogID.KeyID)
	if err != nil || len(logID) != 32 {
		t.Fatalf("bad logId.keyId: %v", err)
	}
	wantID := []byte{byte(vk.KeyID >> 24), byte(vk.KeyID >> 16), byte(vk.KeyID >> 8), byte(vk.KeyID)}
	if string(logID[:4]) != string(wantID) {
		t.Errorf("logId.keyId starts %x, want the note key ID %x", logID[:4], wantID)
	}

	// (a) The note's log signature line verifies with the real log key.
	var logSig *tlog.NoteSig
	for i := range p.Note.Sigs {
		if p.Note.Sigs[i].Name == vectorRekorOrigin && p.Note.Sigs[i].KeyID == vk.KeyID {
			logSig = &p.Note.Sigs[i]
		}
	}
	if logSig == nil {
		t.Fatal("the note has no signature line for the log key")
	}
	if err := tlog.VerifyNoteSignature(vk, p.Note, p.Checkpoint, *logSig, time.Now(), false); err != nil {
		t.Errorf("the log signature does not verify: %v", err)
	}
	// The witness lines are timestamped cosignatures; their shape is the
	// one the TAP's proof format carries.
	for _, sig := range p.Note.Sigs {
		if sig.Name == vectorRekorOrigin {
			continue
		}
		if len(sig.Body) != 8+ed25519.SignatureSize {
			t.Errorf("witness %q cosignature body is %d bytes, want %d", sig.Name, len(sig.Body), 8+ed25519.SignatureSize)
		}
	}

	// (b) Inclusion of LeafHash(canonicalizedBody) at logIndex, against
	// the path, the tree size and the checkpoint's root hash.
	leaf := tlog.LeafHash(rawBody)
	if err := tlog.VerifyInclusion(leaf, p.Index, p.Checkpoint.Size, p.Path, p.Checkpoint.RootHash); err != nil {
		t.Errorf("inclusion does not verify: %v", err)
	}
}
