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
	"crypto/ed25519"
	"encoding/binary"
	"testing"
	"time"
)

// cosignExample is the example input of c2sp.org/tlog-cosignature.
var cosignExample = struct {
	origin     string
	size       uint64
	rootHash   string
	extensions []string
	timestamp  int64
}{
	origin:    "example.com/behind-the-sofa",
	size:      20852163,
	rootHash:  "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=",
	timestamp: 1679315147,
}

func TestEd25519CosignatureMessageSpecExample(t *testing.T) {
	rootHash, err := decodeCanonicalBase64(cosignExample.rootHash)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Ed25519CosignatureMessage(cosignExample.origin, cosignExample.size, rootHash, nil, uint64(cosignExample.timestamp))
	if err != nil {
		t.Fatal(err)
	}
	want := "cosignature/v1\n" +
		"time 1679315147\n" +
		"example.com/behind-the-sofa\n" +
		"20852163\n" +
		"CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n"
	if string(msg) != want {
		t.Errorf("message =\n%q\nwant\n%q", msg, want)
	}
	// Extensions are appended after the root hash line.
	msg, err = Ed25519CosignatureMessage(cosignExample.origin, cosignExample.size, rootHash, []string{"ext-1", "ext 2"}, uint64(cosignExample.timestamp))
	if err != nil {
		t.Fatal(err)
	}
	want += "ext-1\next 2\n"
	if string(msg) != want {
		t.Errorf("message with extensions =\n%q\nwant\n%q", msg, want)
	}
}

func TestMLDSA44CosignatureMessageLayout(t *testing.T) {
	rootHash, _ := decodeCanonicalBase64(cosignExample.rootHash)
	msg, err := MLDSA44CosignatureMessage("witness.example.org", 1679315147, cosignExample.origin, 0, cosignExample.size, rootHash)
	if err != nil {
		t.Fatal(err)
	}

	want := []byte("subtree/v1\n\x00")
	want = append(want, byte(len("witness.example.org")))
	want = append(want, "witness.example.org"...)
	want = binary.BigEndian.AppendUint64(want, 1679315147)
	want = append(want, byte(len(cosignExample.origin)))
	want = append(want, cosignExample.origin...)
	want = binary.BigEndian.AppendUint64(want, 0)                  // start
	want = binary.BigEndian.AppendUint64(want, cosignExample.size) // end
	want = append(want, rootHash...)

	if !bytes.Equal(msg, want) {
		t.Errorf("message =\n%x\nwant\n%x", msg, want)
	}
	// Spot-check the fields byte by byte.
	if msg[12] != 19 {
		t.Errorf("cosigner name length = %d", msg[12])
	}
	if got := binary.BigEndian.Uint64(msg[32:40]); got != 1679315147 {
		t.Errorf("timestamp = %d", got)
	}
	if msg[40] != byte(len(cosignExample.origin)) {
		t.Errorf("origin length = %d", msg[40])
	}
	if got := binary.BigEndian.Uint64(msg[41+len(cosignExample.origin) : 49+len(cosignExample.origin)]); got != 0 {
		t.Errorf("start = %d", got)
	}
	if got := binary.BigEndian.Uint64(msg[49+len(cosignExample.origin) : 57+len(cosignExample.origin)]); got != cosignExample.size {
		t.Errorf("end = %d", got)
	}
	if !bytes.Equal(msg[len(msg)-32:], rootHash) {
		t.Errorf("hash mismatch at the end of the message")
	}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	rootHash, _ := decodeCanonicalBase64(cosignExample.rootHash)
	cp := &Checkpoint{Origin: cosignExample.origin, Size: cosignExample.size, RootHash: rootHash}
	text := BuildCheckpointText(cp.Origin, cp.Size, cp.RootHash)
	note := &SignedNote{Text: text}
	now := time.Now()

	// Type 0x01: Ed25519 over the note text.
	pub, priv := newEd25519Key(t)
	logKey := parseTestVKey(t, "log.example.com", SigTypeEd25519Note, pub)
	sig := ed25519.Sign(priv, []byte(text))
	sigLine := NoteSig{Name: logKey.Name, KeyID: logKey.KeyID, Body: sig}
	if err := VerifyNoteSignature(logKey, note, cp, sigLine, now, false); err != nil {
		t.Errorf("0x01 round trip: %v", err)
	}
	if err := VerifyNoteSignature(logKey, note, cp, NoteSig{sigLine.Name, sigLine.KeyID, append(sig, 0)}, now, false); err == nil {
		t.Errorf("tampered 0x01 signature was accepted")
	}

	// Type 0x04: Ed25519 checkpoint cosignature with a timestamp.
	wpub, wpriv := newEd25519Key(t)
	wkey := parseTestVKey(t, "witness.example.org", SigTypeEd25519Cosign, wpub)
	ts := now.Unix()
	body := make([]byte, 8)
	binary.BigEndian.PutUint64(body, uint64(ts))
	msg, err := Ed25519CosignatureMessage(cp.Origin, cp.Size, cp.RootHash, cp.Extensions, uint64(ts))
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, ed25519.Sign(wpriv, msg)...)
	cosign := NoteSig{Name: wkey.Name, KeyID: wkey.KeyID, Body: body}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, false); err != nil {
		t.Errorf("0x04 round trip: %v", err)
	}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, true); err != nil {
		t.Errorf("current 0x04 cosignature rejected as future: %v", err)
	}

	// Type 0x06: ML-DSA-44 checkpoint cosignature with a timestamp.
	mpub, mpriv := newMLDSA44Key(t)
	mkey := parseTestVKey(t, "witness.example.net", SigTypeMLDSA44Cosign, mpub.Bytes())
	mmsg, err := MLDSA44CosignatureMessage(mkey.Name, uint64(ts), cp.Origin, 0, cp.Size, cp.RootHash)
	if err != nil {
		t.Fatal(err)
	}
	msig, err := mpriv.Sign(nil, mmsg, nil)
	if err != nil {
		t.Fatalf("mldsa Sign: %v", err)
	}
	if len(msig) != mldsa44SigSize {
		t.Fatalf("ML-DSA-44 signature is %d bytes", len(msig))
	}
	mbody := make([]byte, 8)
	binary.BigEndian.PutUint64(mbody, uint64(ts))
	mbody = append(mbody, msig...)
	mcosign := NoteSig{Name: mkey.Name, KeyID: mkey.KeyID, Body: mbody}
	if err := VerifyNoteSignature(mkey, note, cp, mcosign, now, false); err != nil {
		t.Errorf("0x06 round trip: %v", err)
	}

	// A cosignature for the wrong origin does not verify.
	other := &Checkpoint{Origin: "other.example.com", Size: cp.Size, RootHash: cp.RootHash}
	if err := VerifyNoteSignature(wkey, note, other, cosign, now, false); err == nil {
		t.Errorf("0x04 cosignature accepted for a different origin")
	}
}

func TestCosignatureFutureTimestamp(t *testing.T) {
	rootHash, _ := decodeCanonicalBase64(cosignExample.rootHash)
	cp := &Checkpoint{Origin: cosignExample.origin, Size: cosignExample.size, RootHash: rootHash}
	text := BuildCheckpointText(cp.Origin, cp.Size, cp.RootHash)
	note := &SignedNote{Text: text}
	now := time.Now()

	pub, priv := newEd25519Key(t)
	wkey := parseTestVKey(t, "witness.example.org", SigTypeEd25519Cosign, pub)

	// One hour in the future: rejected with the option, accepted without.
	ts := now.Add(time.Hour).Unix()
	body := make([]byte, 8)
	binary.BigEndian.PutUint64(body, uint64(ts))
	msg, err := Ed25519CosignatureMessage(cp.Origin, cp.Size, cp.RootHash, cp.Extensions, uint64(ts))
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, ed25519.Sign(priv, msg)...)
	cosign := NoteSig{Name: wkey.Name, KeyID: wkey.KeyID, Body: body}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, true); err == nil {
		t.Errorf("future cosignature accepted with rejectFuture")
	}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, false); err != nil {
		t.Errorf("future cosignature rejected without the option: %v", err)
	}

	// Slightly in the future but inside the allowance: accepted.
	ts = now.Add(time.Second).Unix()
	body = make([]byte, 8)
	binary.BigEndian.PutUint64(body, uint64(ts))
	msg, err = Ed25519CosignatureMessage(cp.Origin, cp.Size, cp.RootHash, cp.Extensions, uint64(ts))
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, ed25519.Sign(priv, msg)...)
	cosign = NoteSig{Name: wkey.Name, KeyID: wkey.KeyID, Body: body}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, true); err != nil {
		t.Errorf("cosignature inside the allowance rejected: %v", err)
	}
}

func TestVerifyNoteSignatureUnsupportedType(t *testing.T) {
	pub, _ := newEd25519Key(t)
	vk := parseTestVKey(t, "name", 0x99, pub)
	note := &SignedNote{Text: "x\n"}
	cp := &Checkpoint{Origin: "o", Size: 1, RootHash: make([]byte, 32)}
	if err := VerifyNoteSignature(vk, note, cp, NoteSig{Name: "name", KeyID: vk.KeyID, Body: make([]byte, 10)}, time.Now(), false); err == nil {
		t.Errorf("unsupported signature type was accepted")
	}
}

// TestCosignatureTimestampAbove2Pow63 checks that a timestamp with the top
// bit set does not wrap into a negative number: with rejectFuture the
// cosignature is rejected, and the verifier never builds a message with a
// negative time.
func TestCosignatureTimestampAbove2Pow63(t *testing.T) {
	rootHash, _ := decodeCanonicalBase64(cosignExample.rootHash)
	cp := &Checkpoint{Origin: cosignExample.origin, Size: cosignExample.size, RootHash: rootHash}
	text := BuildCheckpointText(cp.Origin, cp.Size, cp.RootHash)
	note := &SignedNote{Text: text}
	now := time.Now()

	pub, priv := newEd25519Key(t)
	wkey := parseTestVKey(t, "witness.example.org", SigTypeEd25519Cosign, pub)

	body := make([]byte, 8)
	binary.BigEndian.PutUint64(body, 1<<63)
	msg, err := Ed25519CosignatureMessage(cp.Origin, cp.Size, cp.RootHash, cp.Extensions, 1<<63)
	if err != nil {
		t.Fatal(err)
	}
	body = append(body, ed25519.Sign(priv, msg)...)
	cosign := NoteSig{Name: wkey.Name, KeyID: wkey.KeyID, Body: body}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, true); err == nil {
		t.Error("a cosignature with timestamp 2^63 was accepted with rejectFuture")
	}
	if err := VerifyNoteSignature(wkey, note, cp, cosign, now, false); err != nil {
		t.Errorf("a verifying cosignature with timestamp 2^63 was rejected without the option: %v", err)
	}
}
