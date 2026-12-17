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

package sigsumlog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"testing"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata/tlog"
)

// sigsumVectorCase is one production log's frozen capture.
type sigsumVectorCase struct {
	name       string
	logKeyHex  string
	origin     string
	head       string
	witnesses  []vectorWitness
	wantSize   uint64
	wantCosigs int
	wantMapped int
}

type vectorWitness struct {
	name   string
	keyHex string
}

// Frozen production captures from /tmp/opencode/tlog-live-vectors.txt,
// taken 2026-12-17. The heads are verbatim get-tree-head responses: a
// corrupted transcription fails a signature check, so the test confirms
// the embedded data.

const vectorSeasalpHead = `size=93848
root_hash=b840c43d17ada1c3c6f5af7c57d634dd949c751f6ccaeeb6644ada3a495408ee
signature=5b66df0d66dcb47f8051e44487e976f33045f2f40977bf1a1c7c5dc3d885ecd3297e0af69f3578f13cbf2180efe1b32e065a6232fc70a769e6c43f22ef9bff03
cosignature=6bdf03b285fce48e00ff9b199cb2b77472dcc4a112f067fa5b274929cb9504e3 1797530818 9492e8eeeffbf4212adc4a3516972bcc46a93c522322127bf59f48c059c30bcc9473e22471b03ef8ced7ed1df58302c6c818e9274fa6556b910792b74765080d
cosignature=9a0dcddbd96f6d6d404227b5ff23de7a43f25cdde9790af5ace332d347fac49a 1797530818 37bfaa4b60c9bc911e0b8ba4e4f3dbf304729471ae5565ecb41f6adbe5a244f592a7d24e1f79c4c5b4ec7942a1a2a3d4f434864b8726877de090fd7337278709
cosignature=5da2b3803c2f802eed9744b74e3e4a3d31e1e77ed994ef56730d57fa52f698a5 1797530818 2c0c37707eb9ebcaff1645d5d9514b6fdfc1d9ad92e59b87edcaf77a7cda1121eb8ba51b554f7cb4e24993356e1b21f9afd64cf81f06a6a459c73db5a0e25801
cosignature=6d6a78191e59815eff9131941fc3e08dd716a281c8b886dd67880d552e587a23 1797530818 61112d326601d72f0fc5ecae6aff54e6e418cbe0dd267c1f8bd684ee74e1831add032650d67bba7a61620cf37882560ac79b26570890016d5cdadde768cf6506
cosignature=ff2f237a707a2d3a6adfb1600d3375cafe4527ba4fcec793e6093b9b1a4bd79a 1797530818 8d8eee5577885f9e0bfb8bc3c510a3012c9bc55a7ee5dd843e660b5794debecb26feea2695e8aa09491f9b5b6438076b87f46b81c48515eceb58c238340aaf00
cosignature=3573fb7fdab7434cd0dad9fd6460abf420388055db8aaaec177c248f03a990cc 1797530818 66b70999c8a307e74900227cf9b33bbee638cd11e505f1d4ea549d076cf19c945a0420d1afdcbee4fd1b7db5e7e41a1811fdc987461996a4b6aab5489ef2d501
cosignature=d59098d686f47ec1d4d1984c8ac0ab97a3d8a65c7ba8cb6422ada0fae927e194 1797530818 245372a57353f88b6771e7bdd5ec3890c6cbf58142a1ee7858cd3b365b471d6b8a98eb5135d1db9135857a61296fd0181b7bd759178be033b2563bc64f6b720d
cosignature=774fafee07d3b0d9399d669676440a6301db9fa8fe2140d7d352418da25144c5 1797530818 a25f8ce4476f8664e1c525a57ad410865c47aba27b43bcbdba8cf62ccff67be9e444f5aaed99ab067b29d7a277ef5819945df404c2cc19d0ee13ca2489af610c
cosignature=0b00d26b3bf3e0ded29f82803abd34c972cb62752305b0e718cf7b8ec1bf99f6 1797530818 f764b15aefb278721e1d9e7ecc8890beeedb861a0f1b7d909bd5bccd626a6145f77764618ce42ff78cc7cf2c1f700d3c5d497f991907c71641dced5584ae6a01
cosignature=f6f91669f7955f542718af9edb6a1276d88a0f8822cba9046e549d0b3796f394 1797530817 1d1fc0de84abe02f41cd87a25884f5f5c0488027de6465695fd087e500dabb74fe092d694927b465bf9376de41f320de284c02bda49b520e2fb43755809ec10f
cosignature=cd02db1cc0488c28245d7c3ff50b3e214334c067f2571e849425146bb6bd173d 1797530818 3c4b76141185fe44d807d26c005f40ca6b5474c022716df7da4c775c9b23a6c5d150cace946066107cd67cfc3549498611e53d0522a7168b8c2ad1a8fc09520f
cosignature=f7a8e45707ef65b294a899fd6a8f463b663e843f68c829bc00447171a582de24 1797530818 3714171361935445fcce27a07a95dbc01e1e49b999fa2a726dbfeeda15275e962274e0ea7da14472ae63bd5b5eabd6f7446947d077b243cc0ca91dccb5db2c06
`

const vectorBarreleyeHead = `size=294735
root_hash=03f3f15fff3e268841b26be68d52e558bedb606118b2b38adc072441ff50dd86
signature=6b535898e16f63d5b0461a753811d2d821d03aa0b55beac6ac532fd9ce129755c9043742f3965f00ca4b2d65bec9789018cddda88d51d9cde68b43c47415da0a
cosignature=42351ad474b29c04187fd0c8c7670656386f323f02e9a4ef0a0055ec061ecac8 1797530821 e9428312cdb7e1a9269d5806d7b0b8ddcdba3a1a6860550753f47e17d096287fe46639678cbf6d2565cab126aa93e60bd4b0078d680529fab5c66e62f6bb1106
cosignature=073191bf8a2b2bd530aec09b503334439e3d2342339896808e67e8bf119622c1 1797530821 dffd30fe06215d6b2bc05412882f7e1aaa6e9c48639d6319cf4960a0d37f082943605586da8e28254d4a6c70731c4d724743cff95a1153c681ac1a85fb6d9501
cosignature=a2724c56d2be224550a20f7e251055a2e3dcc9feb142ea2bb4ba1c02102b8b1f 1797530821 3aee35278e4b658d5aadb9fb5ee00bf85acece817356e85ad41a8775a71eb6d184017eac9543c3b3f4d80e3da596224f8c2c8b7d9bc3791f89cb1eaac419af08
cosignature=3a7ad8eedc64df9e19f0d04b46b824e584281deb876cd614895b3fd9a6382f9f 1797530821 f6cc052f8e6ef423b92424a8a42e1ee026c44bfc8bb5015095b7bcfe88deb0b4cabf9aececd997b7e55a2eb1880cea103b7d7033639e5206e3d8de8c14bf3004
cosignature=70b861a010f25030de6ff6a5267e0b951e70c04b20ba4a3ce41e7fba7b9b7dfc 1797530821 bc465f75e855cdf1bb90e4661790e40b7d4d2731de274c897ae0a0ead2726a36b71a1213e9d007e33d5192c3b3f22c721dd043b864707c60604d21ec89bcc70c
cosignature=49c4cd6124b7c572f3354d854d50b2a4b057a750f786cf03103c09de339c4ea3 1797530821 621f9bc5ff756b9157320a1f58ac613f4c4174c0ed3aa5768e8721f1d92fa46c1b73245d1996a576cd8d43daf15da0bcb98cf6e5e0cc097f9001dd5addab2507
cosignature=d960fcff859a34d677343e4789c6843e897c9ff195ea7140a6ef382566df3b65 1797530821 c13e25f9b25817a6f7ce0413ed979bb619bad7801f721edeb9ef90dce9c9b42214311698f5a4b99af47ad932fdc75cbb1be746a0096e6027148733f050c54502
cosignature=123527f656e0abd89805af978b9dd98a621fa131129428d217c9337dba6a2a60 1797530821 9d0a578f3bff1f46c8c41ffc8dd688c7ac0d248a1a9cad2d3f6962967518f42002ad4a4b5cc7221fee09f85ddad2be1cfe675210ef167046182150abf1807007
cosignature=f308ac5bf00ef954f70fbe5e769258203cc792469154a1b9cf3003a6286a138d 1797530821 ec80712fe2720e07e1117e965d64bf68ebdb04887b6d07d1b9f1dff4a5e313d9f3ca5342dbdec9b2479ab32516f988fdf60743d326acbbd9341f83f1b2e68b00
cosignature=1c997261f16e6e81d13f420900a2542a4b6a049c2d996324ee5d82a90ca3360c 1797530821 84dcd4d9859dccabbc820fb62fc92c9d67944f7738e47496de2111955420ed5aa6a3595d68898fc16a8dcc6625d37fb71f5e77e0ba5c2d7341d5e6fe47a4a70d
cosignature=ace48fb3ff7d72fc93532cd9f642f9afbb0d66b1f3ec421853a5889341efe852 1797530821 54c22fd3434ad803500b2deff1c2f2419f70bc42055d9ec9cd5ce6d3321c1d5a26f1c54989fa9ae7d4d73872fbe068e4e372a95c119a37a5cb5a6099998b5808
cosignature=86b5414ae57f45c2953a074640bb5bedebad023925d4dc91a31de1350b710089 1797530821 13e29d0f6f8883509cefe0a2516fd0026848a93f0abdefb3aa1717aaa7bff908c6b6a4ff30f97480c202c8a580eb87c61c2926bc98630b6f44edff727a024507
cosignature=26983895bdf491838dd4885848670562e7b728b6efa15fd9047b5b97a9a0618f 1797530821 d79ff0317fabebb7a6d5525ccb1d7490a5c04b3eb449f3819c5d58e2f66bf483981bd4aa074d2f2620065b2200fe3bd6b4a0654887036008d77c357a33c34b01
cosignature=c1d2d6935c2fb43bef395792b1f3c1dfe4072d4c6cadd05e0cc90b28d7141ed3 1797530821 38c9615a2f32b8552ef2f3492c8a86e322bea5eb466c69d40dea3ef41258a3ba410a4389ee7f3cbaf489f55c83a64299814cdc0169d56db877b4e5818904d504
cosignature=e4a6a1e4657d8d7a187cc0c20ed51055d88c72f340d29534939aee32d86b4021 1797530821 97fce0a3093b2e8447d83e7071983e6bf7776d32e423b2b2de8fafd37b6f79013490b539128fd9da814e9496e62db727d27544771de89caeb2273c76d53ccd0c
`

var sigsumVectorCases = []sigsumVectorCase{
	{
		name:      "seasalp.glasklar.is",
		logKeyHex: "0ec7e16843119b120377a73913ac6acbc2d03d82432e2c36b841b09a95841f25",
		origin:    "sigsum.org/v1/tree/44ad38f8226ff9bd27629a41e55df727308d0a1cd8a2c31d3170048ac1dd22a1",
		head:      vectorSeasalpHead,
		witnesses: []vectorWitness{
			// The one seasalp witness with a published raw key; the
			// other 11 cosigners are unknown here, so the conversion
			// must drop their cosignatures.
			{"witness.mullvad.net", "15d6d0141543247b74bab3c1076372d9c894f619c376d64b29aa312cc00f61ad"},
		},
		wantSize:   93848,
		wantCosigs: 12,
		wantMapped: 1,
	},
	{
		name:      "test.sigsum.org/barreleye",
		logKeyHex: "4644af2abd40f4895a003bca350f9d5912ab301a49c77f13e5b6d905c20a5fe6",
		origin:    "sigsum.org/v1/tree/4e89cc51651f0d95f3c6127c15e1a42e3ddf7046c5b17b752689c402e773bb4d",
		head:      vectorBarreleyeHead,
		witnesses: []vectorWitness{
			{"poc.sigsum.org/nisse", "1c25f8a44c635457e2e391d1efbca7d4c2951a0aef06225a881e46b98962ac6c"},
			{"rgdd.se/poc-witness", "28c92a5a3a054d317c86fc2eeb6a7ab2054d6217100d0be67ded5b74323c5806"},
			{"witness1.smartit.nu/witness1", "f4855a0f46e8a3e23bb40faf260ee57ab8a18249fa402f2ca2d28a60e1a3130e"},
		},
		wantSize:   294735,
		wantCosigs: 15,
		wantMapped: 3,
	},
}

// vectorVKey builds and parses the vkey text for a key, as a verifier
// would hold it.
func vectorVKey(t *testing.T, name string, sigType byte, key []byte) *tlog.VKey {
	t.Helper()
	id := tlog.ComputeKeyID(name, sigType, key)
	idHex := hex.EncodeToString([]byte{byte(id >> 24), byte(id >> 16), byte(id >> 8), byte(id)})
	blob := append([]byte{sigType}, key...)
	vk, err := tlog.ParseVKey(name + "+" + idHex + "+" + base64.StdEncoding.EncodeToString(blob))
	if err != nil {
		t.Fatalf("ParseVKey: %v", err)
	}
	return vk
}

// TestSigsumFrozenVector runs each captured tree head through the same
// conversion the package performs: parse the wire form, verify the log's
// signature over the checkpoint text, then map each listed witness's
// cosignature to a type 0x04 note line and verify it.
func TestSigsumFrozenVector(t *testing.T) {
	for _, c := range sigsumVectorCases {
		t.Run(c.name, func(t *testing.T) {
			logKey, err := hex.DecodeString(c.logKeyHex)
			if err != nil || len(logKey) != ed25519.PublicKeySize {
				t.Fatalf("bad log key hex: %v", err)
			}
			// The origin derives from the key, and the pinned value matches.
			sum := sha256.Sum256(logKey)
			if derived := treeNamePrefix + hex.EncodeToString(sum[:]); derived != c.origin {
				t.Fatalf("derived origin %q, want %q", derived, c.origin)
			}
			if got := tlog.ComputeKeyID(c.origin, tlog.SigTypeEd25519Note, logKey); got == 0 {
				t.Fatal("the log key's key ID computes to zero")
			}

			// Parse the verbatim capture with the package's parser.
			head, err := parseTreeHead([]byte(c.head))
			if err != nil {
				t.Fatalf("parseTreeHead: %v", err)
			}
			if head.size != c.wantSize {
				t.Errorf("head size = %d, want %d", head.size, c.wantSize)
			}
			if len(head.cosigs) != c.wantCosigs {
				t.Errorf("head carries %d cosignatures, want %d", len(head.cosigs), c.wantCosigs)
			}

			// Byte-compat: the checkpoint text this package builds for the
			// note equals the sigsum note text, origin\nsize\nbase64(root)\n.
			text := tlog.BuildCheckpointText(c.origin, head.size, head.root)
			want := c.origin + "\n" + strconv.FormatUint(head.size, 10) + "\n" +
				base64.StdEncoding.EncodeToString(head.root) + "\n"
			if text != want {
				t.Fatal("BuildCheckpointText does not match the sigsum note text")
			}

			// The log's own line (type 0x01) verifies with the log key.
			logVK := vectorVKey(t, c.origin, tlog.SigTypeEd25519Note, logKey)
			cp := &tlog.Checkpoint{Origin: c.origin, Size: head.size, RootHash: head.root}
			note := &tlog.SignedNote{Text: text}
			logSig := tlog.NoteSig{Name: c.origin, KeyID: logVK.KeyID, Body: head.sig}
			note.Sigs = append(note.Sigs, logSig)
			if err := tlog.VerifyNoteSignature(logVK, note, cp, logSig, time.Now(), false); err != nil {
				t.Fatalf("the tree-head signature does not verify: %v", err)
			}

			// Each listed witness's cosignature (matched by SHA-256(key))
			// converts to a type 0x04 line with body = 8-byte big-endian
			// timestamp || signature, and verifies.
			mapped := 0
			for _, w := range c.witnesses {
				wkey, err := hex.DecodeString(w.keyHex)
				if err != nil || len(wkey) != ed25519.PublicKeySize {
					t.Fatalf("witness %s: bad key hex: %v", w.name, err)
				}
				wh := sha256.Sum256(wkey)
				var cosig *treeCosig
				for i := range head.cosigs {
					if string(head.cosigs[i].keyHash) == string(wh[:]) {
						cosig = &head.cosigs[i]
						break
					}
				}
				if cosig == nil {
					t.Errorf("witness %s has no cosignature on this head", w.name)
					continue
				}
				body := binary.BigEndian.AppendUint64(nil, uint64(cosig.timestamp))
				body = append(body, cosig.sig...)
				wvk := vectorVKey(t, w.name, tlog.SigTypeEd25519Cosign, wkey)
				wsig := tlog.NoteSig{Name: w.name, KeyID: wvk.KeyID, Body: body}
				if err := tlog.VerifyNoteSignature(wvk, note, cp, wsig, time.Now(), false); err != nil {
					t.Errorf("witness %s cosignature does not verify: %v", w.name, err)
					continue
				}
				mapped++
			}
			if mapped != c.wantMapped {
				t.Errorf("mapped %d witness cosignatures, want %d", mapped, c.wantMapped)
			}

			// Unmapped cosignature key hashes exist in the capture and are
			// dropped by the conversion.
			dropped := 0
			for _, cs := range head.cosigs {
				known := false
				for _, w := range c.witnesses {
					wh, _ := hex.DecodeString(w.keyHex)
					sum := sha256.Sum256(wh)
					if string(cs.keyHash) == string(sum[:]) {
						known = true
					}
				}
				if !known {
					dropped++
				}
			}
			if dropped != c.wantCosigs-c.wantMapped {
				t.Errorf("%d cosignatures dropped, want %d", dropped, c.wantCosigs-c.wantMapped)
			}
		})
	}
}

// TestSigsumVectorNoteRoundTrip assembles a full signed note from the
// barreleye capture the way buildProof does, and parses it back: the
// round-tripped note text is byte-identical and every line verifies.
func TestSigsumVectorNoteRoundTrip(t *testing.T) {
	c := sigsumVectorCases[1]
	logKey, err := hex.DecodeString(c.logKeyHex)
	if err != nil {
		t.Fatalf("bad log key hex: %v", err)
	}
	head, err := parseTreeHead([]byte(c.head))
	if err != nil {
		t.Fatalf("parseTreeHead: %v", err)
	}
	var witnesses []Witness
	for _, w := range c.witnesses {
		key, err := hex.DecodeString(w.keyHex)
		if err != nil {
			t.Fatalf("bad witness key hex: %v", err)
		}
		witnesses = append(witnesses, Witness{Name: w.name, Key: ed25519.PublicKey(key)})
	}
	lg, err := New(Options{BaseURL: "https://unused.invalid", LogKey: ed25519.PublicKey(logKey), Witnesses: witnesses})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	hp := &headProof{head: head, index: 0, path: nil}
	proof := lg.buildProof(hp, nil)
	p, err := tlog.ParseProof(proof)
	if err != nil {
		t.Fatalf("ParseProof: %v", err)
	}
	if p.Checkpoint.Origin != c.origin {
		t.Errorf("proof origin = %q, want %q", p.Checkpoint.Origin, c.origin)
	}
	if p.Checkpoint.Size != c.wantSize {
		t.Errorf("proof checkpoint size = %d, want %d", p.Checkpoint.Size, c.wantSize)
	}
	if len(p.Note.Sigs) != 1+len(c.witnesses) {
		t.Errorf("note has %d signature lines, want %d (log and 3 witnesses)", len(p.Note.Sigs), 1+len(c.witnesses))
	}
	if len(p.Checkpoint.Extensions) != 0 {
		t.Errorf("checkpoint has %d extension lines, want 0", len(p.Checkpoint.Extensions))
	}
	// Every line verifies with the production keys.
	for _, sig := range p.Note.Sigs {
		var vk *tlog.VKey
		if sig.Name == c.origin {
			vk = vectorVKey(t, c.origin, tlog.SigTypeEd25519Note, logKey)
		} else {
			found := false
			for _, w := range witnesses {
				if w.Name == sig.Name {
					vk = vectorVKey(t, w.Name, tlog.SigTypeEd25519Cosign, w.Key)
					found = true
				}
			}
			if !found {
				t.Fatalf("note line %q has no witness in the vector", sig.Name)
			}
		}
		if err := tlog.VerifyNoteSignature(vk, p.Note, p.Checkpoint, sig, time.Now(), false); err != nil {
			t.Errorf("note line %q does not verify: %v", sig.Name, err)
		}
	}
}
