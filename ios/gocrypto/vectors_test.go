// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package pcrypto

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ProtonMail/gopenpgp/v2/crypto"
)

// Same captured OpenPGP.js / @proton/crypto vectors the JVM suite runs (ADR-0013).
const vectorsPath = "../../core/crypto/src/jvmTest/resources/proton-crypto-vectors.json"

type vectors struct {
	ComputeKeyPassword []struct{ Label, Password, SaltB64, Expected string }
	SrpHashPassword    []struct {
		Label, Password, SaltB64, ModulusHex, ExpectedHex string
		Version                                           int
	}
	OpenPgp []struct {
		Label, Operation, Plaintext, ArmoredPrivateKey, ArmoredSignature string
		ArmoredMessage, ArmoredDetachedSignature, EncryptionKeyId        string
	}
}

func load(t *testing.T) vectors {
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestKeyPasswordVectors(t *testing.T) {
	v := load(t)
	if len(v.ComputeKeyPassword) == 0 {
		t.Fatal("no computeKeyPassword vectors")
	}
	for _, c := range v.ComputeKeyPassword {
		got, err := KeyPassword(c.Password, c.SaltB64)
		if err != nil || got != c.Expected {
			t.Errorf("%s: got %q err %v, want %q", c.Label, got, err, c.Expected)
		}
	}
}

func TestHashPasswordVectors(t *testing.T) {
	v := load(t)
	if len(v.SrpHashPassword) == 0 {
		t.Fatal("no srpHashPassword vectors")
	}
	// The captured vectors use 16-byte salts, where go-srp and @proton/srp
	// differ (see decodeSrpSalt), so they must be refused, not mis-hashed.
	for _, c := range v.SrpHashPassword {
		modulus, _ := hex.DecodeString(c.ModulusHex)
		if _, err := HashPassword(c.Version, c.Password, "", c.SaltB64, modulus); err == nil {
			t.Errorf("%s: 16-byte salt was accepted", c.Label)
		}
	}
}

// Known answer for a 10-byte salt; the same value is pinned in
// :core:crypto SrpHashPasswordTenByteSaltTest, so Go and Kotlin agree.
func TestHashPasswordTenByteSalt(t *testing.T) {
	salt := make([]byte, 10)
	modulus := make([]byte, 256)
	for i := range salt {
		salt[i] = byte(i)
	}
	for i := range modulus {
		modulus[i] = byte(i)
	}
	got, err := HashPassword(4, "pass", "", base64.StdEncoding.EncodeToString(salt), modulus)
	if err != nil || hex.EncodeToString(got) != tenByteSaltExpected {
		t.Errorf("got %x err %v", got, err)
	}
}

const tenByteSaltExpected = "67b3af03ff0457d8625302cdff15417b9be37a40ef7c40d4c9d9f06d17e6e925" +
	"78239e1311135d2c5437e0f8366d40402798917dd0d7788f78df2f06edacb6bc" +
	"e23f69f1569d895478cd9bc2d06245bc1a4e0fcae816247d489b0d7851b94111" +
	"48e5efae369509a54b01b39b758c16b8553f7fa88b4628660f7aa47d2c114acc" +
	"535b54834e1026771b7fb70f2a1a735ef665da074345dcdb2e258de9b7778eea" +
	"d7eae870148f0058a40a72ca5fd4d2ec7ed1e647d62452e4fa14872ef2351916" +
	"06fed9d2cf8497eb42c4fec9cd64158f059ce79a8eea2ae68559422d91172cd1" +
	"2651c913a80e28ceaf29506d9436f2364ca4ef4a05b9e55a35790c88894d926b"

func TestOpenPgpVectors(t *testing.T) {
	v := load(t)
	if len(v.OpenPgp) == 0 {
		t.Fatal("no openPgp vectors")
	}
	for _, c := range v.OpenPgp {
		if reason, ok := knownDivergences[c.Label]; ok {
			checkDivergence(t, c.Label, c.ArmoredPrivateKey, c.EncryptionKeyId, reason)
			continue
		}
		key, err := crypto.NewKeyFromArmored(c.ArmoredPrivateKey)
		if err != nil {
			t.Fatalf("%s: key: %v", c.Label, err)
		}
		ring, _ := crypto.NewKeyRing(key)
		plain := []byte(c.Plaintext)
		switch c.Operation {
		case "signDetached":
			verifyDetached(t, c.Label, ring, plain, c.ArmoredSignature)
		case "encryptAndSignDetached":
			msg, _ := crypto.NewPGPMessageFromArmored(c.ArmoredMessage)
			out, err := ring.Decrypt(msg, nil, 0)
			if err != nil || string(out.GetBinary()) != c.Plaintext {
				t.Errorf("%s: decrypt: %v", c.Label, err)
			}
			verifyDetached(t, c.Label, ring, plain, c.ArmoredDetachedSignature)
		case "decryptAndVerifyInline":
			msg, _ := crypto.NewPGPMessageFromArmored(c.ArmoredMessage)
			out, err := ring.Decrypt(msg, ring, crypto.GetUnixTime())
			if err != nil || string(out.GetBinary()) != c.Plaintext {
				t.Errorf("%s: decrypt+verify: %v", c.Label, err)
			}
		case "selectEncryptionKey":
			if got := encryptionKeyID(ring); got != c.EncryptionKeyId {
				t.Errorf("%s: encryption key %q, want %q", c.Label, got, c.EncryptionKeyId)
			}
		default:
			t.Errorf("%s: unknown operation %s", c.Label, c.Operation)
		}
	}
}

func verifyDetached(t *testing.T, label string, ring *crypto.KeyRing, plain []byte, armoredSig string) {
	sig, err := crypto.NewPGPSignatureFromArmored(armoredSig)
	if err != nil {
		t.Fatalf("%s: signature: %v", label, err)
	}
	if err := ring.VerifyDetached(crypto.NewPlainMessage(plain), sig, crypto.GetUnixTime()); err != nil {
		t.Errorf("%s: verify: %v", label, err)
	}
}

// The key gopenpgp encrypts to for this ring, or "" when it finds none.
func encryptionKeyID(ring *crypto.KeyRing) string {
	msg, err := ring.Encrypt(crypto.NewPlainMessageFromString("x"), nil)
	if err != nil {
		return ""
	}
	ids, _ := msg.GetHexEncryptionKeyIDs()
	return strings.Join(ids, ",")
}

// Hand-made edge-case keys where gopenpgp (what Proton's own iOS apps use)
// and OpenPGP.js choose differently. Documented in ADR-0029; the test fails
// if gopenpgp starts agreeing, so the list cannot go stale.
var knownDivergences = map[string]string{
	"key-selection-newer-binding-lapsed":               "gopenpgp finds no encryption key when the newest subkey binding has expired",
	"key-selection-future-binding-beside-one-in-force": "go-crypto rejects a signing subkey without a cross-signature",
}

func checkDivergence(t *testing.T, label, armoredKey, wantKeyID, reason string) {
	key, err := crypto.NewKeyFromArmored(armoredKey)
	got := ""
	if err == nil {
		ring, _ := crypto.NewKeyRing(key)
		got = encryptionKeyID(ring)
	}
	if err == nil && got == wantKeyID {
		t.Errorf("%s: gopenpgp now matches OpenPGP.js; remove it from knownDivergences (%s)", label, reason)
	}
}
