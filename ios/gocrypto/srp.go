// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

// Package pcrypto is the small gomobile-facing wrapper the iOS app uses for
// Proton SRP login and key-password derivation (ADR-0029). OpenPGP work goes
// straight through gopenpgp's crypto package, bound alongside this one.
package pcrypto

import (
	"encoding/base64"
	"fmt"

	"github.com/ProtonMail/go-srp"
)

const (
	keySaltBytes    = 16
	srpSaltBytes    = 10
	bcryptPrefixLen = 29 // "$2y$10$" (7) + encoded salt (22)
	srpBitLength    = 2048
)

// Proofs is the client side of one SRP exchange.
type Proofs struct {
	ClientEphemeral     []byte
	ClientProof         []byte
	ExpectedServerProof []byte
}

// GenerateProofs verifies signedModulus against go-srp's pinned modulus key
// and, only if it verifies, computes the SRP proofs. [V] go-srp NewAuth
// rejects a modulus whose signature does not verify, so login fails closed.
func GenerateProofs(version int, username, password, saltB64, signedModulus, serverEphemeralB64 string) (*Proofs, error) {
	if _, err := decodeSrpSalt(saltB64); err != nil {
		return nil, err
	}
	auth, err := srp.NewAuth(version, username, []byte(password), saltB64, signedModulus, serverEphemeralB64)
	if err != nil {
		return nil, err
	}
	p, err := auth.GenerateProofs(srpBitLength)
	if err != nil {
		return nil, err
	}
	return &Proofs{
		ClientEphemeral:     p.ClientEphemeral,
		ClientProof:         p.ClientProof,
		ExpectedServerProof: p.ExpectedServerProof,
	}, nil
}

// KeyPassword derives the passphrase that unlocks the user's PGP keys: the
// trailing hash of bcrypt (cost 10) over the password with User.Keys[].KeySalt.
// Matches :core:crypto ComputeKeyPassword.
func KeyPassword(password, keySaltB64 string) (string, error) {
	salt, err := base64.StdEncoding.DecodeString(keySaltB64)
	if err != nil {
		return "", err
	}
	if len(salt) != keySaltBytes {
		return "", fmt.Errorf("KeySalt must decode to %d bytes, was %d", keySaltBytes, len(salt))
	}
	full, err := srp.MailboxPassword([]byte(password), salt)
	if err != nil {
		return "", err
	}
	return string(full[bcryptPrefixLen:]), nil
}

// HashPassword is go-srp's SRP password hash, exposed so the captured vectors
// can be checked on iOS too. Matches :core:crypto SrpHashPassword.
func HashPassword(version int, password, username, saltB64 string, modulus []byte) ([]byte, error) {
	salt, err := decodeSrpSalt(saltB64)
	if err != nil {
		return nil, err
	}
	return srp.HashPassword(version, []byte(password), username, salt, modulus)
}

// decodeSrpSalt fails closed on any SRP salt that is not 10 bytes. go-srp
// bcrypt-encodes salt+"proton" whole, while @proton/srp and :core:crypto take
// its first 16 bytes; the two agree only when the salt is 10 bytes.
// [A] auth/info salts are 10 bytes — confirm against a real account.
func decodeSrpSalt(saltB64 string) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return nil, err
	}
	if len(salt) != srpSaltBytes {
		return nil, fmt.Errorf("unsupported SRP salt length %d (want %d)", len(salt), srpSaltBytes)
	}
	return salt, nil
}
