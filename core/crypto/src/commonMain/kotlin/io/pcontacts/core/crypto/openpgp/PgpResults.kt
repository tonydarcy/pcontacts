// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package io.pcontacts.core.crypto.openpgp

enum class VerificationStatus {
    /** Signature present and matches one of the verification keys. */
    SIGNED_AND_VALID,

    /** Signature present but verification failed (tampered or wrong key). */
    SIGNED_INVALID,

    /** No signature on the message / call site asked for an unsigned path. */
    NOT_SIGNED,

    /** Signature present, but no verification key was supplied or none matched the key ID. */
    SIGNED_NO_VERIFIER
}

data class EncryptedSignedResult(
    /** ASCII-armored OpenPGP message containing the encrypted payload. */
    val armoredMessage: String,
    /** ASCII-armored detached OpenPGP signature over the plaintext. */
    val armoredDetachedSignature: String
)

data class VerifiedDecryptResult(
    val plaintext: ByteArray,
    val verificationStatus: VerificationStatus
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VerifiedDecryptResult) return false
        return plaintext.contentEquals(other.plaintext) && verificationStatus == other.verificationStatus
    }
    override fun hashCode(): Int = 31 * plaintext.contentHashCode() + verificationStatus.hashCode()
}
