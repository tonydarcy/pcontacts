// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package io.pcontacts.core.crypto.openpgp

import java.security.Security
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey

/**
 * Common types + Security-provider bootstrap for the OpenPGP layer.
 * Every entry point through `OpenPgpService` runs `ensureProvider()`
 * before touching BouncyCastle types, so callers don't need to think
 * about provider registration.
 */
internal object PgpProvider {
    @JvmStatic
    private val installed: Boolean = run {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
        true
    }
    fun ensureProvider() {
        // Touching this property forces the lazy init above.
        @Suppress("UNUSED_EXPRESSION") installed
    }
}

/** Wrapper so the BouncyCastle type doesn't leak across the service boundary. */
@ConsistentCopyVisibility
data class PgpPublicKeyHandle internal constructor(internal val raw: PGPPublicKey) {
    val keyIdHex: String get() = "%016X".format(raw.keyID)

    /** Public metadata for a log line, e.g. "v4 algorithm 1" for RSA (issue #71). Nothing secret. */
    val description: String get() = "v${raw.version} algorithm ${raw.algorithm}"
}

@ConsistentCopyVisibility
data class PgpPrivateKeyHandle internal constructor(
    internal val raw: PGPPrivateKey,
    internal val pubKey: PGPPublicKey
) {
    val keyIdHex: String get() = "%016X".format(raw.keyID)
}
