// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package io.pcontacts.core.crypto.bcrypt

import io.pcontacts.core.crypto.util.toHex
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Known answer for a 10-byte SRP salt. The same value is pinned in the iOS
 * go-srp wrapper's test (ios/gocrypto/vectors_test.go), so the Android and
 * iOS SRP password hashes are shown to agree (ADR-0029).
 */
class SrpHashPasswordTenByteSaltTest {

    @Test fun matches_go_srp_for_ten_byte_salt() {
        val saltB64 = Base64.getEncoder().encodeToString(ByteArray(10) { it.toByte() })
        val modulus = ByteArray(256) { it.toByte() }
        val actual = SrpHashPassword.derive("pass".toCharArray(), saltB64, modulus)
        assertEquals(EXPECTED, actual.toHex())
    }

    private companion object {
        const val EXPECTED =
            "67b3af03ff0457d8625302cdff15417b9be37a40ef7c40d4c9d9f06d17e6e925" +
                "78239e1311135d2c5437e0f8366d40402798917dd0d7788f78df2f06edacb6bc" +
                "e23f69f1569d895478cd9bc2d06245bc1a4e0fcae816247d489b0d7851b94111" +
                "48e5efae369509a54b01b39b758c16b8553f7fa88b4628660f7aa47d2c114acc" +
                "535b54834e1026771b7fb70f2a1a735ef665da074345dcdb2e258de9b7778eea" +
                "d7eae870148f0058a40a72ca5fd4d2ec7ed1e647d62452e4fa14872ef2351916" +
                "06fed9d2cf8497eb42c4fec9cd64158f059ce79a8eea2ae68559422d91172cd1" +
                "2651c913a80e28ceaf29506d9436f2364ca4ef4a05b9e55a35790c88894d926b"
    }
}
