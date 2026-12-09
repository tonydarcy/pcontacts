// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

import ProtonGo
import XCTest

/// Runs the captured vectors (ADR-0013) through the gomobile bridge on iOS, so a
/// broken binding or a device-specific difference fails here, not at login.
/// The full vector suite also runs as `go test` in ios/gocrypto (ADR-0029).
final class GoCryptoBridgeTests: XCTestCase {

    private struct Vectors: Decodable {
        struct KeyPassword: Decodable {
            let label, password, saltB64, expected: String
        }

        struct OpenPgp: Decodable {
            let label, operation, plaintext, armoredPrivateKey: String
            let armoredSignature: String?
        }

        let computeKeyPassword: [KeyPassword]
        let openPgp: [OpenPgp]
    }

    private func loadVectors() throws -> Vectors {
        let bundle = Bundle(for: GoCryptoBridgeTests.self)
        let url = try XCTUnwrap(bundle.url(forResource: "proton-crypto-vectors", withExtension: "json"))
        return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: url))
    }

    func testKeyPasswordVectors() throws {
        let vectors = try loadVectors()
        XCTAssertFalse(vectors.computeKeyPassword.isEmpty)
        for v in vectors.computeKeyPassword {
            var error: NSError?
            let actual = PcryptoKeyPassword(v.password, v.saltB64, &error)
            XCTAssertNil(error, v.label)
            XCTAssertEqual(actual, v.expected, v.label)
        }
    }

    func testSrpHashPasswordTenByteSalt() throws {
        let salt = Data((0..<10).map { UInt8($0) }).base64EncodedString()
        let modulus = Data((0..<256).map { UInt8($0) })
        var error: NSError?
        let actual = try XCTUnwrap(PcryptoHashPassword(4, "pass", "", salt, modulus, &error))
        XCTAssertNil(error)
        let hex = actual.map { String(format: "%02x", $0) }.joined()
        // Same known answer as SrpHashPasswordTenByteSaltTest and vectors_test.go.
        XCTAssertTrue(hex.hasPrefix("67b3af03ff0457d8625302cdff15417b"))
        XCTAssertTrue(hex.hasSuffix("05b9e55a35790c88894d926b"))
    }

    func testDetachedSignatureVectorsVerify() throws {
        let signed = try loadVectors().openPgp.filter { $0.operation == "signDetached" }
        XCTAssertFalse(signed.isEmpty)
        for v in signed {
            // gomobile's free functions report errors through an NSError out-parameter.
            var error: NSError?
            let key = CryptoNewKeyFromArmored(v.armoredPrivateKey, &error)
            let ring = try XCTUnwrap(CryptoNewKeyRing(key, &error), v.label)
            let signature = try XCTUnwrap(CryptoNewPGPSignatureFromArmored(v.armoredSignature, &error))
            XCTAssertNil(error, v.label)
            let message = CryptoNewPlainMessage(Data(v.plaintext.utf8))
            XCTAssertNoThrow(
                try ring.verifyDetached(message, signature: signature, verifyTime: CryptoGetUnixTime()),
                v.label
            )
        }
    }
}
