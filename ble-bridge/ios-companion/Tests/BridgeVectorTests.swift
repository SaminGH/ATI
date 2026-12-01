import CryptoKit
import Foundation
import XCTest
@testable import BleBridgeCompanion

final class BridgeVectorTests: XCTestCase {
    // Golden vector anchors from ble-bridge/docs/test_vectors.json
    private static let goldenQrPayload =
        "bridgepair:v1:BKiNcospGAgtFH39ctmYAxKm6WWxBBEL9JPIDzFEx3c9jZhtM1jYhYtqFbeCNPcCAkMq6yeSgc9gTqkDOWipql8:0M8cxgoi6RzCUCb066RceQ"
    private static let goldenIphoneToAndroidKeyHex =
        "4b631ac9d96340cb9eb3a87972cb843d3da1514697e31f44a8e5123cb0a95cea"
    private static let goldenAndroidToIphoneKeyHex =
        "c5c26273f41c81b7ce489e982f90b29b63bac3ac650439143d1ac69261d77a86"
    private static let goldenHelloOkMacHex =
        "e60266dff0ca58f3a661bdefad07eadcee4843ab7d8e85f40a34591ef6f97a8d"
    private static let goldenMfrData6BHex = "5ac3f4ebb7f4"

    private static func dataFromHex(_ hex: String) throws -> Data {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else {
            throw NSError(domain: "BridgeVectorTests", code: 1, userInfo: nil)
        }
        var out = Data(capacity: chars.count / 2)
        var i = 0
        while i < chars.count {
            let byteStr = String(chars[i..<(i + 2)])
            guard let byte = UInt8(byteStr, radix: 16) else {
                throw NSError(domain: "BridgeVectorTests", code: 2, userInfo: nil)
            }
            out.append(byte)
            i += 2
        }
        return out
    }

    private static func hexFromData(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    private static func loadTestVectors() throws -> [String: Any] {
        let sourceUrl = URL(fileURLWithPath: #filePath)
        let candidates: [URL] = [
            sourceUrl
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("docs/test_vectors.json"),
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent("../docs/test_vectors.json"),
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent("docs/test_vectors.json"),
            URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
                .appendingPathComponent("ble-bridge/docs/test_vectors.json"),
        ]
        for candidate in candidates {
            if FileManager.default.fileExists(atPath: candidate.path) {
                let raw = try Data(contentsOf: candidate)
                if let dict = try JSONSerialization.jsonObject(with: raw, options: []) as? [String: Any] {
                    return dict
                }
            }
        }
        XCTFail("Unable to locate docs/test_vectors.json")
        return [:]
    }

    // MARK: - 1. QR Pairing, X9.62 Point Validation & Base64URL

    func testQrAndPairVectorsMatchByteForByte() throws {
        let vectors = try Self.loadTestVectors()
        let qp = try XCTUnwrap(vectors["qr_and_pair"] as? [String: Any])
        let andStatic = try XCTUnwrap(qp["android_static"] as? [String: Any])
        let iosStatic = try XCTUnwrap(qp["iphone_static"] as? [String: Any])

        let andPrivData = try Self.dataFromHex(try XCTUnwrap(andStatic["priv_d_hex"] as? String))
        let andPubHex = try XCTUnwrap(andStatic["pub_x962_hex"] as? String)
        let andPubB64 = try XCTUnwrap(andStatic["pub_b64url"] as? String)

        let iosPrivData = try Self.dataFromHex(try XCTUnwrap(iosStatic["priv_d_hex"] as? String))
        let iosPubHex = try XCTUnwrap(iosStatic["pub_x962_hex"] as? String)
        let iosPubB64 = try XCTUnwrap(iosStatic["pub_b64url"] as? String)

        let andPriv = try BridgeCrypto.decodePrivateKey(rawScalar32: andPrivData)
        let iosPriv = try BridgeCrypto.decodePrivateKey(rawScalar32: iosPrivData)

        let andPub65 = BridgeCrypto.encodePublicKey(andPriv.publicKey)
        let iosPub65 = BridgeCrypto.encodePublicKey(iosPriv.publicKey)

        XCTAssertEqual(Self.hexFromData(andPub65), andPubHex)
        XCTAssertEqual(BridgeCrypto.b64UrlEncode(andPub65), andPubB64)
        XCTAssertEqual(Self.hexFromData(iosPub65), iosPubHex)
        XCTAssertEqual(BridgeCrypto.b64UrlEncode(iosPub65), iosPubB64)

        let qrToken = try Self.dataFromHex(try XCTUnwrap(qp["qr_token_hex"] as? String))
        let qrPayload = try XCTUnwrap(qp["qr_payload"] as? String)
        XCTAssertEqual(qrPayload, Self.goldenQrPayload)

        let builtQr = try BridgeCrypto.buildQrPayload(androidStaticPub65: andPub65, qrToken16: qrToken)
        XCTAssertEqual(builtQr, qrPayload)

        let parsedQr = try BridgeCrypto.parseQrPayload(qrPayload)
        XCTAssertEqual(parsedQr.androidStaticPubBytes, andPub65)
        XCTAssertEqual(parsedQr.qrToken, qrToken)
        let parsedQrAgain = try BridgeCrypto.parseQrPayload(qrPayload)
        XCTAssertEqual(parsedQr, parsedQrAgain)
        let differentQr = try BridgeCrypto.buildQrPayload(
            androidStaticPub65: andPub65,
            qrToken16: Data(repeating: 0xAA, count: 16)
        )
        XCTAssertNotEqual(parsedQr, try BridgeCrypto.parseQrPayload(differentQr))

        let expectedPairMacHex = try XCTUnwrap(qp["pair_mac_hex"] as? String)
        let expectedPairMacB64 = try XCTUnwrap(qp["pair_mac_b64url"] as? String)
        let expectedPairJson = try XCTUnwrap(qp["pair_json"] as? String)

        let pairMac = try BridgeCrypto.computePairMac(
            qrToken16: qrToken,
            iphoneStaticPub65: iosPub65,
            androidStaticPub65: andPub65
        )
        XCTAssertEqual(Self.hexFromData(pairMac), expectedPairMacHex)
        XCTAssertEqual(BridgeCrypto.b64UrlEncode(pairMac), expectedPairMacB64)
        XCTAssertTrue(
            BridgeCrypto.verifyPairMac(
                qrToken16: qrToken,
                iphoneStaticPub65: iosPub65,
                androidStaticPub65: andPub65,
                macB64Url: expectedPairMacB64
            )
        )

        let pairJsonData = try BridgeCrypto.buildPairJsonData(
            qrToken16: qrToken,
            iphoneStaticPub65: iosPub65,
            androidStaticPub65: andPub65
        )
        XCTAssertEqual(String(data: pairJsonData, encoding: .utf8), expectedPairJson)

        // Negative QR & Base64URL boundary checks
        XCTAssertThrowsError(try BridgeCrypto.parseQrPayload("wrongpair:v1:\(andPubB64):\(BridgeCrypto.b64UrlEncode(qrToken))"))
        XCTAssertThrowsError(try BridgeCrypto.parseQrPayload("bridgepair:v1:\(andPubB64)"))
        XCTAssertThrowsError(try BridgeCrypto.parseQrPayload("bridgepair:v1:\(andPubB64):AA=="))
        XCTAssertNil(BridgeCrypto.b64UrlDecode("AA=="))
        XCTAssertNil(BridgeCrypto.b64UrlDecode("AB+C"))
        XCTAssertNil(BridgeCrypto.b64UrlDecode("AB/C"))
        XCTAssertNil(BridgeCrypto.b64UrlDecode("ABC D"))
        XCTAssertNil(BridgeCrypto.b64UrlDecode("A"))

        // Negative X9.62 public key checks
        XCTAssertThrowsError(try BridgeCrypto.decodePublicKey(Data(repeating: 0x04, count: 64)))
        XCTAssertThrowsError(try BridgeCrypto.decodePublicKey(Data(repeating: 0x04, count: 66)))
        var compressed = Data([0x02]) + Data(repeating: 0x01, count: 32)
        XCTAssertThrowsError(try BridgeCrypto.decodePublicKey(compressed))
        compressed = Data([0x05]) + andPub65.dropFirst()
        XCTAssertThrowsError(try BridgeCrypto.decodePublicKey(compressed))
        let infinityPoint = Data([0x04]) + Data(repeating: 0x00, count: 64)
        XCTAssertThrowsError(try BridgeCrypto.decodePublicKey(infinityPoint))
        var offCurve = andPub65
        offCurve[64] ^= 0x01
        XCTAssertThrowsError(try BridgeCrypto.decodePublicKey(offCurve))
    }

    // MARK: - 2. Hello & bridge-v1 KDF

    func testHelloAndKdfVectorsMatchByteForByte() throws {
        let vectors = try Self.loadTestVectors()
        let qp = try XCTUnwrap(vectors["qr_and_pair"] as? [String: Any])
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])

        let andStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["android_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["iphone_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )

        let iosEph = try XCTUnwrap(hk["iphone_eph"] as? [String: Any])
        let andEph = try XCTUnwrap(hk["android_eph"] as? [String: Any])

        let iosEphPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap(iosEph["priv_d_hex"] as? String))
        )
        let andEphPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap(andEph["priv_d_hex"] as? String))
        )
        let iosEphPub65 = BridgeCrypto.encodePublicKey(iosEphPriv.publicKey)
        let andEphPub65 = BridgeCrypto.encodePublicKey(andEphPriv.publicKey)

        let ncIphone = try Self.dataFromHex(try XCTUnwrap(hk["nc_iphone_hex"] as? String))
        let ncAndroid = try Self.dataFromHex(try XCTUnwrap(hk["nc_android_hex"] as? String))

        let iosDerived = try BridgeCrypto.deriveBridgeV1Keys(
            myStaticPriv: iosStaticPriv,
            peerStaticPub: andStaticPriv.publicKey,
            myEphPriv: iosEphPriv,
            peerEphPub: andEphPriv.publicKey,
            ncIphone: ncIphone,
            ncAndroid: ncAndroid,
            iphoneEphPub65: iosEphPub65,
            androidEphPub65: andEphPub65
        )
        let andDerived = try BridgeCrypto.deriveBridgeV1Keys(
            myStaticPriv: andStaticPriv,
            peerStaticPub: iosStaticPriv.publicKey,
            myEphPriv: andEphPriv,
            peerEphPub: iosEphPriv.publicKey,
            ncIphone: ncIphone,
            ncAndroid: ncAndroid,
            iphoneEphPub65: iosEphPub65,
            androidEphPub65: andEphPub65
        )
        XCTAssertEqual(iosDerived, andDerived)

        XCTAssertEqual(Self.hexFromData(iosDerived.ecdhStatic), try XCTUnwrap(hk["ecdh_static_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.ecdhEph), try XCTUnwrap(hk["ecdh_eph_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.shared), try XCTUnwrap(hk["shared_secret_64B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.salt), try XCTUnwrap(hk["salt_32B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.info), try XCTUnwrap(hk["info_139B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.prk), try XCTUnwrap(hk["prk_32B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.iphoneToAndroidKey), Self.goldenIphoneToAndroidKeyHex)
        XCTAssertEqual(Self.hexFromData(iosDerived.iphoneToAndroidKey), try XCTUnwrap(hk["iphoneToAndroidKey_32B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.androidToIphoneKey), Self.goldenAndroidToIphoneKeyHex)
        XCTAssertEqual(Self.hexFromData(iosDerived.androidToIphoneKey), try XCTUnwrap(hk["androidToIphoneKey_32B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.macKey), try XCTUnwrap(hk["macKey_32B_hex"] as? String))
        XCTAssertEqual(Self.hexFromData(iosDerived.helloOkMac), Self.goldenHelloOkMacHex)
        XCTAssertEqual(Self.hexFromData(iosDerived.helloOkMac), try XCTUnwrap(hk["hello_ok_mac_hex"] as? String))

        let helloOkMacB64 = try XCTUnwrap(hk["hello_ok_mac_b64url"] as? String)
        XCTAssertEqual(BridgeCrypto.b64UrlEncode(iosDerived.helloOkMac), helloOkMacB64)
        XCTAssertTrue(BridgeCrypto.verifyHelloOkMac(macKey: iosDerived.macKey, macB64Url: helloOkMacB64))
        XCTAssertFalse(BridgeCrypto.verifyHelloOkMac(macKey: iosDerived.macKey, macB64Url: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))

        let builtHelloData = try BridgeCrypto.buildHelloJsonData(
            iphoneEphPub65: iosEphPub65,
            ncIphone16: ncIphone
        )
        XCTAssertEqual(String(data: builtHelloData, encoding: .utf8), try XCTUnwrap(hk["hello_json"] as? String))
    }

    // MARK: - 3. Rotating Advertising Token

    func testAdvertisingTokenVectorsMatchByteForByte() throws {
        let vectors = try Self.loadTestVectors()
        let qp = try XCTUnwrap(vectors["qr_and_pair"] as? [String: Any])
        let adv = try XCTUnwrap(vectors["advertising_token"] as? [String: Any])

        let andStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["android_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["iphone_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )

        let iosAdvKey = try BridgeCrypto.computeAdvKey(myStaticPriv: iosStaticPriv, peerStaticPub: andStaticPriv.publicKey)
        let andAdvKey = try BridgeCrypto.computeAdvKey(myStaticPriv: andStaticPriv, peerStaticPub: iosStaticPriv.publicKey)
        XCTAssertEqual(iosAdvKey, andAdvKey)
        XCTAssertEqual(Self.hexFromData(iosAdvKey), try XCTUnwrap(adv["adv_key_hex"] as? String))

        let rand2 = try Self.dataFromHex(try XCTUnwrap(adv["rand_2B_hex"] as? String))
        let expectedMfrHex = try XCTUnwrap(adv["mfr_data_6B_hex"] as? String)
        XCTAssertEqual(expectedMfrHex, Self.goldenMfrData6BHex)

        let built6B = try BridgeCrypto.buildRotatingAdvData(advKey: andAdvKey, rand2Override: rand2)
        XCTAssertEqual(Self.hexFromData(built6B), expectedMfrHex)
        XCTAssertTrue(BridgeCrypto.verifyRotatingAdvData(advKey: iosAdvKey, mfrData6B: built6B))

        var tampered = built6B
        tampered[5] ^= 0xFF
        XCTAssertFalse(BridgeCrypto.verifyRotatingAdvData(advKey: iosAdvKey, mfrData6B: tampered))

        // CoreBluetooth 8-byte 0xFFFF manufacturer data matching
        let transport = BleBridgeTransport(
            iphoneStaticPriv: iosStaticPriv,
            pairedAndroidStaticPub: andStaticPriv.publicKey
        )
        let cbMfr8B = Data([0xFF, 0xFF]) + built6B
        XCTAssertTrue(transport.matchesManufacturerData(cbMfr8B))
        XCTAssertFalse(transport.matchesManufacturerData(Data([0xFE, 0xFF]) + built6B))
        XCTAssertFalse(transport.matchesManufacturerData(built6B))
    }

    // MARK: - 4. AES-256-GCM Channels & Raw DEFLATE

    func testAesGcmChannelsMatchByteForByte() throws {
        let vectors = try Self.loadTestVectors()
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])
        let chans = try XCTUnwrap(vectors["aes_gcm_channels"] as? [String: Any])

        let i2aKey = try Self.dataFromHex(try XCTUnwrap(hk["iphoneToAndroidKey_32B_hex"] as? String))
        let a2iKey = try Self.dataFromHex(try XCTUnwrap(hk["androidToIphoneKey_32B_hex"] as? String))

        let iosSession = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
        let andSession = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)

        // Ch 1: iOS -> Android Control
        let ch1 = try XCTUnwrap(chans["ch1_ios_to_and_ctrl"] as? [String: Any])
        let ch1Nonce = try BridgeAesGcmSession.makeNonceBytes(channel: 1, counter: 1)
        XCTAssertEqual(Self.hexFromData(ch1Nonce), try XCTUnwrap(ch1["nonce_12B_hex"] as? String))
        let ch1Pt = Data(try XCTUnwrap(ch1["plaintext_utf8"] as? String).utf8)
        let ch1WireData = try iosSession.encryptControlJsonData(ch1Pt)
        XCTAssertEqual(String(data: ch1WireData, encoding: .utf8), try XCTUnwrap(ch1["wire_json"] as? String))
        let ch1Decrypted = try andSession.decryptControlData(ch1WireData)
        XCTAssertEqual(ch1Decrypted["t"] as? String, "ready")

        // Ch 2: Android -> iOS Control
        let ch2 = try XCTUnwrap(chans["ch2_and_to_ios_ctrl"] as? [String: Any])
        let ch2Nonce = try BridgeAesGcmSession.makeNonceBytes(channel: 2, counter: 1)
        XCTAssertEqual(Self.hexFromData(ch2Nonce), try XCTUnwrap(ch2["nonce_12B_hex"] as? String))
        let ch2Pt = Data(try XCTUnwrap(ch2["plaintext_utf8"] as? String).utf8)
        let ch2WireData = try andSession.encryptControlJsonData(ch2Pt)
        XCTAssertEqual(String(data: ch2WireData, encoding: .utf8), try XCTUnwrap(ch2["wire_json"] as? String))
        let ch2Decrypted = try iosSession.decryptControlData(ch2WireData)
        XCTAssertEqual(ch2Decrypted["t"] as? String, "pong")

        // Ch 2: zero-byte plaintext
        let ch2Zero = try XCTUnwrap(chans["ch2_zero_byte_plaintext"] as? [String: Any])
        let ch2ZeroTxWire = try andSession.encryptControlJsonData(Data(), counterOverride: 2)
        XCTAssertEqual(String(data: ch2ZeroTxWire, encoding: .utf8), try XCTUnwrap(ch2Zero["wire_json"] as? String))
        let ch2ZeroCt = try Self.dataFromHex(try XCTUnwrap(ch2Zero["ct_plus_tag_hex"] as? String))
        let ch2ZeroDec = try iosSession.decryptRaw(channel: 2, counter: 2, ctPlusTag: ch2ZeroCt)
        XCTAssertEqual(ch2ZeroDec, Data())

        // Ch 3: iOS -> Android Audio
        let ch3 = try XCTUnwrap(chans["ch3_ios_to_and_audio"] as? [String: Any])
        let ch3Pt = try Self.dataFromHex(try XCTUnwrap(ch3["plaintext_hex"] as? String))
        let ch3Wire = try iosSession.encryptAudio(ch3Pt)
        XCTAssertEqual(Self.hexFromData(ch3Wire), try XCTUnwrap(ch3["wire_bytes_hex"] as? String))
        let (ch3Cnt, ch3Dec) = try andSession.decryptAudio(ch3Wire)
        XCTAssertEqual(ch3Cnt, 1)
        XCTAssertEqual(ch3Dec, ch3Pt)

        // Ch 3: UInt32 max boundary
        let ch3Max = try XCTUnwrap(chans["ch3_uint32_max_boundary"] as? [String: Any])
        let ch3MaxNonce = try BridgeAesGcmSession.makeNonceBytes(channel: 3, counter: UInt64(UInt32.max))
        XCTAssertEqual(Self.hexFromData(ch3MaxNonce), try XCTUnwrap(ch3Max["nonce_12B_hex"] as? String))
        let ch3MaxPt = try Self.dataFromHex(try XCTUnwrap(ch3Max["plaintext_hex"] as? String))
        let ch3MaxWire = try iosSession.encryptAudio(ch3MaxPt, counterOverride: UInt64(UInt32.max))
        XCTAssertEqual(Self.hexFromData(ch3MaxWire), try XCTUnwrap(ch3Max["wire_bytes_hex"] as? String))
        let (ch3MaxCnt, ch3MaxDec) = try andSession.decryptAudio(ch3MaxWire)
        XCTAssertEqual(ch3MaxCnt, UInt64(UInt32.max))
        XCTAssertEqual(ch3MaxDec, ch3MaxPt)

        // Ch 4: Android -> iOS Audio (including non-zero startIndex Data slice check)
        let ch4 = try XCTUnwrap(chans["ch4_and_to_ios_audio"] as? [String: Any])
        let ch4Pt = try Self.dataFromHex(try XCTUnwrap(ch4["plaintext_hex"] as? String))
        let ch4Wire = try andSession.encryptAudio(ch4Pt)
        XCTAssertEqual(Self.hexFromData(ch4Wire), try XCTUnwrap(ch4["wire_bytes_hex"] as? String))
        let prefixed = Data([0xAA, 0xBB]) + ch4Wire
        let slice = prefixed.dropFirst(2)
        let (ch4Cnt, ch4Dec) = try iosSession.decryptAudio(slice)
        XCTAssertEqual(ch4Cnt, 1)
        XCTAssertEqual(ch4Dec, ch4Pt)

        // Ch 5: Uncompressed
        let ch5Uncomp = try XCTUnwrap(chans["ch5_uncompressed"] as? [String: Any])
        let ch5UncompPt = Data(try XCTUnwrap(ch5Uncomp["plaintext_utf8"] as? String).utf8)
        let ch5UncompTxWire = try andSession.encryptBulkJsonData(ch5UncompPt, msgType: "contacts")
        XCTAssertEqual(String(data: ch5UncompTxWire, encoding: .utf8), try XCTUnwrap(ch5Uncomp["wire_json"] as? String))
        let ch5UncompWire = Data(try XCTUnwrap(ch5Uncomp["wire_json"] as? String).utf8)
        let ch5UncompDec = try iosSession.decryptControlData(ch5UncompWire)
        XCTAssertEqual(ch5UncompDec["t"] as? String, "contacts")

        // Ch 5: 199B vs 200B vs incompressible >= 200B compression threshold (isolated session so iosSession.maxRx[5] stays 1)
        let threshAnd = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
        let threshIos = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)

        let exact199 = Data(("{\"t\":\"contacts\",\"d\":\"" + String(repeating: "a", count: 176) + "\"}").utf8)
        XCTAssertEqual(exact199.count, 199)
        let wire199 = try threshAnd.encryptBulkJsonData(exact199, msgType: "contacts")
        let obj199 = try XCTUnwrap(try JSONSerialization.jsonObject(with: wire199) as? [String: Any])
        XCTAssertNil(obj199["z"])
        let dec199 = try threshIos.decryptControl(obj199)
        XCTAssertEqual((dec199["d"] as? String)?.count, 176)

        let exact200 = Data(("{\"t\":\"contacts\",\"d\":\"" + String(repeating: "a", count: 177) + "\"}").utf8)
        XCTAssertEqual(exact200.count, 200)
        let wire200 = try threshAnd.encryptBulkJsonData(exact200, msgType: "contacts")
        let obj200 = try XCTUnwrap(try JSONSerialization.jsonObject(with: wire200) as? [String: Any])
        XCTAssertEqual(obj200["z"] as? Int, 1)
        let dec200 = try threshIos.decryptControl(obj200)
        XCTAssertEqual((dec200["d"] as? String)?.count, 177)

        var prng: UInt64 = 0x9E37_79B9_7F4A_7C15
        var randHex = ""
        for _ in 0..<120 {
            prng = prng &* 6364136223846793005 &+ 1442695040888963407
            randHex += String(format: "%02x", UInt8((prng >> 56) & 0xFF))
        }
        let incompData = Data(("{\"t\":\"contacts\",\"d\":\"" + randHex + "\"}").utf8)
        XCTAssertGreaterThanOrEqual(incompData.count, 200)
        let wireIncomp = try threshAnd.encryptBulkJsonData(incompData, msgType: "contacts")
        let objIncomp = try XCTUnwrap(try JSONSerialization.jsonObject(with: wireIncomp) as? [String: Any])
        XCTAssertNil(objIncomp["z"])
        let decIncomp = try threshIos.decryptControl(objIncomp)
        XCTAssertEqual(decIncomp["d"] as? String, randHex)

        // Ch 5: Raw DEFLATE ("z": 1) — ch5_deflated uses counter 2 (> iosSession.maxRx[5] == 1)
        let ch5Deflated = try XCTUnwrap(chans["ch5_deflated"] as? [String: Any])
        let goldenDeflatedRaw = try Self.dataFromHex(try XCTUnwrap(ch5Deflated["deflated_raw_hex"] as? String))
        let goldenCh5PtStr = try XCTUnwrap(ch5Deflated["plaintext_utf8"] as? String)
        let inflatedGolden = try BridgeCrypto.inflateRawBounded(goldenDeflatedRaw)
        XCTAssertEqual(String(data: inflatedGolden, encoding: .utf8), goldenCh5PtStr)

        let ch5DeflatedWire = Data(try XCTUnwrap(ch5Deflated["wire_json"] as? String).utf8)
        let ch5DeflatedDec = try iosSession.decryptControlData(ch5DeflatedWire)
        XCTAssertEqual(ch5DeflatedDec["t"] as? String, "contacts")
        XCTAssertEqual((ch5DeflatedDec["list"] as? [[String: Any]])?.count, 3)
        XCTAssertEqual(try iosSession.maxRxCounter(channel: 5), 2)

        // Round-trip Swift DEFLATE -> inflate
        let swiftDeflated = try XCTUnwrap(try BridgeCrypto.tryDeflateIfSmaller(Data(goldenCh5PtStr.utf8)))
        XCTAssertEqual(try BridgeCrypto.inflateRawBounded(swiftDeflated), Data(goldenCh5PtStr.utf8))

        // Empty raw deflate [0x03, 0x00] -> empty Data(), empty input rejected, corrupt rejected
        XCTAssertEqual(try BridgeCrypto.inflateRawBounded(Data([0x03, 0x00])), Data())
        XCTAssertThrowsError(try BridgeCrypto.inflateRawBounded(Data()))
        XCTAssertThrowsError(try BridgeCrypto.inflateRawBounded(Data([0xFF, 0xFF, 0xFF, 0xFF])))

        // Strict JSON checks ("z" rejected on "x" on fresh session, bool/float/negative rejected)
        let bogusAnd = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
        let bogusIos = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
        let bogusXWithZ = try bogusAnd.encryptControlJsonData(Data("{\"t\":\"ping\"}".utf8))
        var bogusObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: bogusXWithZ) as? [String: Any])
        bogusObj["z"] = 1
        XCTAssertThrowsError(try bogusIos.decryptControl(bogusObj)) { error in
            XCTAssertEqual(error as? BridgeCryptoError, .invalidCompressionFlag)
        }
        XCTAssertNil(BridgeCrypto.extractStrictNonNegativeInt64(true as NSNumber))
        XCTAssertNil(BridgeCrypto.extractStrictNonNegativeInt64(1.5 as NSNumber))
        XCTAssertNil(BridgeCrypto.extractStrictNonNegativeInt64(-1 as NSNumber))
    }

    // MARK: - 5. Binary Audio Frames & Telemetry

    func testAudioFramesAndTelemetryVectorsMatchByteForByte() throws {
        let vectors = try Self.loadTestVectors()
        let af = try XCTUnwrap(vectors["audio_frames"] as? [String: Any])

        // u-law 8 kHz
        let ulaw = try XCTUnwrap(af["ulaw_8khz"] as? [String: Any])
        let ulawFrames = try (try XCTUnwrap(ulaw["frames_hex"] as? [String])).map { try Self.dataFromHex($0) }
        let ulawPkt = AudioPacket(seq: 1, codec: .ulaw, frames: ulawFrames)
        let ulawEncoded = try ulawPkt.encode()
        XCTAssertEqual(Self.hexFromData(ulawEncoded), try XCTUnwrap(ulaw["encoded_hex"] as? String))
        XCTAssertEqual(try AudioPacket.decode(ulawEncoded), ulawPkt)

        // Opus 16 kHz (2 frames)
        let opus = try XCTUnwrap(af["opus_16khz_2frames"] as? [String: Any])
        let opusFrames = try (try XCTUnwrap(opus["frames_hex"] as? [String])).map { try Self.dataFromHex($0) }
        let opusPkt = AudioPacket(seq: 42, codec: .opus, frames: opusFrames)
        let opusEncoded = try opusPkt.encode()
        XCTAssertEqual(Self.hexFromData(opusEncoded), try XCTUnwrap(opus["encoded_hex"] as? String))
        XCTAssertEqual(try AudioPacket.decode(opusEncoded), opusPkt)

        // Telemetry rx
        let rx = try XCTUnwrap(af["telemetry_rx"] as? [String: Any])
        let rxEncoded = AudioTelemetry.encodeRxAck(seq: 43, codec: .opus, ackBytesOffset: 123456)
        XCTAssertEqual(Self.hexFromData(rxEncoded), try XCTUnwrap(rx["encoded_hex"] as? String))
        XCTAssertEqual(AudioTelemetry.decode(rxEncoded), .rx(seq: 43, codec: .opus, ackBytesOffset: 123456))

        // Telemetry vq
        let vq = try XCTUnwrap(af["telemetry_vq"] as? [String: Any])
        let vqEncoded = AudioTelemetry.encodeVoiceQuality(seq: 44, codec: .opus, metric0: 15, metric1: 320, routeKind: 2)
        XCTAssertEqual(Self.hexFromData(vqEncoded), try XCTUnwrap(vq["encoded_hex"] as? String))
        XCTAssertEqual(AudioTelemetry.decode(vqEncoded), .vq(seq: 44, codec: .opus, metric0: 15, metric1: 320, routeKind: 2))

        // Negative bounds
        XCTAssertThrowsError(try AudioPacket.decode(Data([0x01, 0x00, 0x01])))
        XCTAssertThrowsError(try AudioPacket.decode(Data([0x01, 0x00, 0x02, 0x00])))
        XCTAssertThrowsError(try AudioPacket.decode(Data([0x01, 0x00, 0x01, 0x00])))
        XCTAssertThrowsError(try AudioPacket.decode(Data([0x01, 0x00, 0x01, 0x01, 0x00, 0x00])))
        XCTAssertThrowsError(try AudioPacket.decode(Data([0x01, 0x00, 0x01, 0x01, 0x10, 0x00, 0xAA])))
        XCTAssertThrowsError(try AudioPacket(seq: 1, codec: .opus, frames: []).encode())
        XCTAssertThrowsError(try AudioPacket(seq: 1, codec: .opus, frames: [Data()]).encode())
    }

    // MARK: - 6. Anti-Replay (Monotonic & 64-Bit Sliding Bitmask)

    func testAntiReplayVectorsCh1AndCh3MatchEveryStep() throws {
        let vectors = try Self.loadTestVectors()
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])
        let ar = try XCTUnwrap(vectors["anti_replay_cases"] as? [String: Any])

        let i2aKey = try Self.dataFromHex(try XCTUnwrap(hk["iphoneToAndroidKey_32B_hex"] as? String))
        let a2iKey = try Self.dataFromHex(try XCTUnwrap(hk["androidToIphoneKey_32B_hex"] as? String))

        // Ch 1 monotonic (iOS TX -> Android RX)
        let iosTx = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
        let andRx = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
        let ch1Steps = try XCTUnwrap(ar["ch1_monotonic"] as? [[String: Any]])
        for step in ch1Steps {
            let cnt = UInt64(try XCTUnwrap(step["counter"] as? Int))
            let tamper = try XCTUnwrap(step["tamper_tag"] as? Bool)
            let expectedAccept = try XCTUnwrap(step["expected_accept"] as? Bool)
            let expectedMax = Int64(try XCTUnwrap(step["expected_max_seen"] as? Int))

            var env = try iosTx.encryptControl(["t": "ping", "ts": Int64(cnt)], counterOverride: cnt)
            if tamper {
                var ct = try XCTUnwrap(BridgeCrypto.b64UrlDecode(try XCTUnwrap(env["d"] as? String)))
                ct[ct.count - 1] ^= 0xFF
                env["d"] = BridgeCrypto.b64UrlEncode(ct)
            }
            if expectedAccept {
                _ = try andRx.decryptControl(env)
            } else {
                XCTAssertThrowsError(try andRx.decryptControl(env))
            }
            XCTAssertEqual(try andRx.maxRxCounter(channel: 1), expectedMax)
        }

        // Ch 3 64-bit sliding bitmask
        let ch3Steps = try XCTUnwrap(ar["ch3_sliding_bitmask_64"] as? [[String: Any]])
        for step in ch3Steps {
            let cnt = UInt64(try XCTUnwrap(step["counter"] as? Int))
            let tamper = try XCTUnwrap(step["tamper_tag"] as? Bool)
            let expectedAccept = try XCTUnwrap(step["expected_accept"] as? Bool)
            let expectedMax = Int64(try XCTUnwrap(step["expected_max_seen"] as? Int))
            let expectedMaskHex = try XCTUnwrap(step["expected_mask_hex"] as? String)
            let expectedMask = try XCTUnwrap(UInt64(expectedMaskHex, radix: 16))

            var wire = try iosTx.encryptAudio(Data([0x01, 0x02, 0x03]), counterOverride: cnt)
            if tamper {
                wire[wire.count - 1] ^= 0xFF
            }
            if expectedAccept {
                let (decCnt, _) = try andRx.decryptAudio(wire)
                XCTAssertEqual(decCnt, cnt)
            } else {
                XCTAssertThrowsError(try andRx.decryptAudio(wire))
            }
            XCTAssertEqual(try andRx.maxRxCounter(channel: 3), expectedMax)
            XCTAssertEqual(try andRx.rxWindowMask(channel: 3), expectedMask)
        }

        // Ch 4 (iOS RX) sliding window boundaries: 100 -> 37 ok, 36 rejected, plus shift = 63, 64, 130
        let ch4_100 = try andRx.encryptAudio(Data("a100".utf8), counterOverride: 100)
        let ch4_37 = try andRx.encryptAudio(Data("a37".utf8), counterOverride: 37)
        let ch4_36 = try andRx.encryptAudio(Data("a36".utf8), counterOverride: 36)
        XCTAssertEqual(try iosTx.decryptAudio(ch4_100).counter, 100)
        XCTAssertEqual(try iosTx.decryptAudio(ch4_37).counter, 37)
        XCTAssertThrowsError(try iosTx.decryptAudio(ch4_36))

        let ch4_163 = try andRx.encryptAudio(Data("a163".utf8), counterOverride: 163)
        XCTAssertEqual(try iosTx.decryptAudio(ch4_163).counter, 163)
        XCTAssertEqual(try iosTx.rxWindowMask(channel: 4), (UInt64(1) << 63) | 1)
        XCTAssertThrowsError(try iosTx.decryptAudio(ch4_100))

        let ch4_227 = try andRx.encryptAudio(Data("a227".utf8), counterOverride: 227)
        XCTAssertEqual(try iosTx.decryptAudio(ch4_227).counter, 227)
        XCTAssertEqual(try iosTx.rxWindowMask(channel: 4), 1)
        XCTAssertThrowsError(try iosTx.decryptAudio(ch4_163))

        let ch4_357 = try andRx.encryptAudio(Data("a357".utf8), counterOverride: 357)
        XCTAssertEqual(try iosTx.decryptAudio(ch4_357).counter, 357)
        XCTAssertEqual(try iosTx.rxWindowMask(channel: 4), 1)
    }

    // MARK: - 7. Fragmentation & Reassembly

    func testFragmentationVectorsMatchByteForByte() throws {
        let vectors = try Self.loadTestVectors()
        let frag = try XCTUnwrap(vectors["fragmentation"] as? [String: Any])

        XCTAssertEqual(MessageFragmenter.computeG0(mtu: 23), 130)
        XCTAssertEqual(MessageFragmenter.computeG0(mtu: 185), 182)
        XCTAssertEqual(MessageFragmenter.computeG0(mtu: 515), 512)
        XCTAssertEqual(MessageFragmenter.computeG0(mtu: 1024), 512)

        for key in ["mtu_185_g0_182", "mtu_515_g0_512"] {
            let entry = try XCTUnwrap(frag[key] as? [String: Any])
            let mtu = try XCTUnwrap(entry["mtu"] as? Int)
            let g0 = try XCTUnwrap(entry["g0"] as? Int)
            let k = try XCTUnwrap(entry["k"] as? String)
            let original = try XCTUnwrap(entry["original_json"] as? String)
            let expectedChunks = try XCTUnwrap(entry["chunks"] as? [[String: Any]])

            XCTAssertEqual(MessageFragmenter.computeG0(mtu: mtu), g0)
            let packets = try MessageFragmenter.fragmentJson(original, g0: g0, fragIdOverride: k)
            XCTAssertEqual(packets.count, expectedChunks.count)

            let reassembler = FragmentReassembler()
            var reassembled: Data?
            for (idx, pkt) in packets.enumerated() {
                XCTAssertLessThanOrEqual(pkt.count, g0)
                let expectedFragJson = try XCTUnwrap(expectedChunks[idx]["frag_json"] as? String)
                XCTAssertEqual(String(data: pkt, encoding: .utf8), expectedFragJson)
                reassembled = reassembler.feed(pkt)
            }
            let outData = try XCTUnwrap(reassembled)
            let parsedOut = try XCTUnwrap(try JSONSerialization.jsonObject(with: outData) as? [String: Any])
            let parsedOrig = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(original.utf8)) as? [String: Any])
            XCTAssertTrue(NSDictionary(dictionary: parsedOut).isEqual(to: parsedOrig))
        }

        // UTF-8 multi-byte + heavy escaping + out-of-order + clear()
        let expectedUnicodeBody = "سلام🎉\"\\\n" + String(repeating: "あ", count: 90)
        let unicodeJson = "{\"t\":\"sms\",\"body\":\"سلام🎉\\\"\\\\\\n" + String(repeating: "あ", count: 90) + "\"}"
        let uniChunks = try MessageFragmenter.fragmentJson(unicodeJson, g0: 130, fragIdOverride: "u1234567")
        XCTAssertGreaterThan(uniChunks.count, 1)
        let reassembler = FragmentReassembler()
        var uniReassembled: Data?
        for chunk in uniChunks.reversed() {
            XCTAssertLessThanOrEqual(chunk.count, 130)
            uniReassembled = reassembler.feed(chunk)
        }
        let uniOutData = try XCTUnwrap(uniReassembled)
        let uniOutObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: uniOutData) as? [String: Any])
        XCTAssertEqual(uniOutObj["t"] as? String, "sms")
        XCTAssertEqual(uniOutObj["body"] as? String, expectedUnicodeBody)

        // Mismatched n & disconnect clear()
        XCTAssertNil(reassembler.feed(Data("{\"t\":\"frag\",\"k\":\"bad1\",\"i\":0,\"n\":2,\"d\":\"{\"}".utf8)))
        XCTAssertNil(reassembler.feed(Data("{\"t\":\"frag\",\"k\":\"bad1\",\"i\":1,\"n\":3,\"d\":\"}\"}".utf8)))
        XCTAssertEqual(reassembler.pendingCount(), 1)
        reassembler.clear()
        XCTAssertEqual(reassembler.pendingCount(), 0)
    }

    // MARK: - 8. Transport State Machine, CallEvent & SmsMessage

    func testTransportHandshakeCallAndSmsRoundTrips() throws {
        let vectors = try Self.loadTestVectors()
        let qp = try XCTUnwrap(vectors["qr_and_pair"] as? [String: Any])
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])

        let andStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["android_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["iphone_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosEphPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((hk["iphone_eph"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let andEphPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((hk["android_eph"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let ncIphone = try Self.dataFromHex(try XCTUnwrap(hk["nc_iphone_hex"] as? String))

        let transport = BleBridgeTransport(iphoneStaticPriv: iosStaticPriv)
        var sentControl = [Data]()
        var receivedCalls = [CallEvent]()
        var receivedSms = [SmsMessage]()
        transport.onSendControl = { sentControl.append($0) }
        transport.onCallEvent = { receivedCalls.append($0) }
        transport.onSmsMessage = { receivedSms.append($0) }

        // Pair -> pair_ok
        try transport.startPairing(qrPayload: Self.goldenQrPayload)
        XCTAssertEqual(transport.state, .pairing)
        XCTAssertEqual(sentControl.count, 1)
        try transport.handleIncomingControlData(Data("{\"t\":\"pair_ok\"}".utf8))
        XCTAssertEqual(transport.state, .idle)
        XCTAssertNotNil(transport.pairedAndroidStaticPub)

        // Hello -> tampered hello_ok rejected -> valid hello_ok -> ready sent
        sentControl.removeAll()
        try transport.startHandshake(ephPrivOverride: iosEphPriv, ncIphoneOverride: ncIphone)
        XCTAssertEqual(transport.state, .handshaking)
        let badHelloOk = "{\"t\":\"hello_ok\",\"e\":\"\(BridgeCrypto.b64UrlEncode(BridgeCrypto.encodePublicKey(andEphPriv.publicKey)))\",\"nc\":\"\(try XCTUnwrap(hk["nc_android_b64url"] as? String))\",\"mac\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}"
        XCTAssertThrowsError(try transport.handleIncomingControlData(Data(badHelloOk.utf8)))
        XCTAssertNotEqual(transport.state, .encrypted)

        try transport.startHandshake(ephPrivOverride: iosEphPriv, ncIphoneOverride: ncIphone)
        let goodHelloOk = try XCTUnwrap(hk["hello_ok_json"] as? String)
        try transport.handleIncomingControlData(Data(goodHelloOk.utf8))
        XCTAssertEqual(transport.state, .encrypted)

        let keys = try XCTUnwrap(transport.session)
        let androidPeer = try BridgeAesGcmSession(txKey: keys.rxKeyCopy(), rxKey: keys.txKeyCopy(), role: .android)

        // Inbound CallEvent + SmsMessage
        let ringWire = try androidPeer.encryptControl(["t": "ring", "id": "call-1", "num": "+15550101", "name": "Alice"])
        try transport.handleIncomingControlData(try JSONSerialization.data(withJSONObject: ringWire))
        XCTAssertEqual(receivedCalls, [.ring(id: "call-1", num: "+15550101", name: "Alice")])

        let smsWire = try androidPeer.encryptControl(["t": "sms", "id": "sms-1", "from": "+15550102", "body": "Hi", "ts": 1732572000000, "sim": 0])
        try transport.handleIncomingControlData(try JSONSerialization.data(withJSONObject: smsWire))
        XCTAssertEqual(receivedSms.first?.body, "Hi")

        // Outbound CallCommand + SmsCommand
        try transport.sendCallCommand(.dial(id: "c2", to: "+15550103", sim: 0, rk: nil))
        try transport.sendSmsCommand(.sendSms(id: "s2", to: "+15550104", body: "Hello", sim: 0))
        XCTAssertThrowsError(try transport.sendCallCommand(.dtmf(d: "X")))

        // Disconnect clears partial state while keeping pairing
        transport.onDisconnect()
        XCTAssertEqual(transport.state, .idle)
        XCTAssertNotNil(transport.pairedAndroidStaticPub)
        XCTAssertEqual(andStaticPriv.publicKey.x963Representation, transport.pairedAndroidStaticPub?.x963Representation)
    }

    func testTransportFlowControlRxAckAndLifecycleEdgeCases() throws {
        let vectors = try Self.loadTestVectors()
        let qp = try XCTUnwrap(vectors["qr_and_pair"] as? [String: Any])
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])

        let andStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["android_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["iphone_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosEphPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((hk["iphone_eph"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let ncIphone = try Self.dataFromHex(try XCTUnwrap(hk["nc_iphone_hex"] as? String))
        let goodHelloOk = try XCTUnwrap(hk["hello_ok_json"] as? String)

        let transport = BleBridgeTransport(
            iphoneStaticPriv: iosStaticPriv,
            pairedAndroidStaticPub: andStaticPriv.publicKey,
            enableFlowControl: true
        )
        var sentControl = [Data]()
        var sentAudio = [Data]()
        var receivedCalls = [CallEvent]()
        var receivedSmsStatuses = [SmsStatusEvent]()
        var receivedSyncEvents = [SyncEvent]()
        var receivedErrors = [String]()
        transport.onSendControl = { sentControl.append($0) }
        transport.onSendAudio = { sentAudio.append($0) }
        transport.onCallEvent = { receivedCalls.append($0) }
        transport.onSmsStatus = { receivedSmsStatuses.append($0) }
        transport.onSyncEvent = { receivedSyncEvents.append($0) }
        transport.onError = { receivedErrors.append($0) }

        // Handshake -> encrypted -> ready(fc:1,z:1)
        try transport.startHandshake(ephPrivOverride: iosEphPriv, ncIphoneOverride: ncIphone)
        try transport.handleIncomingControlData(Data(goodHelloOk.utf8))
        XCTAssertEqual(transport.state, .encrypted)
        XCTAssertEqual(transport.rxControlBytes, 0)

        let keys = try XCTUnwrap(transport.session)
        let androidPeer = try BridgeAesGcmSession(txKey: keys.rxKeyCopy(), rxKey: keys.txKeyCopy(), role: .android)

        // Verify ready packet
        let readyPacket = try XCTUnwrap(sentControl.last)
        let readyDecrypted = try androidPeer.decryptControlData(readyPacket)
        XCTAssertEqual(readyDecrypted["t"] as? String, "ready")
        XCTAssertEqual(readyDecrypted["fc"] as? Int, 1)
        XCTAssertEqual(readyDecrypted["z"] as? Int, 1)

        // Ping without ts -> pong without ts + Ch 3 rx ACK emitted
        sentControl.removeAll()
        sentAudio.removeAll()
        let pingNoTsWire = try JSONSerialization.data(
            withJSONObject: try androidPeer.encryptControl(["t": "ping"]),
            options: [.withoutEscapingSlashes]
        )
        try transport.handleIncomingControlData(pingNoTsWire)
        XCTAssertEqual(transport.rxControlBytes, Int64(pingNoTsWire.count))
        XCTAssertEqual(sentControl.count, 1)
        let pongDec = try androidPeer.decryptControlData(sentControl[0])
        XCTAssertEqual(pongDec["t"] as? String, "pong")
        XCTAssertNil(pongDec["ts"])

        XCTAssertEqual(sentAudio.count, 1)
        let (_, rxAck1Pt) = try androidPeer.decryptAudio(sentAudio[0])
        XCTAssertEqual(AudioTelemetry.decode(rxAck1Pt), .rx(seq: 0, codec: .opus, ackBytesOffset: Int64(pingNoTsWire.count)))

        // Fragmented Ch 5 bulk message emits rx ACK per fragment chunk
        let longBody = String(repeating: "x", count: 240)
        let bulkWire = try androidPeer.encryptBulkJsonData(
            Data("{\"t\":\"contacts\",\"v\":\"abc\",\"pg\":0,\"pgs\":1,\"list\":[{\"id\":\"1\",\"n\":\"\(longBody)\",\"p\":[[\"+1\",\"M\"]]}]}".utf8),
            msgType: "contacts"
        )
        let bulkStr = try XCTUnwrap(String(data: bulkWire, encoding: .utf8))
        let bulkChunks = try MessageFragmenter.fragmentJson(bulkStr, g0: 130, fragIdOverride: "fc123456")
        var expectedBytes = Int64(pingNoTsWire.count)
        for chunk in bulkChunks {
            expectedBytes += Int64(chunk.count)
            try transport.handleIncomingControlData(chunk)
        }
        XCTAssertEqual(transport.rxControlBytes, expectedBytes)
        XCTAssertEqual(sentAudio.count, 1 + bulkChunks.count)
        let (_, rxAckLastPt) = try androidPeer.decryptAudio(try XCTUnwrap(sentAudio.last))
        XCTAssertEqual(
            AudioTelemetry.decode(rxAckLastPt),
            .rx(seq: UInt16(bulkChunks.count), codec: .opus, ackBytesOffset: expectedBytes)
        )
        if case let .contacts(v, pg, pgs, list, _) = receivedSyncEvents.last {
            XCTAssertEqual(v, "abc")
            XCTAssertEqual(pg, 0)
            XCTAssertEqual(pgs, 1)
            XCTAssertEqual(list.count, 1)
        } else {
            XCTFail("Expected parsed .contacts SyncEvent")
        }

        // CallEvent status without err + SmsStatusEvent + SyncCommand + DeviceInfoPayload
        let statusWire = try JSONSerialization.data(withJSONObject: try androidPeer.encryptControl(["t": "status", "audio": true]))
        try transport.handleIncomingControlData(statusWire)
        XCTAssertEqual(receivedCalls.last, .status(audio: true, err: ""))

        let smsStatWire = try JSONSerialization.data(withJSONObject: try androidPeer.encryptControl(["t": "sms_status", "id": "s1", "ok": true]))
        try transport.handleIncomingControlData(smsStatWire)
        XCTAssertEqual(receivedSmsStatuses.last, SmsStatusEvent(id: "s1", ok: true, err: nil))

        try transport.sendSyncCommand(.contactsReq(v: "abc"))
        try transport.sendSyncCommand(.callsReq(v: "def", tier: 1))
        try transport.sendSyncCommand(.smsLogReq(v: "10:5", tier: 2))
        try transport.sendSyncCommand(.addContact(name: "Alice", to: "+15550101"))
        XCTAssertThrowsError(try transport.sendSyncCommand(.addContact(name: " ", to: "+1555")))
        try transport.sendDeviceInfo(DeviceInfoPayload(model: "iPhone15,2", name: "My iPhone", os: "iOS 17", hw: "arm64", app: "1.0"))
        try transport.sendPing(ts: 123)
        try transport.sendUnpaired()

        // Unpaired -> restart preserves .unpaired
        let unpairedWire = try JSONSerialization.data(withJSONObject: try androidPeer.encryptControl(["t": "unpaired"]))
        try transport.handleIncomingControlData(unpairedWire)
        XCTAssertEqual(transport.state, .unpaired)
        XCTAssertEqual(transport.rxControlBytes, 0)
        try transport.handleIncomingControlData(Data("{\"t\":\"restart\"}".utf8))
        XCTAssertEqual(transport.state, .unpaired)

        // Pairing + onDisconnect clears pendingPairingAndroidPub
        try transport.startPairing(qrPayload: Self.goldenQrPayload)
        XCTAssertEqual(transport.state, .pairing)
        transport.onDisconnect()
        XCTAssertEqual(transport.state, .idle)
        XCTAssertThrowsError(try transport.handleIncomingControlData(Data("{\"t\":\"pair_ok\"}".utf8)))
        XCTAssertTrue(receivedErrors.isEmpty)

        // Malformed hello_ok resets state to .idle and emits error callback
        let transport2 = BleBridgeTransport(
            iphoneStaticPriv: iosStaticPriv,
            pairedAndroidStaticPub: andStaticPriv.publicKey,
            enableFlowControl: false
        )
        var t2Control = [Data]()
        var t2Audio = [Data]()
        var t2Errors = [String]()
        transport2.onSendControl = { t2Control.append($0) }
        transport2.onSendAudio = { t2Audio.append($0) }
        transport2.onError = { t2Errors.append($0) }

        try transport2.startHandshake(ephPrivOverride: iosEphPriv, ncIphoneOverride: ncIphone)
        XCTAssertEqual(transport2.state, .handshaking)
        XCTAssertThrowsError(try transport2.handleIncomingControlData(Data("{\"t\":\"hello_ok\",\"e\":\"bad\"}".utf8)))
        XCTAssertEqual(transport2.state, .idle)
        XCTAssertEqual(t2Errors.count, 1)

        // With enableFlowControl == false, ready has fc:0 and no Ch 3 rx acks are emitted
        t2Control.removeAll()
        t2Audio.removeAll()
        try transport2.startHandshake(ephPrivOverride: iosEphPriv, ncIphoneOverride: ncIphone)
        try transport2.handleIncomingControlData(Data(goodHelloOk.utf8))
        let t2Keys = try XCTUnwrap(transport2.session)
        let andPeer2 = try BridgeAesGcmSession(txKey: t2Keys.rxKeyCopy(), rxKey: t2Keys.txKeyCopy(), role: .android)
        let ready2 = try andPeer2.decryptControlData(try XCTUnwrap(t2Control.last))
        XCTAssertEqual(ready2["fc"] as? Int, 0)
        let ping2 = try JSONSerialization.data(withJSONObject: try andPeer2.encryptControl(["t": "ping", "ts": 99]))
        try transport2.handleIncomingControlData(ping2)
        XCTAssertTrue(t2Audio.isEmpty)
    }

    func testTypedModelsAndAllSyncEvents() throws {
        // All CallEvent cases
        XCTAssertEqual(CallEvent.parse(["t": "ring", "id": "1", "num": "+1", "name": "A"]), .ring(id: "1", num: "+1", name: "A"))
        XCTAssertEqual(CallEvent.parse(["t": "connected", "id": "1"]), .connected(id: "1"))
        XCTAssertEqual(CallEvent.parse(["t": "answered", "id": "1"]), .answered(id: "1"))
        XCTAssertEqual(CallEvent.parse(["t": "answer_unknown", "id": "1"]), .answerUnknown(id: "1"))
        XCTAssertEqual(CallEvent.parse(["t": "call_state", "id": "1", "s": "ringing"]), .callState(id: "1", state: "ringing"))
        XCTAssertEqual(CallEvent.parse(["t": "end", "id": "1", "why": "remote", "ask": 1]), .end(id: "1", why: "remote", ask: true))
        XCTAssertEqual(CallEvent.parse(["t": "call_failed", "id": "1", "err": "busy"]), .callFailed(id: "1", err: "busy"))
        XCTAssertEqual(CallEvent.parse(["t": "audio_unavailable", "id": "1", "err": "no_adb"]), .audioUnavailable(id: "1", err: "no_adb"))
        XCTAssertEqual(CallEvent.parse(["t": "status", "audio": false]), .status(audio: false, err: ""))

        // SmsCommand.ack & CallCommand JSON serialization
        let ackData = try SmsCommand.ack(id: "sms-42").toJsonData()
        XCTAssertEqual(String(data: ackData, encoding: .utf8), "{\"t\":\"ack\",\"id\":\"sms-42\"}")
        let hangupData = try CallCommand.hangup(id: "c1").toJsonData()
        XCTAssertEqual(String(data: hangupData, encoding: .utf8), "{\"t\":\"hangup\",\"id\":\"c1\"}")

        // All SyncEvent cases
        let devJson: [String: Any] = [
            "t": "device", "name": "Pixel", "model": "Pixel 8", "os": "Android 15",
            "carrier": "Carrier", "battery": 88, "charging": true,
            "sims": [["slot": 0, "name": "SIM1", "num": "+15550001"]],
            "cc": "US", "fc": 1, "ks": 1, "sd": 1, "ans": 1, "z": 1, "off": ["sms"]
        ]
        if case let .device(info) = SyncEvent.parse(devJson) {
            XCTAssertEqual(info.model, "Pixel 8")
            XCTAssertEqual(info.battery, 88)
            XCTAssertEqual(info.sims, [AndroidSimInfo(slot: 0, name: "SIM1", num: "+15550001")])
        } else {
            XCTFail("Expected .device SyncEvent")
        }

        XCTAssertEqual(SyncEvent.parse(["t": "contacts_same", "v": "h1"]), .contactsSame(v: "h1"))
        XCTAssertEqual(SyncEvent.parse(["t": "contacts_err", "err": "perm"]), .contactsErr(err: "perm"))
        XCTAssertEqual(SyncEvent.parse(["t": "calls_same", "v": "h2"]), .callsSame(v: "h2"))
        XCTAssertEqual(SyncEvent.parse(["t": "calls_err", "err": "perm"]), .callsErr(err: "perm"))
        XCTAssertEqual(SyncEvent.parse(["t": "smslog_same", "v": "10:5"]), .smsLogSame(v: "10:5"))
        XCTAssertEqual(SyncEvent.parse(["t": "smslog_err", "err": "perm"]), .smsLogErr(err: "perm"))
        XCTAssertEqual(SyncEvent.parse(["t": "contacts_changed"]), .contactsChanged)
        XCTAssertEqual(SyncEvent.parse(["t": "calls_changed"]), .callsChanged)
        XCTAssertEqual(SyncEvent.parse(["t": "smslog_changed"]), .smsLogChanged)

        let callsJson: [String: Any] = [
            "t": "calls", "v": "h2", "pg": 0, "pgs": 1,
            "list": [["id": "1", "num": "+1555", "type": 1, "ts": 1732572000000, "dur": 45, "name": "Bob"]]
        ]
        XCTAssertEqual(
            SyncEvent.parse(callsJson),
            .calls(v: "h2", pg: 0, pgs: 1, list: [SyncCallLogEntry(id: "1", num: "+1555", type: 1, ts: 1732572000000, dur: 45, name: "Bob")])
        )

        let smsLogJson: [String: Any] = [
            "t": "smslog", "v": "10:1", "pg": 0, "pgs": 1, "mode": "add",
            "list": [["id": "10", "num": "+1555", "body": "Yo", "ts": 1732572000000, "sent": 1732572000000, "out": false]]
        ]
        XCTAssertEqual(
            SyncEvent.parse(smsLogJson),
            .smsLog(v: "10:1", pg: 0, pgs: 1, mode: "add", list: [SyncSmsLogEntry(id: "10", num: "+1555", body: "Yo", ts: 1732572000000, sent: 1732572000000, out: false)])
        )
    }

    // MARK: - 9. Negative & Boundary Cases (Kotlin M2 Parity)

    func testAesGcmNegativeAndBoundaryCases() throws {
        let vectors = try Self.loadTestVectors()
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])
        let i2aKey = try Self.dataFromHex(try XCTUnwrap(hk["iphoneToAndroidKey_32B_hex"] as? String))
        let a2iKey = try Self.dataFromHex(try XCTUnwrap(hk["androidToIphoneKey_32B_hex"] as? String))

        // 1. encryptAudio out-of-range counterOverride (0x1_0000_0000) leaves txCounters unchanged
        do {
            let ios = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
            let and = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
            XCTAssertEqual(try ios.currentTxCounter(channel: 3), 0)
            XCTAssertThrowsError(try ios.encryptAudio(Data("bad".utf8), counterOverride: 0x1_0000_0000)) { error in
                XCTAssertEqual(error as? BridgeCryptoError, .invalidCounter)
            }
            XCTAssertEqual(try ios.currentTxCounter(channel: 3), 0)
            let okFrame = try ios.encryptAudio(Data("ok".utf8))
            XCTAssertEqual(try ios.currentTxCounter(channel: 3), 1)
            let dec = try and.decryptAudio(okFrame)
            XCTAssertEqual(dec.counter, 1)
            XCTAssertEqual(dec.plaintext, Data("ok".utf8))
        }

        // 2. decryptAudio frames < 20 bytes (0, 1, 4, 19)
        do {
            let and = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
            for len in [0, 1, 4, 19] {
                XCTAssertThrowsError(try and.decryptAudio(Data(repeating: 0, count: len))) { error in
                    XCTAssertEqual(error as? BridgeCryptoError, .invalidPayload)
                }
            }
        }

        // 3. counter == 0 as initial packet accepted then duplicate 0 rejected (Ch 1 & Ch 3)
        do {
            let ios = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
            let and = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)

            let ch1Zero = try ios.encryptControl(["t": "ping"], counterOverride: 0)
            let dec1 = try and.decryptControl(ch1Zero)
            XCTAssertEqual(dec1["t"] as? String, "ping")
            XCTAssertEqual(try and.maxRxCounter(channel: 1), 0)
            XCTAssertThrowsError(try and.decryptControl(ch1Zero)) { error in
                XCTAssertEqual(error as? BridgeCryptoError, .replayRejected)
            }
            XCTAssertEqual(try and.maxRxCounter(channel: 1), 0)

            let ch3Zero = try ios.encryptAudio(Data([0xAA, 0xBB]), counterOverride: 0)
            let dec3 = try and.decryptAudio(ch3Zero)
            XCTAssertEqual(dec3.counter, 0)
            XCTAssertEqual(try and.maxRxCounter(channel: 3), 0)
            XCTAssertEqual(try and.rxWindowMask(channel: 3), 1)
            XCTAssertThrowsError(try and.decryptAudio(ch3Zero)) { error in
                XCTAssertEqual(error as? BridgeCryptoError, .replayRejected)
            }
        }

        // 4. Float 1.0 / overflow Int64.max + 1 (and missing/null/neg/string/bool) counter rejection
        do {
            let ios = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
            let and = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
            let valid1 = try ios.encryptControl(["t": "ping"], counterOverride: 1)
            let dStr = try XCTUnwrap(valid1["d"] as? String)

            XCTAssertNil(BridgeCrypto.extractStrictNonNegativeInt64(NSNumber(value: 1.0 as Double)))
            XCTAssertNil(BridgeCrypto.extractStrictNonNegativeInt64(NSNumber(value: UInt64(Int64.max) + 1)))

            let rawBadJsonStrings = [
                "{\"t\":\"x\",\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":null,\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":-1,\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":\"0\",\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":true,\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":1.0,\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":1.5,\"d\":\"\(dStr)\"}",
                "{\"t\":\"x\",\"c\":9223372036854775808,\"d\":\"\(dStr)\"}"
            ]
            for rawStr in rawBadJsonStrings {
                XCTAssertThrowsError(try and.decryptControlData(Data(rawStr.utf8))) { error in
                    XCTAssertEqual(error as? BridgeCryptoError, .invalidCounter)
                }
                XCTAssertEqual(try and.maxRxCounter(channel: 1), -1)
            }
        }

        // 5. End-to-end decryptControlData on Ch 5 "z": 1 with [0x03, 0x00] -> invalidJson & advances maxRx[5]
        do {
            let ios = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
            let nonce = try BridgeAesGcmSession.makeNonce(channel: 5, counter: 1)
            let sealed = try AES.GCM.seal(Data([0x03, 0x00]), using: SymmetricKey(data: a2iKey), nonce: nonce)
            var ctPlusTag = Data(capacity: sealed.ciphertext.count + sealed.tag.count)
            ctPlusTag.append(sealed.ciphertext)
            ctPlusTag.append(sealed.tag)
            let envStr = "{\"t\":\"xb\",\"c\":1,\"d\":\"\(BridgeCrypto.b64UrlEncode(ctPlusTag))\",\"z\":1}"
            XCTAssertThrowsError(try ios.decryptControlData(Data(envStr.utf8))) { error in
                XCTAssertEqual(error as? BridgeCryptoError, .invalidJson)
            }
            XCTAssertEqual(try ios.maxRxCounter(channel: 5), 1)
        }

        // 6. Cross-channel & wrong-key rejection -> authenticationFailed
        do {
            let ios = try BridgeAesGcmSession(txKey: i2aKey, rxKey: a2iKey, role: .iphone)
            let and = try BridgeAesGcmSession(txKey: a2iKey, rxKey: i2aKey, role: .android)
            let ch1Env = try ios.encryptControl(["t": "ping"])

            XCTAssertThrowsError(try ios.decryptControl(ch1Env)) { error in
                XCTAssertEqual(error as? BridgeCryptoError, .authenticationFailed)
            }
            let wrongKey = try BridgeAesGcmSession(
                txKey: Data(repeating: 0x5A, count: 32),
                rxKey: Data(repeating: 0x5B, count: 32),
                role: .android
            )
            XCTAssertThrowsError(try wrongKey.decryptControl(ch1Env)) { error in
                XCTAssertEqual(error as? BridgeCryptoError, .authenticationFailed)
            }
            XCTAssertEqual(try and.decryptControl(ch1Env)["t"] as? String, "ping")
        }
    }

    // MARK: - 10. Multi-Threaded Channel 1 Ordering Regression

    func testConcurrentControlSendsPreserveCh1Order() throws {
        let vectors = try Self.loadTestVectors()
        let qp = try XCTUnwrap(vectors["qr_and_pair"] as? [String: Any])
        let hk = try XCTUnwrap(vectors["hello_and_kdf"] as? [String: Any])

        let andStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["android_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosStaticPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((qp["iphone_static"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let iosEphPriv = try BridgeCrypto.decodePrivateKey(
            rawScalar32: try Self.dataFromHex(try XCTUnwrap((hk["iphone_eph"] as? [String: Any])?["priv_d_hex"] as? String))
        )
        let ncIphone = try Self.dataFromHex(try XCTUnwrap(hk["nc_iphone_hex"] as? String))
        let goodHelloOk = try XCTUnwrap(hk["hello_ok_json"] as? String)

        let transport = BleBridgeTransport(
            iphoneStaticPriv: iosStaticPriv,
            pairedAndroidStaticPub: andStaticPriv.publicKey,
            enableFlowControl: false
        )

        let simCbQueue = DispatchQueue(label: "test.blebridge.simCbQueue")
        let emittedLock = NSLock()
        var emittedOrder = [Data]()

        transport.onSendControl = { pkt in
            simCbQueue.async {
                emittedLock.lock()
                emittedOrder.append(pkt)
                emittedLock.unlock()
            }
        }

        try transport.startHandshake(ephPrivOverride: iosEphPriv, ncIphoneOverride: ncIphone)
        try transport.handleIncomingControlData(Data(goodHelloOk.utf8))
        XCTAssertEqual(transport.state, .encrypted)

        let keys = try XCTUnwrap(transport.session)
        let androidPeer = try BridgeAesGcmSession(txKey: keys.rxKeyCopy(), rxKey: keys.txKeyCopy(), role: .android)

        simCbQueue.sync {}
        emittedLock.lock()
        let initialPackets = emittedOrder
        emittedOrder.removeAll()
        emittedLock.unlock()

        let readyPkt = try XCTUnwrap(initialPackets.last)
        let readyDec = try androidPeer.decryptControlData(readyPkt)
        XCTAssertEqual(readyDec["t"] as? String, "ready")
        XCTAssertEqual(try androidPeer.maxRxCounter(channel: 1), 1)

        let workerCount = 6
        let sendsPerWorker = 40
        let incomingPingCount = 40
        let group = DispatchGroup()

        for w in 0..<workerCount {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                for j in 0..<sendsPerWorker {
                    do {
                        if j % 2 == 0 {
                            try transport.sendCallCommand(.dial(id: "c-\(w)-\(j)", to: "+1555010\(w)", sim: 0))
                        } else {
                            try transport.sendPing(ts: Int64(w * 1000 + j))
                        }
                    } catch {
                        XCTFail("Concurrent send failed: \(error)")
                    }
                }
            }
        }

        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            defer { group.leave() }
            for k in 0..<incomingPingCount {
                do {
                    let pingEnv = try androidPeer.encryptControl(["t": "ping", "ts": Int64(9000 + k)])
                    let pingData = try JSONSerialization.data(withJSONObject: pingEnv, options: [.withoutEscapingSlashes])
                    try transport.handleIncomingControlData(pingData)
                } catch {
                    XCTFail("Concurrent incoming ping failed: \(error)")
                }
            }
        }

        XCTAssertEqual(group.wait(timeout: .now() + 15.0), .success)
        simCbQueue.sync {}

        emittedLock.lock()
        let packets = emittedOrder
        emittedLock.unlock()

        let expectedMessages = workerCount * sendsPerWorker + incomingPingCount
        let reassembler = FragmentReassembler()
        var decryptedCount = 0
        for pkt in packets {
            let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: pkt, options: []) as? [String: Any])
            let envelope: [String: Any]
            if (obj["t"] as? String) == "frag" {
                guard let reassembled = reassembler.feed(jsonObject: obj) else {
                    continue
                }
                envelope = reassembled
            } else {
                envelope = obj
            }
            let decrypted = try androidPeer.decryptControl(envelope)
            XCTAssertNotNil(decrypted["t"] as? String)
            decryptedCount += 1
        }

        XCTAssertEqual(decryptedCount, expectedMessages)
        XCTAssertEqual(try androidPeer.maxRxCounter(channel: 1), Int64(1 + expectedMessages))
    }
}