import Compression
import CoreFoundation
import CryptoKit
import Foundation
import Security

public enum BridgeCryptoError: Error, Equatable, Sendable {
    case invalidBase64Url
    case invalidQrPayload
    case invalidPublicKey
    case invalidPrivateKey
    case invalidKeyLength
    case invalidNonceLength
    case invalidChannel
    case invalidCounter
    case invalidPayload
    case invalidEnvelopeType
    case invalidCompressionFlag
    case bulkRoleViolation
    case deflateFailed
    case invalidDeflateStream
    case inflateLimitExceeded
    case replayRejected
    case authenticationFailed
    case invalidJson
    case invalidAudioPacket
}

public struct QrPairingPayload: Equatable, Sendable {
    public let androidStaticPub: P256.KeyAgreement.PublicKey
    public let androidStaticPubBytes: Data
    public let qrToken: Data

    public init(
        androidStaticPub: P256.KeyAgreement.PublicKey,
        androidStaticPubBytes: Data,
        qrToken: Data
    ) {
        self.androidStaticPub = androidStaticPub
        self.androidStaticPubBytes = androidStaticPubBytes
        self.qrToken = qrToken
    }

    public static func == (lhs: QrPairingPayload, rhs: QrPairingPayload) -> Bool {
        lhs.androidStaticPubBytes == rhs.androidStaticPubBytes &&
            lhs.qrToken == rhs.qrToken &&
            lhs.androidStaticPub.x963Representation == rhs.androidStaticPub.x963Representation
    }
}

enum BridgeJsonWriter {
    static func escapeString(_ value: String) -> String {
        var out = "\""
        out.reserveCapacity(value.count + 2)
        for scalar in value.unicodeScalars {
            switch scalar.value {
            case 0x22:
                out += "\\\""
            case 0x5C:
                out += "\\\\"
            case 0x08:
                out += "\\b"
            case 0x0C:
                out += "\\f"
            case 0x0A:
                out += "\\n"
            case 0x0D:
                out += "\\r"
            case 0x09:
                out += "\\t"
            case 0x00..<0x20:
                let hex = String(scalar.value, radix: 16, uppercase: false)
                out += "\\u00"
                if hex.count == 1 {
                    out += "0"
                }
                out += hex
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        out += "\""
        return out
    }

    static func pairJson(pub: String, mac: String) -> Data {
        Data("{\"t\":\"pair\",\"pub\":\(escapeString(pub)),\"mac\":\(escapeString(mac))}".utf8)
    }

    static func helloJson(e: String, nc: String) -> Data {
        Data("{\"t\":\"hello\",\"e\":\(escapeString(e)),\"nc\":\(escapeString(nc))}".utf8)
    }

    static func readyJson(fc: Int, z: Int) -> Data {
        Data("{\"t\":\"ready\",\"fc\":\(fc),\"z\":\(z)}".utf8)
    }

    static func pingJson(ts: Int64?) -> Data {
        if let ts {
            return Data("{\"t\":\"ping\",\"ts\":\(ts)}".utf8)
        }
        return Data("{\"t\":\"ping\"}".utf8)
    }

    static func pongJson(ts: Int64?) -> Data {
        if let ts {
            return Data("{\"t\":\"pong\",\"ts\":\(ts)}".utf8)
        }
        return Data("{\"t\":\"pong\"}".utf8)
    }

    static func unpairedJson() -> Data {
        Data("{\"t\":\"unpaired\"}".utf8)
    }

    static func encryptedControlJson(c: UInt64, d: String) -> Data {
        Data("{\"t\":\"x\",\"c\":\(c),\"d\":\(escapeString(d))}".utf8)
    }

    static func encryptedBulkJson(c: UInt64, d: String, z: Int?) -> Data {
        if let z {
            return Data("{\"t\":\"xb\",\"c\":\(c),\"d\":\(escapeString(d)),\"z\":\(z)}".utf8)
        }
        return Data("{\"t\":\"xb\",\"c\":\(c),\"d\":\(escapeString(d))}".utf8)
    }

    static func fragJson(k: String, i: Int, n: Int, d: String) -> Data {
        Data("{\"t\":\"frag\",\"k\":\(escapeString(k)),\"i\":\(i),\"n\":\(n),\"d\":\(escapeString(d))}".utf8)
    }

    static func dialJson(id: String, to: String, sim: Int, rk: Int?) -> Data {
        var str = "{\"t\":\"dial\",\"id\":\(escapeString(id)),\"to\":\(escapeString(to)),\"sim\":\(sim)"
        if let rk {
            str += ",\"rk\":\(rk)"
        }
        str += "}"
        return Data(str.utf8)
    }

    static func answerJson(id: String, rk: Int?) -> Data {
        var str = "{\"t\":\"answer\",\"id\":\(escapeString(id))"
        if let rk {
            str += ",\"rk\":\(rk)"
        }
        str += "}"
        return Data(str.utf8)
    }

    static func hangupJson(id: String) -> Data {
        Data("{\"t\":\"hangup\",\"id\":\(escapeString(id))}".utf8)
    }

    static func dtmfJson(d: String) -> Data {
        Data("{\"t\":\"dtmf\",\"d\":\(escapeString(d))}".utf8)
    }

    static func smsJson(id: String, from: String, body: String, ts: Int64, sim: Int, name: String?) -> Data {
        var str = "{\"t\":\"sms\",\"id\":\(escapeString(id)),\"from\":\(escapeString(from)),\"body\":\(escapeString(body)),\"ts\":\(ts),\"sim\":\(sim)"
        if let name {
            str += ",\"name\":\(escapeString(name))"
        }
        str += "}"
        return Data(str.utf8)
    }

    static func sendSmsJson(id: String, to: String, body: String, sim: Int) -> Data {
        Data("{\"t\":\"send_sms\",\"id\":\(escapeString(id)),\"to\":\(escapeString(to)),\"body\":\(escapeString(body)),\"sim\":\(sim)}".utf8)
    }

    static func ackJson(id: String) -> Data {
        Data("{\"t\":\"ack\",\"id\":\(escapeString(id))}".utf8)
    }

    static func deviceJson(model: String, name: String, os: String, hw: String, app: String) -> Data {
        Data("{\"t\":\"device\",\"model\":\(escapeString(model)),\"name\":\(escapeString(name)),\"os\":\(escapeString(os)),\"hw\":\(escapeString(hw)),\"app\":\(escapeString(app))}".utf8)
    }

    static func contactsReqJson(v: String) -> Data {
        Data("{\"t\":\"contacts_req\",\"v\":\(escapeString(v))}".utf8)
    }

    static func callsReqJson(v: String, tier: Int?) -> Data {
        if let tier {
            return Data("{\"t\":\"calls_req\",\"v\":\(escapeString(v)),\"tier\":\(tier)}".utf8)
        }
        return Data("{\"t\":\"calls_req\",\"v\":\(escapeString(v))}".utf8)
    }

    static func smsLogReqJson(v: String, tier: Int?) -> Data {
        if let tier {
            return Data("{\"t\":\"smslog_req\",\"v\":\(escapeString(v)),\"tier\":\(tier)}".utf8)
        }
        return Data("{\"t\":\"smslog_req\",\"v\":\(escapeString(v))}".utf8)
    }

    static func addContactJson(name: String, to: String) -> Data {
        Data("{\"t\":\"add_contact\",\"name\":\(escapeString(name)),\"to\":\(escapeString(to))}".utf8)
    }
}

public struct BridgeV1Keys: Equatable, Sendable {
    public let ecdhStatic: Data
    public let ecdhEph: Data
    public let shared: Data
    public let salt: Data
    public let info: Data
    public let prk: Data
    public let iphoneToAndroidKey: Data
    public let androidToIphoneKey: Data
    public let macKey: Data
    public let helloOkMac: Data
}

public enum BridgeCrypto {
    public static let qrPrefix = "bridgepair:v1:"
    public static let advDomain = "blebridge-adv-v1"
    public static let advTagPrefix = "adv"
    public static let kdfInfoPrefix = "bridge-v1"
    public static let helloMacLabel = "bridge"

    public static let deflateMinBytes = 200
    public static let maxInflateBytes = 4 * 1024 * 1024
    public static let audioMinFrameBytes = 20
    public static let deflateEligibleTypes: Set<String> = ["contacts", "calls", "smslog"]

    // MARK: - Random Bytes

    public static func secureRandomBytes(count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw BridgeCryptoError.invalidPayload
        }
        return Data(bytes)
    }

    // MARK: - Strict Unpadded Base64URL (RFC 4648 Section 5)

    public static func b64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func b64UrlDecode(_ str: String) -> Data? {
        for scalar in str.unicodeScalars {
            let v = scalar.value
            let isUpper = (v >= 0x41 && v <= 0x5A)
            let isLower = (v >= 0x61 && v <= 0x7A)
            let isDigit = (v >= 0x30 && v <= 0x39)
            let isUrlSafe = (v == 0x2D || v == 0x5F)
            if !(isUpper || isLower || isDigit || isUrlSafe) {
                return nil
            }
        }
        let rem = str.count % 4
        if rem == 1 {
            return nil
        }
        var padded = str
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        if rem > 0 {
            padded += String(repeating: "=", count: 4 - rem)
        }
        return Data(base64Encoded: padded)
    }

    // MARK: - P-256 Keys & ECDH

    public static func encodePublicKey(_ pub: P256.KeyAgreement.PublicKey) -> Data {
        pub.x963Representation
    }

    public static func decodePublicKey(_ data: Data) throws -> P256.KeyAgreement.PublicKey {
        guard data.count == 65, data.first == 0x04 else {
            throw BridgeCryptoError.invalidPublicKey
        }
        do {
            return try P256.KeyAgreement.PublicKey(x963Representation: data)
        } catch {
            throw BridgeCryptoError.invalidPublicKey
        }
    }

    public static func decodePrivateKey(rawScalar32: Data) throws -> P256.KeyAgreement.PrivateKey {
        guard rawScalar32.count == 32 else {
            throw BridgeCryptoError.invalidPrivateKey
        }
        do {
            return try P256.KeyAgreement.PrivateKey(rawRepresentation: rawScalar32)
        } catch {
            throw BridgeCryptoError.invalidPrivateKey
        }
    }

    public static func ecdh(
        privateKey: P256.KeyAgreement.PrivateKey,
        publicKey: P256.KeyAgreement.PublicKey
    ) throws -> Data {
        do {
            let secret = try privateKey.sharedSecretFromKeyAgreement(with: publicKey)
            return secret.withUnsafeBytes { Data($0) }
        } catch {
            throw BridgeCryptoError.invalidPublicKey
        }
    }

    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }

    public static func hmacSha256(key: Data, data: Data) -> Data {
        let code = HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key))
        return Data(code)
    }

    // MARK: - QR Pairing & Pair MAC

    public static func buildQrPayload(androidStaticPub65: Data, qrToken16: Data) throws -> String {
        _ = try decodePublicKey(androidStaticPub65)
        guard qrToken16.count == 16 else {
            throw BridgeCryptoError.invalidKeyLength
        }
        return "\(qrPrefix)\(b64UrlEncode(androidStaticPub65)):\(b64UrlEncode(qrToken16))"
    }

    public static func parseQrPayload(_ qr: String) throws -> QrPairingPayload {
        guard qr.hasPrefix(qrPrefix) else {
            throw BridgeCryptoError.invalidQrPayload
        }
        let body = String(qr.dropFirst(qrPrefix.count))
        let parts = body.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2 else {
            throw BridgeCryptoError.invalidQrPayload
        }
        guard let pubBytes = b64UrlDecode(String(parts[0])),
              let tokBytes = b64UrlDecode(String(parts[1])) else {
            throw BridgeCryptoError.invalidBase64Url
        }
        guard tokBytes.count == 16 else {
            throw BridgeCryptoError.invalidQrPayload
        }
        let pubKey = try decodePublicKey(pubBytes)
        return QrPairingPayload(
            androidStaticPub: pubKey,
            androidStaticPubBytes: pubBytes,
            qrToken: tokBytes
        )
    }

    public static func computePairMac(
        qrToken16: Data,
        iphoneStaticPub65: Data,
        androidStaticPub65: Data
    ) throws -> Data {
        guard qrToken16.count == 16 else {
            throw BridgeCryptoError.invalidKeyLength
        }
        guard iphoneStaticPub65.count == 65, androidStaticPub65.count == 65 else {
            throw BridgeCryptoError.invalidPublicKey
        }
        var message = Data(capacity: 130)
        message.append(iphoneStaticPub65)
        message.append(androidStaticPub65)
        return hmacSha256(key: qrToken16, data: message)
    }

    public static func verifyPairMac(
        qrToken16: Data,
        iphoneStaticPub65: Data,
        androidStaticPub65: Data,
        macB64Url: String
    ) -> Bool {
        guard let macBytes = b64UrlDecode(macB64Url), macBytes.count == 32 else {
            return false
        }
        guard qrToken16.count == 16,
              iphoneStaticPub65.count == 65,
              androidStaticPub65.count == 65 else {
            return false
        }
        var message = Data(capacity: 130)
        message.append(iphoneStaticPub65)
        message.append(androidStaticPub65)
        return HMAC<SHA256>.isValidAuthenticationCode(
            macBytes,
            authenticating: message,
            using: SymmetricKey(data: qrToken16)
        )
    }

    public static func buildPairJsonData(
        qrToken16: Data,
        iphoneStaticPub65: Data,
        androidStaticPub65: Data
    ) throws -> Data {
        let mac = try computePairMac(
            qrToken16: qrToken16,
            iphoneStaticPub65: iphoneStaticPub65,
            androidStaticPub65: androidStaticPub65
        )
        return BridgeJsonWriter.pairJson(
            pub: b64UrlEncode(iphoneStaticPub65),
            mac: b64UrlEncode(mac)
        )
    }

    public static func buildHelloJsonData(
        iphoneEphPub65: Data,
        ncIphone16: Data
    ) throws -> Data {
        _ = try decodePublicKey(iphoneEphPub65)
        guard ncIphone16.count == 16 else {
            throw BridgeCryptoError.invalidNonceLength
        }
        return BridgeJsonWriter.helloJson(
            e: b64UrlEncode(iphoneEphPub65),
            nc: b64UrlEncode(ncIphone16)
        )
    }

    // MARK: - bridge-v1 Session KDF & hello_ok MAC

    public static func deriveBridgeV1Keys(
        myStaticPriv: P256.KeyAgreement.PrivateKey,
        peerStaticPub: P256.KeyAgreement.PublicKey,
        myEphPriv: P256.KeyAgreement.PrivateKey,
        peerEphPub: P256.KeyAgreement.PublicKey,
        ncIphone: Data,
        ncAndroid: Data,
        iphoneEphPub65: Data,
        androidEphPub65: Data
    ) throws -> BridgeV1Keys {
        guard ncIphone.count == 16, ncAndroid.count == 16 else {
            throw BridgeCryptoError.invalidNonceLength
        }
        guard iphoneEphPub65.count == 65, androidEphPub65.count == 65 else {
            throw BridgeCryptoError.invalidPublicKey
        }

        let ecdhStatic = try ecdh(privateKey: myStaticPriv, publicKey: peerStaticPub)
        let ecdhEph = try ecdh(privateKey: myEphPriv, publicKey: peerEphPub)

        var shared = Data(capacity: 64)
        shared.append(ecdhStatic)
        shared.append(ecdhEph)

        var salt = Data(capacity: 32)
        salt.append(ncIphone)
        salt.append(ncAndroid)

        var info = Data(capacity: 139)
        info.append(Data(kdfInfoPrefix.utf8))
        info.append(iphoneEphPub65)
        info.append(androidEphPub65)

        let prk = hmacSha256(key: salt, data: shared)

        var t1Input = info
        t1Input.append(0x01)
        let t1 = hmacSha256(key: prk, data: t1Input)

        var t2Input = Data(capacity: 32 + info.count + 1)
        t2Input.append(t1)
        t2Input.append(info)
        t2Input.append(0x02)
        let t2 = hmacSha256(key: prk, data: t2Input)

        var t3Input = Data(capacity: 32 + info.count + 1)
        t3Input.append(t2)
        t3Input.append(info)
        t3Input.append(0x03)
        let t3 = hmacSha256(key: prk, data: t3Input)

        let helloOkMac = hmacSha256(key: t3, data: Data(helloMacLabel.utf8))

        return BridgeV1Keys(
            ecdhStatic: ecdhStatic,
            ecdhEph: ecdhEph,
            shared: shared,
            salt: salt,
            info: info,
            prk: prk,
            iphoneToAndroidKey: t1,
            androidToIphoneKey: t2,
            macKey: t3,
            helloOkMac: helloOkMac
        )
    }

    public static func verifyHelloOkMac(macKey: Data, macB64Url: String) -> Bool {
        guard macKey.count == 32,
              let macBytes = b64UrlDecode(macB64Url),
              macBytes.count == 32 else {
            return false
        }
        return HMAC<SHA256>.isValidAuthenticationCode(
            macBytes,
            authenticating: Data(helloMacLabel.utf8),
            using: SymmetricKey(data: macKey)
        )
    }

    // MARK: - Rotating BLE Advertising Token

    public static func computeAdvKey(
        myStaticPriv: P256.KeyAgreement.PrivateKey,
        peerStaticPub: P256.KeyAgreement.PublicKey
    ) throws -> Data {
        let ecdhStatic = try ecdh(privateKey: myStaticPriv, publicKey: peerStaticPub)
        return hmacSha256(key: ecdhStatic, data: Data(advDomain.utf8))
    }

    public static func buildRotatingAdvData(
        advKey: Data,
        rand2Override: Data? = nil
    ) throws -> Data {
        guard advKey.count == 32 else {
            throw BridgeCryptoError.invalidKeyLength
        }
        let rand2: Data
        if let override = rand2Override {
            guard override.count == 2 else {
                throw BridgeCryptoError.invalidPayload
            }
            rand2 = override
        } else {
            rand2 = try secureRandomBytes(count: 2)
        }
        var tagInput = Data(advTagPrefix.utf8)
        tagInput.append(rand2)
        let fullMac = hmacSha256(key: advKey, data: tagInput)
        var out = Data(capacity: 6)
        out.append(rand2)
        out.append(fullMac.prefix(4))
        return out
    }

    public static func verifyRotatingAdvData(advKey: Data, mfrData6B: Data) -> Bool {
        guard advKey.count == 32, mfrData6B.count == 6 else {
            return false
        }
        let rand2 = mfrData6B.prefix(2)
        let tag4 = Data(mfrData6B.suffix(4))
        var tagInput = Data(advTagPrefix.utf8)
        tagInput.append(rand2)
        let expectedFull = hmacSha256(key: advKey, data: tagInput)
        return constantTimeEqual(Data(expectedFull.prefix(4)), tag4)
    }

    // MARK: - Raw RFC 1951 DEFLATE (Ch 5 "z": 1)

    public static func tryDeflateIfSmaller(_ raw: Data) throws -> Data? {
        if raw.isEmpty {
            return nil
        }

        let dummyPtr = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
        defer { dummyPtr.deallocate() }

        var stream = compression_stream(
            dst_ptr: dummyPtr,
            dst_size: 0,
            src_ptr: UnsafePointer(dummyPtr),
            src_size: 0,
            state: nil
        )
        let initStatus = compression_stream_init(&stream, COMPRESSION_STREAM_ENCODE, COMPRESSION_ZLIB)
        guard initStatus != COMPRESSION_STATUS_ERROR else {
            throw BridgeCryptoError.deflateFailed
        }
        defer { compression_stream_destroy(&stream) }

        return try raw.withUnsafeBytes { (srcRaw: UnsafeRawBufferPointer) -> Data? in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return nil
            }
            stream.src_ptr = srcBase
            stream.src_size = raw.count

            var output = Data()
            var dstBuf = [UInt8](repeating: 0, count: 4096)

            while true {
                let prevSrcSize = stream.src_size
                let status = dstBuf.withUnsafeMutableBufferPointer { dstPtr -> compression_status in
                    stream.dst_ptr = dstPtr.baseAddress!
                    stream.dst_size = dstPtr.count
                    return compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                }
                let produced = dstBuf.count - stream.dst_size
                if produced > 0 {
                    if output.count + produced >= raw.count {
                        return nil
                    }
                    output.append(contentsOf: dstBuf.prefix(produced))
                }
                switch status {
                case COMPRESSION_STATUS_END:
                    return output.count < raw.count ? output : nil
                case COMPRESSION_STATUS_OK:
                    if produced == 0 && stream.src_size == prevSrcSize {
                        throw BridgeCryptoError.deflateFailed
                    }
                case COMPRESSION_STATUS_ERROR:
                    throw BridgeCryptoError.deflateFailed
                default:
                    throw BridgeCryptoError.deflateFailed
                }
            }
        }
    }

    public static func inflateRawBounded(
        _ compressed: Data,
        maxBytes: Int = maxInflateBytes
    ) throws -> Data {
        guard !compressed.isEmpty else {
            throw BridgeCryptoError.invalidDeflateStream
        }

        let dummyPtr = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
        defer { dummyPtr.deallocate() }

        var stream = compression_stream(
            dst_ptr: dummyPtr,
            dst_size: 0,
            src_ptr: UnsafePointer(dummyPtr),
            src_size: 0,
            state: nil
        )
        let initStatus = compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
        guard initStatus != COMPRESSION_STATUS_ERROR else {
            throw BridgeCryptoError.invalidDeflateStream
        }
        defer { compression_stream_destroy(&stream) }

        return try compressed.withUnsafeBytes { (srcRaw: UnsafeRawBufferPointer) -> Data in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                throw BridgeCryptoError.invalidDeflateStream
            }
            stream.src_ptr = srcBase
            stream.src_size = compressed.count

            var output = Data()
            var dstBuf = [UInt8](repeating: 0, count: 4096)

            while true {
                let prevSrcSize = stream.src_size
                let status = dstBuf.withUnsafeMutableBufferPointer { dstPtr -> compression_status in
                    stream.dst_ptr = dstPtr.baseAddress!
                    stream.dst_size = dstPtr.count
                    return compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                }
                let produced = dstBuf.count - stream.dst_size
                if produced > 0 {
                    if output.count + produced > maxBytes {
                        throw BridgeCryptoError.inflateLimitExceeded
                    }
                    output.append(contentsOf: dstBuf.prefix(produced))
                }
                switch status {
                case COMPRESSION_STATUS_END:
                    return output
                case COMPRESSION_STATUS_OK:
                    if produced == 0 && stream.src_size == prevSrcSize {
                        throw BridgeCryptoError.invalidDeflateStream
                    }
                case COMPRESSION_STATUS_ERROR:
                    throw BridgeCryptoError.invalidDeflateStream
                default:
                    throw BridgeCryptoError.invalidDeflateStream
                }
            }
        }
    }

    // MARK: - Strict JSON Integer Validation

    public static func extractStrictNonNegativeInt64(_ raw: Any?) -> UInt64? {
        guard let raw, !(raw is NSNull) else { return nil }
        guard let num = raw as? NSNumber else { return nil }
        if CFGetTypeID(num) == CFBooleanGetTypeID() { return nil }
        if CFNumberIsFloatType(num) { return nil }
        guard let signedVal = Int64(exactly: num), signedVal >= 0 else { return nil }
        return UInt64(signedVal)
    }

    public static func extractStrictInt(_ raw: Any?) -> Int? {
        guard let raw, !(raw is NSNull) else { return nil }
        guard let num = raw as? NSNumber else { return nil }
        if CFGetTypeID(num) == CFBooleanGetTypeID() { return nil }
        if CFNumberIsFloatType(num) { return nil }
        return Int(exactly: num)
    }
}

// MARK: - AES-256-GCM Session & Anti-Replay

public final class BridgeAesGcmSession: @unchecked Sendable {
    public enum Role: Sendable, Equatable {
        case iphone
        case android
    }

    public let role: Role
    private let txKeyData: Data
    private let rxKeyData: Data
    private let txSymmetricKey: SymmetricKey
    private let rxSymmetricKey: SymmetricKey

    private let txLock = NSLock()
    private let rxLock = NSLock()

    private var txCounters = [UInt64](repeating: 0, count: 6)
    private var maxRx = [Int64](repeating: -1, count: 6)
    private var rxMasks = [UInt64](repeating: 0, count: 6)

    public let txControlChannel: UInt8
    public let rxControlChannel: UInt8
    public let txAudioChannel: UInt8
    public let rxAudioChannel: UInt8
    public let txBulkChannel: UInt8?
    public let rxBulkChannel: UInt8?

    public init(txKey: Data, rxKey: Data, role: Role = .iphone) throws {
        guard txKey.count == 32, rxKey.count == 32 else {
            throw BridgeCryptoError.invalidKeyLength
        }
        self.role = role
        self.txKeyData = Data(txKey)
        self.rxKeyData = Data(rxKey)
        self.txSymmetricKey = SymmetricKey(data: self.txKeyData)
        self.rxSymmetricKey = SymmetricKey(data: self.rxKeyData)

        switch role {
        case .iphone:
            self.txControlChannel = 1
            self.rxControlChannel = 2
            self.txAudioChannel = 3
            self.rxAudioChannel = 4
            self.txBulkChannel = nil
            self.rxBulkChannel = 5
        case .android:
            self.txControlChannel = 2
            self.rxControlChannel = 1
            self.txAudioChannel = 4
            self.rxAudioChannel = 3
            self.txBulkChannel = 5
            self.rxBulkChannel = nil
        }
    }

    public func txKeyCopy() -> Data { txKeyData }
    public func rxKeyCopy() -> Data { rxKeyData }

    public func currentTxCounter(channel: UInt8) throws -> UInt64 {
        guard (1...5).contains(channel) else { throw BridgeCryptoError.invalidChannel }
        txLock.lock()
        defer { txLock.unlock() }
        return txCounters[Int(channel)]
    }

    public func maxRxCounter(channel: UInt8) throws -> Int64 {
        guard (1...5).contains(channel) else { throw BridgeCryptoError.invalidChannel }
        rxLock.lock()
        defer { rxLock.unlock() }
        return maxRx[Int(channel)]
    }

    public func rxWindowMask(channel: UInt8) throws -> UInt64 {
        guard (1...5).contains(channel) else { throw BridgeCryptoError.invalidChannel }
        rxLock.lock()
        defer { rxLock.unlock() }
        return rxMasks[Int(channel)]
    }

    public static func makeNonceBytes(channel: UInt8, counter: UInt64) throws -> Data {
        guard (1...5).contains(channel) else {
            throw BridgeCryptoError.invalidChannel
        }
        guard counter <= UInt64(Int64.max) else {
            throw BridgeCryptoError.invalidCounter
        }
        var bytes = Data(capacity: 12)
        bytes.append(channel)
        bytes.append(0x00)
        bytes.append(0x00)
        bytes.append(0x00)
        var beCounter = counter.bigEndian
        withUnsafeBytes(of: &beCounter) { ptr in
            bytes.append(contentsOf: ptr)
        }
        return bytes
    }

    public static func makeNonce(channel: UInt8, counter: UInt64) throws -> AES.GCM.Nonce {
        let bytes = try makeNonceBytes(channel: channel, counter: counter)
        do {
            return try AES.GCM.Nonce(data: bytes)
        } catch {
            throw BridgeCryptoError.invalidNonceLength
        }
    }

    // MARK: - Control Channel TX/RX (Ch 1, Ch 2, Ch 5)

    public func encryptControlJsonData(
        _ jsonData: Data,
        counterOverride: UInt64? = nil
    ) throws -> Data {
        let (cnt, ctPlusTag) = try encryptChannel(
            channel: txControlChannel,
            plaintext: jsonData,
            counterOverride: counterOverride,
            maxValue: UInt64(Int64.max)
        )
        return BridgeJsonWriter.encryptedControlJson(
            c: cnt,
            d: BridgeCrypto.b64UrlEncode(ctPlusTag)
        )
    }

    public func encryptControl(
        _ msg: [String: Any],
        counterOverride: UInt64? = nil
    ) throws -> [String: Any] {
        let jsonData = try JSONSerialization.data(withJSONObject: msg, options: [.withoutEscapingSlashes])
        let wireData = try encryptControlJsonData(jsonData, counterOverride: counterOverride)
        guard let obj = try JSONSerialization.jsonObject(with: wireData, options: []) as? [String: Any] else {
            throw BridgeCryptoError.invalidJson
        }
        return obj
    }

    public func encryptBulkJsonData(
        _ jsonData: Data,
        msgType: String?,
        allowDeflate: Bool = true,
        counterOverride: UInt64? = nil
    ) throws -> Data {
        guard let bulkCh = txBulkChannel else {
            throw BridgeCryptoError.bulkRoleViolation
        }
        var payload = jsonData
        var compressed = false
        if allowDeflate,
           let t = msgType,
           BridgeCrypto.deflateEligibleTypes.contains(t),
           jsonData.count >= BridgeCrypto.deflateMinBytes,
           let deflated = try BridgeCrypto.tryDeflateIfSmaller(jsonData) {
            payload = deflated
            compressed = true
        }
        let (cnt, ctPlusTag) = try encryptChannel(
            channel: bulkCh,
            plaintext: payload,
            counterOverride: counterOverride,
            maxValue: UInt64(Int64.max)
        )
        return BridgeJsonWriter.encryptedBulkJson(
            c: cnt,
            d: BridgeCrypto.b64UrlEncode(ctPlusTag),
            z: compressed ? 1 : nil
        )
    }

    public func decryptControlData(_ envData: Data) throws -> [String: Any] {
        guard let obj = (try? JSONSerialization.jsonObject(with: envData, options: [])) as? [String: Any] else {
            throw BridgeCryptoError.invalidJson
        }
        return try decryptControl(obj)
    }

    public func decryptControl(_ env: [String: Any]) throws -> [String: Any] {
        guard let type = env["t"] as? String else {
            throw BridgeCryptoError.invalidEnvelopeType
        }
        let channel: UInt8
        switch type {
        case "x":
            channel = rxControlChannel
        case "xb":
            guard let bulkCh = rxBulkChannel else {
                throw BridgeCryptoError.invalidChannel
            }
            channel = bulkCh
        default:
            throw BridgeCryptoError.invalidEnvelopeType
        }

        guard let counter = BridgeCrypto.extractStrictNonNegativeInt64(env["c"]) else {
            throw BridgeCryptoError.invalidCounter
        }

        guard let dStr = env["d"] as? String,
              let ctPlusTag = BridgeCrypto.b64UrlDecode(dStr),
              ctPlusTag.count >= 16 else {
            throw BridgeCryptoError.invalidPayload
        }

        var isDeflated = false
        if env.keys.contains("z") {
            guard type == "xb" else {
                throw BridgeCryptoError.invalidCompressionFlag
            }
            guard let zVal = BridgeCrypto.extractStrictNonNegativeInt64(env["z"]) else {
                throw BridgeCryptoError.invalidCompressionFlag
            }
            switch zVal {
            case 1:
                isDeflated = true
            case 0:
                isDeflated = false
            default:
                throw BridgeCryptoError.invalidCompressionFlag
            }
        }

        let pt = try decryptRaw(channel: channel, counter: counter, ctPlusTag: ctPlusTag)
        let jsonBytes = isDeflated ? try BridgeCrypto.inflateRawBounded(pt) : pt

        guard let parsed = (try? JSONSerialization.jsonObject(with: jsonBytes, options: [])) as? [String: Any] else {
            throw BridgeCryptoError.invalidJson
        }
        return parsed
    }

    // MARK: - Audio Channel TX/RX (Ch 3, Ch 4)

    public func encryptAudio(
        _ plaintext: Data,
        counterOverride: UInt64? = nil
    ) throws -> Data {
        let (cnt, ctPlusTag) = try encryptChannel(
            channel: txAudioChannel,
            plaintext: plaintext,
            counterOverride: counterOverride,
            maxValue: UInt64(UInt32.max)
        )
        var out = Data(capacity: 4 + ctPlusTag.count)
        var leCounter = UInt32(cnt & 0xFFFF_FFFF).littleEndian
        withUnsafeBytes(of: &leCounter) { ptr in
            out.append(contentsOf: ptr)
        }
        out.append(ctPlusTag)
        return out
    }

    public func decryptAudio(_ frame: Data) throws -> (counter: UInt64, plaintext: Data) {
        guard frame.count >= BridgeCrypto.audioMinFrameBytes else {
            throw BridgeCryptoError.invalidPayload
        }
        let idx0 = frame.startIndex
        let b0 = UInt32(frame[idx0])
        let b1 = UInt32(frame[frame.index(idx0, offsetBy: 1)]) << 8
        let b2 = UInt32(frame[frame.index(idx0, offsetBy: 2)]) << 16
        let b3 = UInt32(frame[frame.index(idx0, offsetBy: 3)]) << 24
        let counter = UInt64(b0 | b1 | b2 | b3)

        let ctPlusTag = Data(frame.dropFirst(4))
        let pt = try decryptRaw(channel: rxAudioChannel, counter: counter, ctPlusTag: ctPlusTag)
        return (counter, pt)
    }

    // MARK: - Core AES-256-GCM & Anti-Replay Engine

    public func decryptRaw(
        channel: UInt8,
        counter: UInt64,
        ctPlusTag: Data
    ) throws -> Data {
        guard (1...5).contains(channel) else {
            throw BridgeCryptoError.invalidChannel
        }
        guard counter <= UInt64(Int64.max) else {
            throw BridgeCryptoError.invalidCounter
        }
        guard ctPlusTag.count >= 16 else {
            throw BridgeCryptoError.invalidPayload
        }

        rxLock.lock()
        defer { rxLock.unlock() }

        guard isReplayAllowedLocked(channel: channel, counter: counter) else {
            throw BridgeCryptoError.replayRejected
        }

        let nonce = try Self.makeNonce(channel: channel, counter: counter)
        let ciphertext = ctPlusTag.prefix(ctPlusTag.count - 16)
        let tag = ctPlusTag.suffix(16)

        let pt: Data
        do {
            let sealedBox = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            pt = try AES.GCM.open(sealedBox, using: rxSymmetricKey)
        } catch {
            throw BridgeCryptoError.authenticationFailed
        }

        commitRxCounterLocked(channel: channel, counter: counter)
        return pt
    }

    private func encryptChannel(
        channel: UInt8,
        plaintext: Data,
        counterOverride: UInt64?,
        maxValue: UInt64
    ) throws -> (UInt64, Data) {
        txLock.lock()
        defer { txLock.unlock() }

        let cnt: UInt64
        if let override = counterOverride {
            guard override <= maxValue else {
                throw BridgeCryptoError.invalidCounter
            }
            cnt = override
        } else {
            let next = txCounters[Int(channel)] &+ 1
            guard next <= maxValue, next > txCounters[Int(channel)] else {
                throw BridgeCryptoError.invalidCounter
            }
            txCounters[Int(channel)] = next
            cnt = next
        }

        let nonce = try Self.makeNonce(channel: channel, counter: cnt)
        let sealedBox = try AES.GCM.seal(plaintext, using: txSymmetricKey, nonce: nonce)
        var ctPlusTag = Data(capacity: sealedBox.ciphertext.count + sealedBox.tag.count)
        ctPlusTag.append(sealedBox.ciphertext)
        ctPlusTag.append(sealedBox.tag)
        return (cnt, ctPlusTag)
    }

    private func isReplayAllowedLocked(channel: UInt8, counter: UInt64) -> Bool {
        let ch = Int(channel)
        let maxSeen = maxRx[ch]
        if maxSeen < 0 || counter > UInt64(maxSeen) {
            return true
        }
        if channel == 3 || channel == 4 {
            let diff = UInt64(maxSeen) - counter
            if diff >= 64 {
                return false
            }
            return ((rxMasks[ch] >> diff) & 1) == 0
        }
        return false
    }

    private func commitRxCounterLocked(channel: UInt8, counter: UInt64) {
        let ch = Int(channel)
        let maxSeen = maxRx[ch]
        if channel == 3 || channel == 4 {
            if maxSeen < 0 {
                rxMasks[ch] = 1
                maxRx[ch] = Int64(counter)
            } else if counter > UInt64(maxSeen) {
                let shift = counter - UInt64(maxSeen)
                if shift >= 64 {
                    rxMasks[ch] = 1
                } else {
                    rxMasks[ch] = (rxMasks[ch] << shift) | 1
                }
                maxRx[ch] = Int64(counter)
            } else {
                let diff = UInt64(maxSeen) - counter
                if diff < 64 {
                    rxMasks[ch] |= (UInt64(1) << diff)
                }
            }
        } else {
            if maxSeen < 0 || counter > UInt64(maxSeen) {
                maxRx[ch] = Int64(counter)
            }
        }
    }
}

// MARK: - Binary Audio Plaintext & Telemetry Framing

public enum AudioCodec: UInt8, Equatable, Sendable {
    case ulaw = 0x00
    case opus = 0x01
}

public struct AudioPacket: Equatable, Sendable {
    public let seq: UInt16
    public let codec: AudioCodec
    public let frames: [Data]

    public init(seq: UInt16, codec: AudioCodec, frames: [Data]) {
        self.seq = seq
        self.codec = codec
        self.frames = frames
    }

    public func encode() throws -> Data {
        guard !frames.isEmpty, frames.count <= Int(UInt8.max) else {
            throw BridgeCryptoError.invalidAudioPacket
        }
        var totalSize = 4
        for frame in frames {
            guard !frame.isEmpty, frame.count <= Int(UInt16.max) else {
                throw BridgeCryptoError.invalidAudioPacket
            }
            totalSize += 2 + frame.count
        }
        var out = Data(capacity: totalSize)
        var seqLe = seq.littleEndian
        withUnsafeBytes(of: &seqLe) { out.append(contentsOf: $0) }
        out.append(codec.rawValue)
        out.append(UInt8(frames.count))
        for frame in frames {
            var lenLe = UInt16(frame.count).littleEndian
            withUnsafeBytes(of: &lenLe) { out.append(contentsOf: $0) }
            out.append(frame)
        }
        return out
    }

    public static func decode(_ data: Data) throws -> AudioPacket {
        guard data.count >= 4 else {
            throw BridgeCryptoError.invalidAudioPacket
        }
        let s = data.startIndex
        let seq = UInt16(data[s]) | (UInt16(data[data.index(s, offsetBy: 1)]) << 8)
        guard let codec = AudioCodec(rawValue: data[data.index(s, offsetBy: 2)]) else {
            throw BridgeCryptoError.invalidAudioPacket
        }
        let count = Int(data[data.index(s, offsetBy: 3)])
        guard count > 0 else {
            throw BridgeCryptoError.invalidAudioPacket
        }
        var pos = data.index(s, offsetBy: 4)
        let end = data.endIndex
        var frames = [Data]()
        frames.reserveCapacity(count)

        for _ in 0..<count {
            guard data.distance(from: pos, to: end) >= 2 else {
                throw BridgeCryptoError.invalidAudioPacket
            }
            let lenLo = UInt16(data[pos])
            let lenHi = UInt16(data[data.index(after: pos)]) << 8
            let frameLen = Int(lenLo | lenHi)
            pos = data.index(pos, offsetBy: 2)
            guard frameLen > 0, data.distance(from: pos, to: end) >= frameLen else {
                throw BridgeCryptoError.invalidAudioPacket
            }
            let frameEnd = data.index(pos, offsetBy: frameLen)
            frames.append(Data(data[pos..<frameEnd]))
            pos = frameEnd
        }

        guard pos == end else {
            throw BridgeCryptoError.invalidAudioPacket
        }
        return AudioPacket(seq: seq, codec: codec, frames: frames)
    }
}

public enum AudioTelemetry {
    public enum Parsed: Equatable, Sendable {
        case rx(seq: UInt16, codec: AudioCodec, ackBytesOffset: Int64)
        case vq(seq: UInt16, codec: AudioCodec, metric0: UInt32, metric1: UInt32, routeKind: UInt8?)
    }

    public static func encodeRxAck(
        seq: UInt16,
        codec: AudioCodec = .opus,
        ackBytesOffset: Int64
    ) -> Data {
        var out = Data(capacity: 14)
        var seqLe = seq.littleEndian
        withUnsafeBytes(of: &seqLe) { out.append(contentsOf: $0) }
        out.append(codec.rawValue)
        out.append(0x00)
        out.append(0x72) // 'r'
        out.append(0x78) // 'x'
        var ackLe = ackBytesOffset.littleEndian
        withUnsafeBytes(of: &ackLe) { out.append(contentsOf: $0) }
        return out
    }

    public static func encodeVoiceQuality(
        seq: UInt16,
        codec: AudioCodec = .opus,
        metric0: UInt32,
        metric1: UInt32,
        routeKind: UInt8? = nil
    ) -> Data {
        var out = Data(capacity: routeKind == nil ? 14 : 15)
        var seqLe = seq.littleEndian
        withUnsafeBytes(of: &seqLe) { out.append(contentsOf: $0) }
        out.append(codec.rawValue)
        out.append(0x00)
        out.append(0x76) // 'v'
        out.append(0x71) // 'q'
        var m0Le = metric0.littleEndian
        var m1Le = metric1.littleEndian
        withUnsafeBytes(of: &m0Le) { out.append(contentsOf: $0) }
        withUnsafeBytes(of: &m1Le) { out.append(contentsOf: $0) }
        if let rk = routeKind {
            out.append(rk)
        }
        return out
    }

    public static func decode(_ data: Data) -> Parsed? {
        guard data.count >= 14 else { return nil }
        let s = data.startIndex
        let seq = UInt16(data[s]) | (UInt16(data[data.index(s, offsetBy: 1)]) << 8)
        guard let codec = AudioCodec(rawValue: data[data.index(s, offsetBy: 2)]) else { return nil }
        guard data[data.index(s, offsetBy: 3)] == 0x00 else { return nil }
        let tag0 = data[data.index(s, offsetBy: 4)]
        let tag1 = data[data.index(s, offsetBy: 5)]

        if tag0 == 0x72 && tag1 == 0x78 {
            var val: UInt64 = 0
            for k in 0..<8 {
                val |= UInt64(data[data.index(s, offsetBy: 6 + k)]) << (8 * k)
            }
            return .rx(seq: seq, codec: codec, ackBytesOffset: Int64(bitPattern: val))
        }

        if tag0 == 0x76 && tag1 == 0x71 {
            var m0: UInt32 = 0
            var m1: UInt32 = 0
            for k in 0..<4 {
                m0 |= UInt32(data[data.index(s, offsetBy: 6 + k)]) << (8 * k)
                m1 |= UInt32(data[data.index(s, offsetBy: 10 + k)]) << (8 * k)
            }
            let rk: UInt8? = data.count >= 15 ? data[data.index(s, offsetBy: 14)] : nil
            return .vq(seq: seq, codec: codec, metric0: m0, metric1: m1, routeKind: rk)
        }

        return nil
    }
}
