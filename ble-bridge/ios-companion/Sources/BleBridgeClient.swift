import CryptoKit
import Foundation
#if canImport(CoreBluetooth)
import CoreBluetooth
#endif

// MARK: - Protocol Constants & Errors

public enum BridgeUUIDs {
    public static let service = "7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01"
    public static let controlChar = "7e1b0002-5b8f-4c2a-9d3e-2f6a1b0c9d01"
    public static let audioChar = "7e1b0003-5b8f-4c2a-9d3e-2f6a1b0c9d01"
    public static let cccd = "00002902-0000-1000-8000-00805f9b34fb"

    public static let manufacturerCompanyId: UInt16 = 0xFFFF
    public static let minG0 = 130
    public static let maxG0 = 512
    public static let defaultMtu = 185
    public static let defaultG0 = 182
    public static let maxFragChunks = 200
    public static let maxPreparedWriteBytes = 4096
    public static let audioMinEncryptedFrameBytes = 20
}

public enum BridgeClientError: Error, Equatable, Sendable {
    case invalidG0
    case invalidFragKey
    case tooManyFragments
    case fragmentationFailed
    case invalidCommand
    case notPaired
    case invalidState
    case sessionNotReady
    case invalidMessage
}

// MARK: - MTU-Aware JSON Fragmentation ("t":"frag")

public struct FragEnvelope: Codable, Equatable, Sendable {
    public let t: String
    public let k: String
    public let i: Int
    public let n: Int
    public let d: String

    public init(t: String = "frag", k: String, i: Int, n: Int, d: String) {
        self.t = t
        self.k = k
        self.i = i
        self.n = n
        self.d = d
    }
}

public enum MessageFragmenter {
    public static func computeG0(mtu: Int) -> Int {
        min(max(mtu - 3, BridgeUUIDs.minG0), BridgeUUIDs.maxG0)
    }

    public static func fragment(
        jsonObject: [String: Any],
        g0: Int = BridgeUUIDs.defaultG0,
        fragIdOverride: String? = nil
    ) throws -> [Data] {
        let jsonData = try JSONSerialization.data(
            withJSONObject: jsonObject,
            options: [.withoutEscapingSlashes]
        )
        guard let jsonString = String(data: jsonData, encoding: .utf8) else {
            throw BridgeClientError.invalidMessage
        }
        return try fragmentJson(jsonString, g0: g0, fragIdOverride: fragIdOverride)
    }

    public static func fragmentJson(
        _ jsonString: String,
        g0: Int = BridgeUUIDs.defaultG0,
        fragIdOverride: String? = nil
    ) throws -> [Data] {
        guard (BridgeUUIDs.minG0...BridgeUUIDs.maxG0).contains(g0) else {
            throw BridgeClientError.invalidG0
        }
        let utf8 = Data(jsonString.utf8)
        if utf8.count <= g0 {
            return [utf8]
        }

        let k: String
        if let override = fragIdOverride {
            k = override
        } else {
            k = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(8))
        }
        guard !k.isEmpty else {
            throw BridgeClientError.invalidFragKey
        }

        let iMin = g0 > 360 ? g0 - 100 : min(120, max(30, g0 - 100))
        let scalars = Array(jsonString.unicodeScalars)
        var estN = 1

        while true {
            var slices = [String]()
            var offset = 0
            var idx = 0

            while offset < scalars.count {
                let maxEnd = min(offset + iMin, scalars.count)
                let targetN = max(estN, idx + 1)
                let candidateSlice = String(String.UnicodeScalarView(scalars[offset..<maxEnd]))
                let bestEnd: Int
                if buildFragBytes(k: k, i: idx, n: targetN, d: candidateSlice).count <= g0 {
                    bestEnd = maxEnd
                } else {
                    bestEnd = try findMaxFittingEnd(
                        scalars: scalars,
                        offset: offset,
                        maxEnd: maxEnd,
                        k: k,
                        idx: idx,
                        targetN: targetN,
                        g0: g0
                    )
                }

                slices.append(String(String.UnicodeScalarView(scalars[offset..<bestEnd])))
                offset = bestEnd
                idx += 1
                if idx > BridgeUUIDs.maxFragChunks {
                    throw BridgeClientError.tooManyFragments
                }
            }

            let n = slices.count
            guard (1...BridgeUUIDs.maxFragChunks).contains(n) else {
                throw BridgeClientError.tooManyFragments
            }

            var packets = [Data]()
            packets.reserveCapacity(n)
            var overflow = false
            for i in 0..<n {
                let pkt = buildFragBytes(k: k, i: i, n: n, d: slices[i])
                if pkt.count > g0 {
                    overflow = true
                    break
                }
                packets.append(pkt)
            }

            if !overflow {
                return packets
            }

            let nextEst = max(n, estN * 10)
            guard nextEst > estN else {
                throw BridgeClientError.fragmentationFailed
            }
            estN = nextEst
        }
    }

    private static func findMaxFittingEnd(
        scalars: [UnicodeScalar],
        offset: Int,
        maxEnd: Int,
        k: String,
        idx: Int,
        targetN: Int,
        g0: Int
    ) throws -> Int {
        var lo = offset + 1
        var hi = maxEnd
        var bestEnd = -1

        while lo <= hi {
            let mid = (lo + hi) / 2
            let slice = String(String.UnicodeScalarView(scalars[offset..<mid]))
            let bytes = buildFragBytes(k: k, i: idx, n: targetN, d: slice)
            if bytes.count <= g0 {
                bestEnd = mid
                lo = mid + 1
            } else {
                hi = mid - 1
            }
        }

        guard bestEnd > offset else {
            throw BridgeClientError.fragmentationFailed
        }
        return bestEnd
    }

    private static func buildFragBytes(k: String, i: Int, n: Int, d: String) -> Data {
        BridgeJsonWriter.fragJson(k: k, i: i, n: n, d: d)
    }
}

public final class FragmentReassembler: @unchecked Sendable {
    private final class FragBuffer {
        let total: Int
        var parts: [String?]
        var received: Int = 0

        init(total: Int) {
            self.total = total
            self.parts = [String?](repeating: nil, count: total)
        }
    }

    public let maxPending: Int
    private let lock = NSLock()
    private var pending: [String: FragBuffer] = [:]
    private var lruOrder: [String] = []

    public init(maxPending: Int = 16) {
        self.maxPending = max(1, maxPending)
    }

    public func feed(_ data: Data) -> Data? {
        guard let obj = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] else {
            return nil
        }
        guard let reassembled = feed(jsonObject: obj) else {
            return nil
        }
        return try? JSONSerialization.data(withJSONObject: reassembled, options: [.withoutEscapingSlashes])
    }

    public func feed(jsonObject msg: [String: Any]) -> [String: Any]? {
        switch feedDetailed(jsonObject: msg) {
        case let .completed(parsed):
            return parsed
        case .incomplete, .invalid:
            return nil
        }
    }

    enum FeedResult {
        case incomplete
        case completed([String: Any])
        case invalid
    }

    func feedDetailed(jsonObject msg: [String: Any]) -> FeedResult {
        guard (msg["t"] as? String) == "frag" else { return .invalid }
        guard let k = msg["k"] as? String, !k.isEmpty else { return .invalid }
        guard let n = BridgeCrypto.extractStrictInt(msg["n"]),
              (1...BridgeUUIDs.maxFragChunks).contains(n) else {
            return .invalid
        }
        guard let i = BridgeCrypto.extractStrictInt(msg["i"]),
              (0..<n).contains(i) else {
            return .invalid
        }
        guard let d = msg["d"] as? String else { return .invalid }

        lock.lock()
        defer { lock.unlock() }

        let buffer: FragBuffer
        if let existing = pending[k] {
            if existing.total != n {
                return .invalid
            }
            buffer = existing
            touchOrderLocked(k)
        } else {
            let created = FragBuffer(total: n)
            pending[k] = created
            lruOrder.append(k)
            while pending.count > maxPending, !lruOrder.isEmpty {
                let oldest = lruOrder.removeFirst()
                pending.removeValue(forKey: oldest)
            }
            buffer = created
        }

        if buffer.parts[i] == nil {
            buffer.parts[i] = d
            buffer.received += 1
        }

        if buffer.received < buffer.total {
            return .incomplete
        }

        pending.removeValue(forKey: k)
        lruOrder.removeAll { $0 == k }

        var joined = ""
        for part in buffer.parts {
            guard let s = part else { return .invalid }
            joined += s
        }
        guard let joinedData = joined.data(using: .utf8),
              let parsed = try? JSONSerialization.jsonObject(with: joinedData, options: []) as? [String: Any] else {
            return .invalid
        }
        return .completed(parsed)
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        pending.removeAll()
        lruOrder.removeAll()
    }

    public func pendingCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return pending.count
    }

    public func pendingKeys() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return lruOrder
    }

    private func touchOrderLocked(_ key: String) {
        lruOrder.removeAll { $0 == key }
        lruOrder.append(key)
    }
}

// MARK: - Domain Models (Call, SMS, Handshake)

public enum CallEvent: Equatable, Sendable {
    case ring(id: String, num: String?, name: String?)
    case connected(id: String)
    case answered(id: String)
    case answerUnknown(id: String)
    case callState(id: String, state: String)
    case end(id: String, why: String?, ask: Bool)
    case callFailed(id: String, err: String)
    case audioUnavailable(id: String, err: String)
    case status(audio: Bool, err: String)

    public static func parse(_ json: [String: Any]) -> CallEvent? {
        guard let t = json["t"] as? String else { return nil }
        switch t {
        case "ring":
            guard let id = json["id"] as? String else { return nil }
            return .ring(id: id, num: json["num"] as? String, name: json["name"] as? String)
        case "connected":
            guard let id = json["id"] as? String else { return nil }
            return .connected(id: id)
        case "answered":
            guard let id = json["id"] as? String else { return nil }
            return .answered(id: id)
        case "answer_unknown":
            guard let id = json["id"] as? String else { return nil }
            return .answerUnknown(id: id)
        case "call_state":
            guard let id = json["id"] as? String,
                  let state = json["s"] as? String else { return nil }
            return .callState(id: id, state: state)
        case "end":
            guard let id = json["id"] as? String else { return nil }
            let askVal = BridgeCrypto.extractStrictInt(json["ask"]) == 1
            return .end(id: id, why: json["why"] as? String, ask: askVal)
        case "call_failed":
            guard let id = json["id"] as? String,
                  let err = json["err"] as? String else { return nil }
            return .callFailed(id: id, err: err)
        case "audio_unavailable":
            guard let id = json["id"] as? String,
                  let err = json["err"] as? String else { return nil }
            return .audioUnavailable(id: id, err: err)
        case "status":
            guard let audio = json["audio"] as? Bool else { return nil }
            let err = (json["err"] as? String) ?? ""
            return .status(audio: audio, err: err)
        default:
            return nil
        }
    }

    public func toJsonDictionary() -> [String: Any] {
        switch self {
        case let .ring(id, num, name):
            var dict: [String: Any] = ["t": "ring", "id": id]
            if let num { dict["num"] = num }
            if let name { dict["name"] = name }
            return dict
        case let .connected(id):
            return ["t": "connected", "id": id]
        case let .answered(id):
            return ["t": "answered", "id": id]
        case let .answerUnknown(id):
            return ["t": "answer_unknown", "id": id]
        case let .callState(id, state):
            return ["t": "call_state", "id": id, "s": state]
        case let .end(id, why, ask):
            var dict: [String: Any] = ["t": "end", "id": id]
            if let why { dict["why"] = why }
            if ask { dict["ask"] = 1 }
            return dict
        case let .callFailed(id, err):
            return ["t": "call_failed", "id": id, "err": err]
        case let .audioUnavailable(id, err):
            return ["t": "audio_unavailable", "id": id, "err": err]
        case let .status(audio, err):
            return ["t": "status", "audio": audio, "err": err]
        }
    }
}

public enum CallCommand: Equatable, Sendable {
    case dial(id: String, to: String, sim: Int, rk: Int? = nil)
    case answer(id: String, rk: Int? = nil)
    case hangup(id: String)
    case dtmf(d: String)

    public func toJsonData() throws -> Data {
        switch self {
        case let .dial(id, to, sim, rk):
            guard !id.isEmpty, !to.isEmpty else { throw BridgeClientError.invalidCommand }
            return BridgeJsonWriter.dialJson(id: id, to: to, sim: sim, rk: rk)
        case let .answer(id, rk):
            guard !id.isEmpty else { throw BridgeClientError.invalidCommand }
            return BridgeJsonWriter.answerJson(id: id, rk: rk)
        case let .hangup(id):
            guard !id.isEmpty else { throw BridgeClientError.invalidCommand }
            return BridgeJsonWriter.hangupJson(id: id)
        case let .dtmf(d):
            guard d.count == 1, "0123456789*#ABCD".contains(d) else {
                throw BridgeClientError.invalidCommand
            }
            return BridgeJsonWriter.dtmfJson(d: d)
        }
    }
}

public struct SmsMessage: Codable, Equatable, Sendable {
    public let t: String
    public let id: String
    public let from: String
    public let body: String
    public let ts: Int64
    public let sim: Int
    public let name: String?

    public init(
        id: String,
        from: String,
        body: String,
        ts: Int64,
        sim: Int,
        name: String? = nil
    ) {
        self.t = "sms"
        self.id = id
        self.from = from
        self.body = body
        self.ts = ts
        self.sim = sim
        self.name = name
    }

    public static func parse(_ json: [String: Any]) -> SmsMessage? {
        guard (json["t"] as? String) == "sms",
              let id = json["id"] as? String,
              let from = json["from"] as? String,
              let body = json["body"] as? String,
              let tsU64 = BridgeCrypto.extractStrictNonNegativeInt64(json["ts"]),
              let sim = BridgeCrypto.extractStrictInt(json["sim"]) else {
            return nil
        }
        return SmsMessage(
            id: id,
            from: from,
            body: body,
            ts: Int64(tsU64),
            sim: sim,
            name: json["name"] as? String
        )
    }

    public func toJsonData() throws -> Data {
        BridgeJsonWriter.smsJson(id: id, from: from, body: body, ts: ts, sim: sim, name: name)
    }
}

public struct SmsStatusEvent: Codable, Equatable, Sendable {
    public let t: String
    public let id: String
    public let ok: Bool
    public let err: String?

    public init(id: String, ok: Bool, err: String? = nil) {
        self.t = "sms_status"
        self.id = id
        self.ok = ok
        self.err = err
    }

    public static func parse(_ json: [String: Any]) -> SmsStatusEvent? {
        guard (json["t"] as? String) == "sms_status",
              let id = json["id"] as? String,
              let ok = json["ok"] as? Bool else {
            return nil
        }
        return SmsStatusEvent(id: id, ok: ok, err: json["err"] as? String)
    }
}

public enum SmsCommand: Equatable, Sendable {
    case sendSms(id: String, to: String, body: String, sim: Int)
    case ack(id: String)

    public func toJsonData() throws -> Data {
        switch self {
        case let .sendSms(id, to, body, sim):
            guard !id.isEmpty, !to.isEmpty else { throw BridgeClientError.invalidCommand }
            return BridgeJsonWriter.sendSmsJson(id: id, to: to, body: body, sim: sim)
        case let .ack(id):
            guard !id.isEmpty else { throw BridgeClientError.invalidCommand }
            return BridgeJsonWriter.ackJson(id: id)
        }
    }
}

public struct DeviceInfoPayload: Equatable, Sendable {
    public let model: String
    public let name: String
    public let os: String
    public let hw: String
    public let app: String

    public init(model: String, name: String, os: String, hw: String, app: String) {
        self.model = model
        self.name = name
        self.os = os
        self.hw = hw
        self.app = app
    }

    public func toJsonData() -> Data {
        BridgeJsonWriter.deviceJson(model: model, name: name, os: os, hw: hw, app: app)
    }
}

public struct AndroidSimInfo: Equatable, Sendable {
    public let slot: Int
    public let name: String
    public let num: String

    public init(slot: Int, name: String, num: String) {
        self.slot = slot
        self.name = name
        self.num = num
    }
}

public struct AndroidDeviceInfo: Equatable, Sendable {
    public let name: String
    public let model: String
    public let os: String
    public let carrier: String
    public let battery: Int?
    public let charging: Bool?
    public let sims: [AndroidSimInfo]
    public let cc: String?
    public let fc: Int?
    public let ks: Int?
    public let sd: Int?
    public let ans: Int?
    public let z: Int?
    public let off: [String]

    public init(
        name: String,
        model: String,
        os: String,
        carrier: String,
        battery: Int?,
        charging: Bool?,
        sims: [AndroidSimInfo],
        cc: String? = nil,
        fc: Int? = nil,
        ks: Int? = nil,
        sd: Int? = nil,
        ans: Int? = nil,
        z: Int? = nil,
        off: [String] = []
    ) {
        self.name = name
        self.model = model
        self.os = os
        self.carrier = carrier
        self.battery = battery
        self.charging = charging
        self.sims = sims
        self.cc = cc
        self.fc = fc
        self.ks = ks
        self.sd = sd
        self.ans = ans
        self.z = z
        self.off = off
    }
}

public struct SyncPhoneNumber: Equatable, Sendable {
    public let number: String
    public let label: String

    public init(number: String, label: String) {
        self.number = number
        self.label = label
    }
}

public struct SyncContact: Equatable, Sendable {
    public let id: String
    public let name: String
    public let phones: [SyncPhoneNumber]
    public let photoHash: String?

    public init(id: String, name: String, phones: [SyncPhoneNumber], photoHash: String? = nil) {
        self.id = id
        self.name = name
        self.phones = phones
        self.photoHash = photoHash
    }
}

public struct SyncContactProfile: Equatable, Sendable {
    public let name: String
    public let phones: [SyncPhoneNumber]
    public let photoHash: String?

    public init(name: String, phones: [SyncPhoneNumber], photoHash: String? = nil) {
        self.name = name
        self.phones = phones
        self.photoHash = photoHash
    }
}

public struct SyncCallLogEntry: Equatable, Sendable {
    public let id: String
    public let num: String
    public let type: Int
    public let ts: Int64
    public let dur: Int
    public let name: String?

    public init(id: String, num: String, type: Int, ts: Int64, dur: Int, name: String? = nil) {
        self.id = id
        self.num = num
        self.type = type
        self.ts = ts
        self.dur = dur
        self.name = name
    }
}

public struct SyncSmsLogEntry: Equatable, Sendable {
    public let id: String
    public let num: String
    public let body: String
    public let ts: Int64
    public let sent: Int64
    public let out: Bool

    public init(id: String, num: String, body: String, ts: Int64, sent: Int64, out: Bool) {
        self.id = id
        self.num = num
        self.body = body
        self.ts = ts
        self.sent = sent
        self.out = out
    }
}

public enum SyncCommand: Equatable, Sendable {
    case contactsReq(v: String)
    case callsReq(v: String, tier: Int? = nil)
    case smsLogReq(v: String, tier: Int? = nil)
    case addContact(name: String, to: String)

    public func toJsonData() throws -> Data {
        switch self {
        case let .contactsReq(v):
            return BridgeJsonWriter.contactsReqJson(v: v)
        case let .callsReq(v, tier):
            return BridgeJsonWriter.callsReqJson(v: v, tier: tier)
        case let .smsLogReq(v, tier):
            return BridgeJsonWriter.smsLogReqJson(v: v, tier: tier)
        case let .addContact(name, to):
            guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  !to.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                throw BridgeClientError.invalidCommand
            }
            return BridgeJsonWriter.addContactJson(name: name, to: to)
        }
    }
}

public enum SyncEvent: Equatable, Sendable {
    case device(AndroidDeviceInfo)
    case contacts(v: String, pg: Int, pgs: Int, list: [SyncContact], me: SyncContactProfile?)
    case contactsSame(v: String)
    case contactsErr(err: String)
    case calls(v: String, pg: Int, pgs: Int, list: [SyncCallLogEntry])
    case callsSame(v: String)
    case callsErr(err: String)
    case smsLog(v: String, pg: Int, pgs: Int, mode: String, list: [SyncSmsLogEntry])
    case smsLogSame(v: String)
    case smsLogErr(err: String)
    case contactsChanged
    case callsChanged
    case smsLogChanged

    public static func parse(_ json: [String: Any]) -> SyncEvent? {
        guard let t = json["t"] as? String else { return nil }
        switch t {
        case "device":
            let rawSims = json["sims"] as? [[String: Any]] ?? []
            let sims: [AndroidSimInfo] = rawSims.map { s in
                AndroidSimInfo(
                    slot: BridgeCrypto.extractStrictInt(s["slot"]) ?? 0,
                    name: (s["name"] as? String) ?? "",
                    num: (s["num"] as? String) ?? ""
                )
            }
            return .device(
                AndroidDeviceInfo(
                    name: (json["name"] as? String) ?? "",
                    model: (json["model"] as? String) ?? "",
                    os: (json["os"] as? String) ?? "",
                    carrier: (json["carrier"] as? String) ?? "",
                    battery: BridgeCrypto.extractStrictInt(json["battery"]),
                    charging: json["charging"] as? Bool,
                    sims: sims,
                    cc: json["cc"] as? String,
                    fc: BridgeCrypto.extractStrictInt(json["fc"]),
                    ks: BridgeCrypto.extractStrictInt(json["ks"]),
                    sd: BridgeCrypto.extractStrictInt(json["sd"]),
                    ans: BridgeCrypto.extractStrictInt(json["ans"]),
                    z: BridgeCrypto.extractStrictInt(json["z"]),
                    off: (json["off"] as? [String]) ?? []
                )
            )
        case "contacts":
            guard let v = json["v"] as? String,
                  let pg = BridgeCrypto.extractStrictInt(json["pg"]),
                  let pgs = BridgeCrypto.extractStrictInt(json["pgs"]),
                  let rawList = json["list"] as? [[String: Any]] else {
                return nil
            }
            let contacts = rawList.compactMap { parseContact($0) }
            let meProfile = (json["me"] as? [String: Any]).map { parseProfile($0) }
            return .contacts(v: v, pg: pg, pgs: pgs, list: contacts, me: meProfile)
        case "contacts_same":
            guard let v = json["v"] as? String else { return nil }
            return .contactsSame(v: v)
        case "contacts_err":
            return .contactsErr(err: (json["err"] as? String) ?? "")
        case "calls":
            guard let v = json["v"] as? String,
                  let pg = BridgeCrypto.extractStrictInt(json["pg"]),
                  let pgs = BridgeCrypto.extractStrictInt(json["pgs"]),
                  let rawList = json["list"] as? [[String: Any]] else {
                return nil
            }
            let calls = rawList.compactMap { parseCallLog($0) }
            return .calls(v: v, pg: pg, pgs: pgs, list: calls)
        case "calls_same":
            guard let v = json["v"] as? String else { return nil }
            return .callsSame(v: v)
        case "calls_err":
            return .callsErr(err: (json["err"] as? String) ?? "")
        case "smslog":
            guard let v = json["v"] as? String,
                  let pg = BridgeCrypto.extractStrictInt(json["pg"]),
                  let pgs = BridgeCrypto.extractStrictInt(json["pgs"]),
                  let rawList = json["list"] as? [[String: Any]] else {
                return nil
            }
            let mode = (json["mode"] as? String) ?? "all"
            let entries = rawList.compactMap { parseSmsLog($0) }
            return .smsLog(v: v, pg: pg, pgs: pgs, mode: mode, list: entries)
        case "smslog_same":
            guard let v = json["v"] as? String else { return nil }
            return .smsLogSame(v: v)
        case "smslog_err":
            return .smsLogErr(err: (json["err"] as? String) ?? "")
        case "contacts_changed":
            return .contactsChanged
        case "calls_changed":
            return .callsChanged
        case "smslog_changed":
            return .smsLogChanged
        default:
            return nil
        }
    }

    private static func parsePhones(_ raw: Any?) -> [SyncPhoneNumber] {
        guard let arr = raw as? [[Any]] else { return [] }
        return arr.compactMap { pair in
            guard let num = pair.first as? String else { return nil }
            let label = pair.count > 1 ? ((pair[1] as? String) ?? "") : ""
            return SyncPhoneNumber(number: num, label: label)
        }
    }

    private static func parseContact(_ json: [String: Any]) -> SyncContact? {
        guard let id = json["id"] as? String,
              let name = json["n"] as? String else {
            return nil
        }
        return SyncContact(
            id: id,
            name: name,
            phones: parsePhones(json["p"]),
            photoHash: json["ph"] as? String
        )
    }

    private static func parseProfile(_ json: [String: Any]) -> SyncContactProfile {
        SyncContactProfile(
            name: (json["n"] as? String) ?? "",
            phones: parsePhones(json["p"]),
            photoHash: json["ph"] as? String
        )
    }

    private static func parseCallLog(_ json: [String: Any]) -> SyncCallLogEntry? {
        guard let id = json["id"] as? String,
              let num = json["num"] as? String,
              let type = BridgeCrypto.extractStrictInt(json["type"]),
              let tsU64 = BridgeCrypto.extractStrictNonNegativeInt64(json["ts"]),
              let dur = BridgeCrypto.extractStrictInt(json["dur"]) else {
            return nil
        }
        return SyncCallLogEntry(
            id: id,
            num: num,
            type: type,
            ts: Int64(tsU64),
            dur: dur,
            name: json["name"] as? String
        )
    }

    private static func parseSmsLog(_ json: [String: Any]) -> SyncSmsLogEntry? {
        guard let id = json["id"] as? String,
              let num = json["num"] as? String,
              let body = json["body"] as? String,
              let tsU64 = BridgeCrypto.extractStrictNonNegativeInt64(json["ts"]),
              let sentU64 = BridgeCrypto.extractStrictNonNegativeInt64(json["sent"]),
              let out = json["out"] as? Bool else {
            return nil
        }
        return SyncSmsLogEntry(
            id: id,
            num: num,
            body: body,
            ts: Int64(tsU64),
            sent: Int64(sentU64),
            out: out
        )
    }
}

// MARK: - Pure-Swift Transport & Handshake State Machine

public protocol BleBridgeTransportDelegate: AnyObject {
    func transport(_ transport: BleBridgeTransport, sendControlPacket data: Data)
    func transport(_ transport: BleBridgeTransport, sendAudioPacket data: Data)
    func transport(_ transport: BleBridgeTransport, didChangeState state: BleBridgeTransport.State)
    func transport(_ transport: BleBridgeTransport, didPairWithAndroidPub androidStaticPub65: Data)
    func transport(_ transport: BleBridgeTransport, didReceiveCallEvent event: CallEvent)
    func transport(_ transport: BleBridgeTransport, didReceiveSms message: SmsMessage)
    func transport(_ transport: BleBridgeTransport, didReceiveSmsStatus status: SmsStatusEvent)
    func transport(_ transport: BleBridgeTransport, didReceiveSyncEvent event: SyncEvent)
    func transport(_ transport: BleBridgeTransport, didReceiveAudioPacket packet: AudioPacket)
    func transport(_ transport: BleBridgeTransport, didReceiveAudioTelemetry telemetry: AudioTelemetry.Parsed)
    func transport(_ transport: BleBridgeTransport, didReceiveControlJson json: [String: Any])
    func transport(_ transport: BleBridgeTransport, didReceiveError err: String)
}

public extension BleBridgeTransportDelegate {
    func transport(_ transport: BleBridgeTransport, didPairWithAndroidPub androidStaticPub65: Data) {}
    func transport(_ transport: BleBridgeTransport, didReceiveCallEvent event: CallEvent) {}
    func transport(_ transport: BleBridgeTransport, didReceiveSms message: SmsMessage) {}
    func transport(_ transport: BleBridgeTransport, didReceiveSmsStatus status: SmsStatusEvent) {}
    func transport(_ transport: BleBridgeTransport, didReceiveSyncEvent event: SyncEvent) {}
    func transport(_ transport: BleBridgeTransport, didReceiveAudioPacket packet: AudioPacket) {}
    func transport(_ transport: BleBridgeTransport, didReceiveAudioTelemetry telemetry: AudioTelemetry.Parsed) {}
    func transport(_ transport: BleBridgeTransport, didReceiveControlJson json: [String: Any]) {}
    func transport(_ transport: BleBridgeTransport, didReceiveError err: String) {}
}

public final class BleBridgeTransport: @unchecked Sendable {
    public enum State: Equatable, Sendable {
        case idle
        case pairing
        case handshaking
        case encrypted
        case unpaired
    }

    private struct PendingHello {
        let iphoneEphPriv: P256.KeyAgreement.PrivateKey
        let iphoneEphPub65: Data
        let ncIphone: Data
    }

    public weak var delegate: BleBridgeTransportDelegate?
    public var onSendControl: ((Data) -> Void)?
    public var onSendAudio: ((Data) -> Void)?
    public var onStateChange: ((State) -> Void)?
    public var onCallEvent: ((CallEvent) -> Void)?
    public var onSmsMessage: ((SmsMessage) -> Void)?
    public var onSmsStatus: ((SmsStatusEvent) -> Void)?
    public var onSyncEvent: ((SyncEvent) -> Void)?
    public var onAudioPacket: ((AudioPacket) -> Void)?
    public var onAudioTelemetry: ((AudioTelemetry.Parsed) -> Void)?
    public var onControlJson: (([String: Any]) -> Void)?
    public var onError: ((String) -> Void)?

    internal var internalSendControl: ((Data) -> Void)?
    internal var internalSendAudio: ((Data) -> Void)?

    public let iphoneStaticPriv: P256.KeyAgreement.PrivateKey
    public let enableFlowControl: Bool

    private let stateLock = NSLock()
    private let controlSendLock = NSLock()
    private let reassembler = FragmentReassembler()

    private var _pairedAndroidStaticPub: P256.KeyAgreement.PublicKey?
    private var _advKey: Data?
    private var _state: State = .idle
    private var _g0: Int = BridgeUUIDs.defaultG0
    private var _session: BridgeAesGcmSession?
    private var _pendingPairingAndroidPub: P256.KeyAgreement.PublicKey?
    private var _pendingHello: PendingHello?
    private var _rxControlBytes: Int64 = 0
    private var _rxAckSeq: UInt16 = 0

    public var pairedAndroidStaticPub: P256.KeyAgreement.PublicKey? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _pairedAndroidStaticPub
    }

    public var advKey: Data? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _advKey
    }

    public var state: State {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _state
    }

    public var g0: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _g0
    }

    public var session: BridgeAesGcmSession? {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _session
    }

    public var rxControlBytes: Int64 {
        stateLock.lock()
        defer { stateLock.unlock() }
        return _rxControlBytes
    }

    public init(
        iphoneStaticPriv: P256.KeyAgreement.PrivateKey = P256.KeyAgreement.PrivateKey(),
        pairedAndroidStaticPub: P256.KeyAgreement.PublicKey? = nil,
        enableFlowControl: Bool = true
    ) {
        self.iphoneStaticPriv = iphoneStaticPriv
        self.enableFlowControl = enableFlowControl
        self._pairedAndroidStaticPub = pairedAndroidStaticPub
        if let peerPub = pairedAndroidStaticPub {
            self._advKey = try? BridgeCrypto.computeAdvKey(
                myStaticPriv: iphoneStaticPriv,
                peerStaticPub: peerPub
            )
        }
    }

    public var iphoneStaticPub65: Data {
        BridgeCrypto.encodePublicKey(iphoneStaticPriv.publicKey)
    }

    public func updateMtu(_ mtu: Int) {
        stateLock.lock()
        _g0 = MessageFragmenter.computeG0(mtu: mtu)
        stateLock.unlock()
    }

    public func matchesManufacturerData(_ mfrData: Data) -> Bool {
        stateLock.lock()
        let currentAdvKey = _advKey
        stateLock.unlock()

        guard let currentAdvKey else { return false }
        guard mfrData.count == 8 else { return false }
        let s = mfrData.startIndex
        guard mfrData[s] == 0xFF, mfrData[mfrData.index(after: s)] == 0xFF else {
            return false
        }
        let payload6 = mfrData.subdata(in: (s + 2)..<(s + 8))
        return BridgeCrypto.verifyRotatingAdvData(advKey: currentAdvKey, mfrData6B: payload6)
    }

    public func startPairing(qrPayload: String) throws {
        let parsed = try BridgeCrypto.parseQrPayload(qrPayload)
        let pairJsonData = try BridgeCrypto.buildPairJsonData(
            qrToken16: parsed.qrToken,
            iphoneStaticPub65: iphoneStaticPub65,
            androidStaticPub65: parsed.androidStaticPubBytes
        )
        guard let pairString = String(data: pairJsonData, encoding: .utf8) else {
            throw BridgeClientError.invalidMessage
        }

        stateLock.lock()
        let currentG0 = _g0
        stateLock.unlock()

        let packets = try MessageFragmenter.fragmentJson(pairString, g0: currentG0)

        stateLock.lock()
        _pendingPairingAndroidPub = parsed.androidStaticPub
        _session = nil
        _pendingHello = nil
        _rxControlBytes = 0
        _rxAckSeq = 0
        _state = .pairing
        stateLock.unlock()

        reassembler.clear()
        notifyState(.pairing)
        controlSendLock.lock()
        defer { controlSendLock.unlock() }
        for pkt in packets {
            emitControl(pkt)
        }
    }

    public func startHandshake(
        ephPrivOverride: P256.KeyAgreement.PrivateKey? = nil,
        ncIphoneOverride: Data? = nil
    ) throws {
        stateLock.lock()
        let hasPaired = (_pairedAndroidStaticPub != nil)
        let currentG0 = _g0
        stateLock.unlock()

        guard hasPaired else {
            throw BridgeClientError.notPaired
        }

        let ephPriv = ephPrivOverride ?? P256.KeyAgreement.PrivateKey()
        let ephPub65 = BridgeCrypto.encodePublicKey(ephPriv.publicKey)
        let ncIphone: Data
        if let override = ncIphoneOverride {
            guard override.count == 16 else { throw BridgeCryptoError.invalidNonceLength }
            ncIphone = override
        } else {
            ncIphone = try BridgeCrypto.secureRandomBytes(count: 16)
        }

        let helloData = try BridgeCrypto.buildHelloJsonData(
            iphoneEphPub65: ephPub65,
            ncIphone16: ncIphone
        )
        guard let helloStr = String(data: helloData, encoding: .utf8) else {
            throw BridgeClientError.invalidMessage
        }
        let packets = try MessageFragmenter.fragmentJson(helloStr, g0: currentG0)

        stateLock.lock()
        _pendingHello = PendingHello(
            iphoneEphPriv: ephPriv,
            iphoneEphPub65: ephPub65,
            ncIphone: ncIphone
        )
        _session = nil
        _rxControlBytes = 0
        _rxAckSeq = 0
        _state = .handshaking
        stateLock.unlock()

        notifyState(.handshaking)
        controlSendLock.lock()
        defer { controlSendLock.unlock() }
        for pkt in packets {
            emitControl(pkt)
        }
    }

    public func sendEncryptedControl(_ msg: [String: Any]) throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        let jsonData = try JSONSerialization.data(withJSONObject: msg, options: [.withoutEscapingSlashes])
        try sendEncryptedControlData(jsonData, session: activeSession, g0: currentG0)
    }

    public func sendCallCommand(_ cmd: CallCommand) throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        let jsonData = try cmd.toJsonData()
        try sendEncryptedControlData(jsonData, session: activeSession, g0: currentG0)
    }

    public func sendSmsCommand(_ cmd: SmsCommand) throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        let jsonData = try cmd.toJsonData()
        try sendEncryptedControlData(jsonData, session: activeSession, g0: currentG0)
    }

    public func sendSyncCommand(_ cmd: SyncCommand) throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        let jsonData = try cmd.toJsonData()
        try sendEncryptedControlData(jsonData, session: activeSession, g0: currentG0)
    }

    public func sendPing(ts: Int64? = nil) throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        try sendEncryptedControlData(BridgeJsonWriter.pingJson(ts: ts), session: activeSession, g0: currentG0)
    }

    public func sendUnpaired() throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        try sendEncryptedControlData(BridgeJsonWriter.unpairedJson(), session: activeSession, g0: currentG0)
    }

    public func sendDeviceInfo(_ info: DeviceInfoPayload) throws {
        let (activeSession, currentG0) = try requireEncryptedSession()
        try sendEncryptedControlData(info.toJsonData(), session: activeSession, g0: currentG0)
    }

    public func sendAudioPacket(_ packet: AudioPacket) throws {
        let (activeSession, _) = try requireEncryptedSession()
        let plaintext = try packet.encode()
        let wire = try activeSession.encryptAudio(plaintext)
        emitAudio(wire)
    }

    public func sendAudioTelemetry(_ telemetryBytes: Data) throws {
        let (activeSession, _) = try requireEncryptedSession()
        let wire = try activeSession.encryptAudio(telemetryBytes)
        emitAudio(wire)
    }

    public func handleIncomingControlData(_ data: Data) throws {
        guard var json = try JSONSerialization.jsonObject(with: data, options: []) as? [String: Any] else {
            throw BridgeClientError.invalidMessage
        }

        let incomingByteCount = Int64(data.count)
        if (json["t"] as? String) == "frag" {
            switch reassembler.feedDetailed(jsonObject: json) {
            case .invalid:
                return
            case .incomplete:
                if advanceRxControlBytesIfEncrypted(incomingByteCount) {
                    maybeSendFlowControlAck()
                }
                return
            case let .completed(reassembled):
                json = reassembled
            }
        }

        guard let msgType = json["t"] as? String else {
            throw BridgeClientError.invalidMessage
        }

        switch msgType {
        case "pair_ok":
            stateLock.lock()
            let pendingPub = _pendingPairingAndroidPub
            stateLock.unlock()

            guard let pendingPub else {
                throw BridgeClientError.invalidState
            }
            let newAdvKey = try BridgeCrypto.computeAdvKey(
                myStaticPriv: iphoneStaticPriv,
                peerStaticPub: pendingPub
            )

            stateLock.lock()
            _pairedAndroidStaticPub = pendingPub
            _pendingPairingAndroidPub = nil
            _advKey = newAdvKey
            _state = .idle
            stateLock.unlock()

            notifyState(.idle)
            delegate?.transport(self, didPairWithAndroidPub: BridgeCrypto.encodePublicKey(pendingPub))

        case "pair_err":
            stateLock.lock()
            _pendingPairingAndroidPub = nil
            _state = .idle
            stateLock.unlock()

            notifyState(.idle)
            let errMsg = (json["err"] as? String) ?? "pair_err"
            notifyError(errMsg)

        case "hello_ok":
            try handleHelloOk(json)

        case "hello_err":
            stateLock.lock()
            _pendingHello = nil
            _session = nil
            _rxControlBytes = 0
            _rxAckSeq = 0
            _state = .idle
            stateLock.unlock()

            notifyState(.idle)
            let errMsg = (json["err"] as? String) ?? "hello_err"
            notifyError(errMsg)

        case "restart":
            reassembler.clear()
            stateLock.lock()
            _session = nil
            _pendingHello = nil
            _pendingPairingAndroidPub = nil
            _rxControlBytes = 0
            _rxAckSeq = 0
            let hasPaired = (_pairedAndroidStaticPub != nil)
            let wasUnpaired = (_state == .unpaired)
            if !hasPaired && !wasUnpaired {
                _state = .idle
            }
            stateLock.unlock()

            if hasPaired {
                try startHandshake()
            } else if !wasUnpaired {
                notifyState(.idle)
            }

        case "x", "xb":
            stateLock.lock()
            let activeSession = _session
            let currentG0 = _g0
            let wasEncrypted = (_state == .encrypted && activeSession != nil)
            stateLock.unlock()

            guard let activeSession else {
                throw BridgeClientError.sessionNotReady
            }
            let decrypted = try activeSession.decryptControl(json)
            try dispatchDecryptedControl(decrypted, session: activeSession, g0: currentG0)
            if wasEncrypted && advanceRxControlBytesIfEncrypted(incomingByteCount) {
                maybeSendFlowControlAck()
            }

        default:
            throw BridgeClientError.invalidMessage
        }
    }

    public func handleIncomingAudioData(_ data: Data) throws {
        guard data.count >= BridgeUUIDs.audioMinEncryptedFrameBytes else {
            throw BridgeCryptoError.invalidPayload
        }
        let (activeSession, _) = try requireEncryptedSession()
        let (_, plaintext) = try activeSession.decryptAudio(data)
        if plaintext.count >= 4, plaintext[plaintext.index(plaintext.startIndex, offsetBy: 3)] == 0x00 {
            if let telemetry = AudioTelemetry.decode(plaintext) {
                delegate?.transport(self, didReceiveAudioTelemetry: telemetry)
                onAudioTelemetry?(telemetry)
            }
            return
        }
        let packet = try AudioPacket.decode(plaintext)
        delegate?.transport(self, didReceiveAudioPacket: packet)
        onAudioPacket?(packet)
    }

    public func onDisconnect() {
        reassembler.clear()
        stateLock.lock()
        _session = nil
        _pendingHello = nil
        _pendingPairingAndroidPub = nil
        _rxControlBytes = 0
        _rxAckSeq = 0
        let shouldNotifyIdle = (_state != .unpaired)
        if shouldNotifyIdle {
            _state = .idle
        }
        stateLock.unlock()

        if shouldNotifyIdle {
            notifyState(.idle)
        }
    }

    public func reportError(_ message: String) {
        notifyError(message)
    }

    private func requireEncryptedSession() throws -> (BridgeAesGcmSession, Int) {
        stateLock.lock()
        let activeSession = _session
        let currentState = _state
        let currentG0 = _g0
        stateLock.unlock()
        guard let activeSession, currentState == .encrypted else {
            throw BridgeClientError.sessionNotReady
        }
        return (activeSession, currentG0)
    }

    private func advanceRxControlBytesIfEncrypted(_ delta: Int64) -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard _state == .encrypted, _session != nil else {
            return false
        }
        _rxControlBytes += delta
        return true
    }

    private func maybeSendFlowControlAck() {
        guard enableFlowControl else { return }
        stateLock.lock()
        guard _state == .encrypted, let activeSession = _session, _rxControlBytes > 0 else {
            stateLock.unlock()
            return
        }
        let ackOffset = _rxControlBytes
        let seq = _rxAckSeq
        _rxAckSeq &+= 1
        stateLock.unlock()

        let telemetry = AudioTelemetry.encodeRxAck(
            seq: seq,
            codec: .opus,
            ackBytesOffset: ackOffset
        )
        if let wire = try? activeSession.encryptAudio(telemetry) {
            emitAudio(wire)
        }
    }

    private func resetFailedHandshake(errorMessage: String) {
        stateLock.lock()
        _pendingHello = nil
        _session = nil
        _rxControlBytes = 0
        _rxAckSeq = 0
        _state = .idle
        stateLock.unlock()

        notifyState(.idle)
        notifyError(errorMessage)
    }

    private func handleHelloOk(_ json: [String: Any]) throws {
        stateLock.lock()
        let peerStaticPub = _pairedAndroidStaticPub
        let helloState = _pendingHello
        let currentG0 = _g0
        stateLock.unlock()

        guard let peerStaticPub else {
            throw BridgeClientError.notPaired
        }
        guard let helloState else {
            throw BridgeClientError.invalidState
        }
        guard let eStr = json["e"] as? String,
              let ncStr = json["nc"] as? String,
              let macStr = json["mac"] as? String,
              let androidEphPub65 = BridgeCrypto.b64UrlDecode(eStr),
              let ncAndroid = BridgeCrypto.b64UrlDecode(ncStr),
              ncAndroid.count == 16 else {
            resetFailedHandshake(errorMessage: "Malformed hello_ok payload")
            throw BridgeCryptoError.invalidPayload
        }

        let androidEphPub: P256.KeyAgreement.PublicKey
        let keys: BridgeV1Keys
        do {
            androidEphPub = try BridgeCrypto.decodePublicKey(androidEphPub65)
            keys = try BridgeCrypto.deriveBridgeV1Keys(
                myStaticPriv: iphoneStaticPriv,
                peerStaticPub: peerStaticPub,
                myEphPriv: helloState.iphoneEphPriv,
                peerEphPub: androidEphPub,
                ncIphone: helloState.ncIphone,
                ncAndroid: ncAndroid,
                iphoneEphPub65: helloState.iphoneEphPub65,
                androidEphPub65: androidEphPub65
            )
        } catch {
            resetFailedHandshake(errorMessage: "Handshake key derivation failed: \(error)")
            throw error
        }

        guard BridgeCrypto.verifyHelloOkMac(macKey: keys.macKey, macB64Url: macStr) else {
            resetFailedHandshake(errorMessage: "hello_ok MAC verification failed")
            throw BridgeCryptoError.authenticationFailed
        }

        let newSession = try BridgeAesGcmSession(
            txKey: keys.iphoneToAndroidKey,
            rxKey: keys.androidToIphoneKey,
            role: .iphone
        )

        stateLock.lock()
        _pendingHello = nil
        _session = newSession
        _rxControlBytes = 0
        _rxAckSeq = 0
        _state = .encrypted
        stateLock.unlock()

        notifyState(.encrypted)

        let readyData = BridgeJsonWriter.readyJson(fc: enableFlowControl ? 1 : 0, z: 1)
        try sendEncryptedControlData(readyData, session: newSession, g0: currentG0)
    }

    private func dispatchDecryptedControl(
        _ decrypted: [String: Any],
        session: BridgeAesGcmSession,
        g0: Int
    ) throws {
        guard let t = decrypted["t"] as? String else {
            throw BridgeClientError.invalidMessage
        }
        if t == "ping" {
            let ts: Int64?
            if let tsU64 = BridgeCrypto.extractStrictNonNegativeInt64(decrypted["ts"]) {
                ts = Int64(tsU64)
            } else {
                ts = nil
            }
            let pongData = BridgeJsonWriter.pongJson(ts: ts)
            try sendEncryptedControlData(pongData, session: session, g0: g0)
        } else if t == "unpaired" {
            reassembler.clear()
            stateLock.lock()
            _pairedAndroidStaticPub = nil
            _pendingPairingAndroidPub = nil
            _advKey = nil
            _session = nil
            _pendingHello = nil
            _rxControlBytes = 0
            _rxAckSeq = 0
            _state = .unpaired
            stateLock.unlock()

            notifyState(.unpaired)
        } else if let callEvent = CallEvent.parse(decrypted) {
            delegate?.transport(self, didReceiveCallEvent: callEvent)
            onCallEvent?(callEvent)
        } else if let sms = SmsMessage.parse(decrypted) {
            delegate?.transport(self, didReceiveSms: sms)
            onSmsMessage?(sms)
        } else if let smsStatus = SmsStatusEvent.parse(decrypted) {
            delegate?.transport(self, didReceiveSmsStatus: smsStatus)
            onSmsStatus?(smsStatus)
        } else if let syncEvent = SyncEvent.parse(decrypted) {
            delegate?.transport(self, didReceiveSyncEvent: syncEvent)
            onSyncEvent?(syncEvent)
        }

        delegate?.transport(self, didReceiveControlJson: decrypted)
        onControlJson?(decrypted)
    }

    private func sendEncryptedControlData(_ jsonData: Data, session: BridgeAesGcmSession, g0: Int) throws {
        controlSendLock.lock()
        defer { controlSendLock.unlock() }

        let wireData = try session.encryptControlJsonData(jsonData)
        guard let wireStr = String(data: wireData, encoding: .utf8) else {
            throw BridgeClientError.invalidMessage
        }
        let packets = try MessageFragmenter.fragmentJson(wireStr, g0: g0)
        for pkt in packets {
            emitControl(pkt)
        }
    }

    private func emitControl(_ data: Data) {
        internalSendControl?(data)
        delegate?.transport(self, sendControlPacket: data)
        onSendControl?(data)
    }

    private func emitAudio(_ data: Data) {
        internalSendAudio?(data)
        delegate?.transport(self, sendAudioPacket: data)
        onSendAudio?(data)
    }

    private func notifyState(_ newState: State) {
        delegate?.transport(self, didChangeState: newState)
        onStateChange?(newState)
    }

    private func notifyError(_ message: String) {
        delegate?.transport(self, didReceiveError: message)
        onError?(message)
    }
}

// MARK: - CoreBluetooth Central Client

#if canImport(CoreBluetooth)
public final class BleBridgeClient: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    public let transport: BleBridgeTransport
    public let requireManufacturerDataMatch: Bool
    public let autoReconnect: Bool

    public var onConnectionReady: (() -> Void)?
    public var onDisconnected: ((Error?) -> Void)?
    public var onBluetoothStateChange: ((CBManagerState) -> Void)?

    private let serviceUUID = CBUUID(string: BridgeUUIDs.service)
    private let controlCharUUID = CBUUID(string: BridgeUUIDs.controlChar)
    private let audioCharUUID = CBUUID(string: BridgeUUIDs.audioChar)
    private let cccdUUID = CBUUID(string: BridgeUUIDs.cccd)

    private let cbQueue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UUID>()
    private let queueToken = UUID()

    private var centralManager: CBCentralManager!
    private var connectedPeripheral: CBPeripheral?
    private var controlCharacteristic: CBCharacteristic?
    private var audioCharacteristic: CBCharacteristic?
    private var wantsScan = false
    private var controlNotifying = false
    private var audioNotifying = false
    private var didNotifyConnectionReady = false
    private var pendingControlWrites: [Data] = []
    private var controlWriteInFlight = false

    public init(
        transport: BleBridgeTransport = BleBridgeTransport(),
        queue: DispatchQueue? = nil,
        requireManufacturerDataMatch: Bool = false,
        autoReconnect: Bool = true
    ) {
        let resolvedQueue = queue ?? DispatchQueue(label: "com.blebridge.ios.central")
        self.transport = transport
        self.cbQueue = resolvedQueue
        self.requireManufacturerDataMatch = requireManufacturerDataMatch
        self.autoReconnect = autoReconnect
        super.init()
        resolvedQueue.setSpecific(key: queueKey, value: queueToken)
        self.centralManager = CBCentralManager(delegate: self, queue: resolvedQueue)
        self.transport.internalSendControl = { [weak self] data in
            self?.writeControlPacket(data)
        }
        self.transport.internalSendAudio = { [weak self] data in
            self?.writeAudioPacket(data)
        }
    }

    public func startScan() {
        performOnQueue { [weak self] in
            guard let self else { return }
            self.wantsScan = true
            if self.centralManager.state == .poweredOn && self.connectedPeripheral == nil {
                self.startScanningOnQueue()
            }
        }
    }

    public func stopScan() {
        performOnQueue { [weak self] in
            guard let self else { return }
            self.wantsScan = false
            if self.centralManager.state == .poweredOn {
                self.centralManager.stopScan()
            }
        }
    }

    public func disconnect() {
        performOnQueue { [weak self] in
            guard let self else { return }
            self.wantsScan = false
            if self.centralManager.state == .poweredOn {
                self.centralManager.stopScan()
            }
            self.disconnectOnQueue()
        }
    }

    public func writeControlPacket(_ data: Data) {
        cbQueue.async { [weak self] in
            guard let self,
                  self.connectedPeripheral != nil,
                  self.controlCharacteristic != nil else {
                return
            }
            self.pendingControlWrites.append(data)
            self.drainControlWritesOnQueue()
        }
    }

    public func writeAudioPacket(_ data: Data) {
        performOnQueue { [weak self] in
            guard let self,
                  let peripheral = self.connectedPeripheral,
                  let char = self.audioCharacteristic else {
                return
            }
            let maxWoResp = peripheral.maximumWriteValueLength(for: .withoutResponse)
            guard peripheral.canSendWriteWithoutResponse, data.count <= maxWoResp else {
                return
            }
            peripheral.writeValue(data, for: char, type: .withoutResponse)
        }
    }

    private func performOnQueue(_ work: @escaping () -> Void) {
        if DispatchQueue.getSpecific(key: queueKey) == queueToken {
            work()
        } else {
            cbQueue.async(execute: work)
        }
    }

    private func startScanningOnQueue() {
        centralManager.scanForPeripherals(
            withServices: [serviceUUID],
            options: [CBCentralManagerScanOptionAllowDuplicatesKey: true]
        )
    }

    private func disconnectOnQueue() {
        if let peripheral = connectedPeripheral {
            centralManager.cancelPeripheralConnection(peripheral)
        }
    }

    private func drainControlWritesOnQueue() {
        guard !controlWriteInFlight,
              let peripheral = connectedPeripheral,
              let char = controlCharacteristic else {
            return
        }
        refreshMtu(for: peripheral)
        while !pendingControlWrites.isEmpty {
            let next = pendingControlWrites[0]
            let maxWoResp = peripheral.maximumWriteValueLength(for: .withoutResponse)
            let maxWithResp = peripheral.maximumWriteValueLength(for: .withResponse)
            if next.count <= maxWoResp {
                guard peripheral.canSendWriteWithoutResponse else {
                    return
                }
                pendingControlWrites.removeFirst()
                peripheral.writeValue(next, for: char, type: .withoutResponse)
            } else if next.count <= maxWithResp {
                pendingControlWrites.removeFirst()
                controlWriteInFlight = true
                peripheral.writeValue(next, for: char, type: .withResponse)
                return
            } else {
                pendingControlWrites.removeFirst()
                transport.reportError("Control packet (\(next.count) B) exceeds maximum GATT write length (\(maxWithResp) B)")
            }
        }
    }

    // MARK: - CBCentralManagerDelegate

    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        onBluetoothStateChange?(central.state)
        if central.state == .poweredOn {
            if wantsScan && connectedPeripheral == nil {
                startScanningOnQueue()
            }
        } else {
            cleanupConnection(error: nil, resumeScanIfWanted: false)
        }
    }

    public func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        if transport.advKey != nil {
            if let mfrData = advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data {
                guard transport.matchesManufacturerData(mfrData) else {
                    return
                }
            } else if requireManufacturerDataMatch {
                return
            }
        }
        guard connectedPeripheral == nil else { return }
        central.stopScan()
        connectedPeripheral = peripheral
        peripheral.delegate = self
        central.connect(peripheral, options: nil)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        controlNotifying = false
        audioNotifying = false
        didNotifyConnectionReady = false
        pendingControlWrites.removeAll()
        controlWriteInFlight = false
        refreshMtu(for: peripheral)
        peripheral.discoverServices([serviceUUID])
    }

    public func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        if let error {
            transport.reportError("Connection failed: \(error.localizedDescription)")
        }
        cleanupConnection(error: error, resumeScanIfWanted: true)
    }

    public func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        if let error {
            transport.reportError("Disconnected: \(error.localizedDescription)")
        }
        cleanupConnection(error: error, resumeScanIfWanted: true)
    }

    // MARK: - CBPeripheralDelegate

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        if let error {
            transport.reportError("Service discovery failed: \(error.localizedDescription)")
            disconnectOnQueue()
            return
        }
        guard let targetService = peripheral.services?.first(where: { $0.uuid == serviceUUID }) else {
            transport.reportError("Bridge GATT service not found")
            disconnectOnQueue()
            return
        }
        peripheral.discoverCharacteristics([controlCharUUID, audioCharUUID], for: targetService)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        if let error {
            transport.reportError("Characteristic discovery failed: \(error.localizedDescription)")
            disconnectOnQueue()
            return
        }
        guard let chars = service.characteristics else {
            transport.reportError("Bridge GATT characteristics missing")
            disconnectOnQueue()
            return
        }
        for char in chars {
            if char.uuid == controlCharUUID {
                controlCharacteristic = char
                peripheral.setNotifyValue(true, for: char)
            } else if char.uuid == audioCharUUID {
                audioCharacteristic = char
                peripheral.setNotifyValue(true, for: char)
            }
        }
        guard controlCharacteristic != nil, audioCharacteristic != nil else {
            transport.reportError("Required bridge GATT characteristics not found")
            disconnectOnQueue()
            return
        }
        refreshMtu(for: peripheral)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if let error {
            transport.reportError("Notification setup failed: \(error.localizedDescription)")
            disconnectOnQueue()
            return
        }
        if characteristic.uuid == controlCharUUID {
            controlNotifying = characteristic.isNotifying
        } else if characteristic.uuid == audioCharUUID {
            audioNotifying = characteristic.isNotifying
        }
        refreshMtu(for: peripheral)
        if controlNotifying && audioNotifying {
            if !didNotifyConnectionReady {
                didNotifyConnectionReady = true
                onConnectionReady?()
            }
            if transport.pairedAndroidStaticPub != nil && transport.state == .idle {
                do {
                    try transport.startHandshake()
                } catch {
                    transport.reportError("Handshake start failed: \(error)")
                    disconnectOnQueue()
                }
            }
        }
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if let error {
            transport.reportError("Characteristic notification error: \(error.localizedDescription)")
            return
        }
        guard let value = characteristic.value else { return }
        if characteristic.uuid == controlCharUUID {
            do {
                try transport.handleIncomingControlData(value)
            } catch {
                transport.reportError("Control handling error: \(error)")
            }
        } else if characteristic.uuid == audioCharUUID {
            do {
                try transport.handleIncomingAudioData(value)
            } catch {
                transport.reportError("Audio handling error: \(error)")
            }
        }
    }

    public func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        guard peripheral === connectedPeripheral else { return }
        drainControlWritesOnQueue()
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didWriteValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard peripheral === connectedPeripheral else { return }
        if characteristic.uuid == controlCharUUID {
            controlWriteInFlight = false
            if let error {
                transport.reportError("Control write failed: \(error.localizedDescription)")
            }
            drainControlWritesOnQueue()
        }
    }

    private func refreshMtu(for peripheral: CBPeripheral) {
        let maxWoResp = peripheral.maximumWriteValueLength(for: .withoutResponse)
        if maxWoResp > 0 {
            transport.updateMtu(maxWoResp + 3)
        }
    }

    private func cleanupConnection(error: Error? = nil, resumeScanIfWanted: Bool = true) {
        let hadConnection = (connectedPeripheral != nil)
        connectedPeripheral = nil
        controlCharacteristic = nil
        audioCharacteristic = nil
        controlNotifying = false
        audioNotifying = false
        didNotifyConnectionReady = false
        pendingControlWrites.removeAll()
        controlWriteInFlight = false
        transport.onDisconnect()
        if hadConnection {
            onDisconnected?(error)
        }
        if resumeScanIfWanted && autoReconnect && wantsScan && centralManager.state == .poweredOn {
            startScanningOnQueue()
        }
    }
}
#endif
