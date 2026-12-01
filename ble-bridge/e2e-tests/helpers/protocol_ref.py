"""Opaque-box reference implementation of the ble-bridge protocol (PROJECT.md § Interface Contracts)."""

from __future__ import annotations

import json
import secrets
import struct
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from .crypto_bridge import (
    CryptoAuthError,
    aes_256_gcm_decrypt,
    aes_256_gcm_encrypt,
    b64url_decode,
    b64url_encode,
    constant_time_equal,
    deflate_raw,
    ecdh_p256_pub_from_priv,
    ecdh_p256_shared,
    hmac_sha256,
    inflate_raw,
)

SERVICE_UUID = "7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01"
CONTROL_CHAR_UUID = "7e1b0002-5b8f-4c2a-9d3e-2f6a1b0c9d01"
AUDIO_CHAR_UUID = "7e1b0003-5b8f-4c2a-9d3e-2f6a1b0c9d01"
CCCD_UUID = "00002902-0000-1000-8000-00805f9b34fb"

ADV_MFG_COMPANY_ID = 0xFFFF
ADV_LABEL = b"blebridge-adv-v1"
ADV_MSG_PREFIX = b"adv"

QR_PREFIX = "bridgepair:v1:"
QR_TTL_MS = 300_000
FORGOTTEN_MAX_AGE_MS = 2_592_000_000  # 30 days

KDF_INFO_PREFIX = b"bridge-v1"
HELLO_MAC_LABEL = b"bridge"

CH_IOS_TO_ANDROID_CTRL = 1
CH_ANDROID_TO_IOS_CTRL = 2
CH_IOS_TO_ANDROID_AUDIO = 3
CH_ANDROID_TO_IOS_AUDIO = 4
CH_ANDROID_TO_IOS_BULK = 5

DEFLATE_ELIGIBLE_TYPES = frozenset({"contacts", "calls", "smslog"})
DEFLATE_MIN_BYTES = 200
DEFLATE_LEVEL = 6

FRAG_MIN_G0 = 130
FRAG_MAX_G0 = 512
FRAG_DEFAULT_G0 = 182
FRAG_MAX_CHUNKS = 200
PREPARED_WRITE_MAX = 4096

AUDIO_CODEC_ULAW = 0x00
AUDIO_CODEC_OPUS = 0x01
AUDIO_MIN_FRAME_BYTES = 20  # 4B LE counter + 16B GCM tag

MAX_INFLIGHT_SMS = 6
MAX_SMS_OUT_CACHE = 100

CONTROL_JSON_TYPES = frozenset({
    "frag",
    "pair",
    "pair_ok",
    "pair_err",
    "hello",
    "hello_ok",
    "hello_err",
    "restart",
    "ready",
    "ping",
    "pong",
    "device",
    "unpaired",
    "status",
    "ring",
    "connected",
    "end",
    "call_failed",
    "dial",
    "answer",
    "hangup",
    "dtmf",
    "sms",
    "ack",
    "send_sms",
    "sms_status",
    "contacts_req",
    "contacts",
    "contacts_same",
    "contacts_err",
    "calls_req",
    "calls",
    "calls_same",
    "calls_err",
    "smslog_req",
    "smslog",
    "smslog_same",
    "smslog_err",
    "add_contact",
})

# Standard NIST P-256 generator G (private scalar = 1) for public-key curve checks.
_P256_ONE = b"\x00" * 31 + b"\x01"


class ProtocolError(ValueError):
    """Raised when a protocol invariant, frame, or envelope is invalid."""


def validate_p256_pub_65b(pub: bytes) -> None:
    """Validate 65-byte uncompressed ANSI X9.62 point on NIST P-256."""
    if not isinstance(pub, (bytes, bytearray)) or len(pub) != 65 or pub[0] != 0x04:
        raise ProtocolError("P-256 public key must be 65 bytes starting with 0x04")
    if pub[1:] == b"\x00" * 64:
        raise ProtocolError("Point at infinity is not a valid P-256 public key")
    try:
        # Node.js computeSecret validates on-curve and non-infinity.
        ecdh_p256_shared(_P256_ONE, bytes(pub))
    except ValueError as exc:
        raise ProtocolError(f"Invalid P-256 point: {exc}") from exc


def compute_adv_key(static_priv32: bytes, peer_static_pub65: bytes) -> bytes:
    """HMAC-SHA256(ECDH(staticPriv, peerStaticPub), 'blebridge-adv-v1')."""
    shared = ecdh_p256_shared(static_priv32, peer_static_pub65)
    return hmac_sha256(shared, ADV_LABEL)


def build_rotating_adv_data(adv_key32: bytes, rand2: Optional[bytes] = None) -> bytes:
    """Build 6B rotating 0xFFFF manufacturer data: rand(2B) || HMAC(advKey, 'adv'||rand)[0..3]."""
    if len(adv_key32) != 32:
        raise ProtocolError("adv_key32 must be 32 bytes")
    if rand2 is None:
        rand2 = secrets.token_bytes(2)
    if len(rand2) != 2:
        raise ProtocolError("rand2 must be 2 bytes")
    tag4 = hmac_sha256(adv_key32, ADV_MSG_PREFIX + rand2)[:4]
    return rand2 + tag4


def verify_rotating_adv_data(adv_key32: bytes, mfg_data: bytes) -> bool:
    """Verify 6B rotating 0xFFFF manufacturer data in constant time."""
    if len(adv_key32) != 32 or len(mfg_data) != 6:
        return False
    rand2 = mfg_data[:2]
    expected_tag4 = hmac_sha256(adv_key32, ADV_MSG_PREFIX + rand2)[:4]
    return constant_time_equal(mfg_data[2:6], expected_tag4)


def build_qr_payload(android_static_pub65: bytes, qr_token16: bytes) -> str:
    """Build 'bridgepair:v1:<android_static_pub_65B_b64url>:<qr_token_16B_b64url>'."""
    validate_p256_pub_65b(android_static_pub65)
    if len(qr_token16) != 16:
        raise ProtocolError("qr_token16 must be 16 bytes")
    return f"{QR_PREFIX}{b64url_encode(android_static_pub65)}:{b64url_encode(qr_token16)}"


def parse_qr_payload(qr: str) -> Tuple[bytes, bytes]:
    """Strictly parse and validate QR payload into (android_static_pub65, qr_token16)."""
    if not isinstance(qr, str) or not qr.startswith(QR_PREFIX):
        raise ProtocolError("QR payload must start with 'bridgepair:v1:'")
    rest = qr[len(QR_PREFIX):]
    parts = rest.split(":")
    if len(parts) != 2:
        raise ProtocolError("QR payload must contain exactly 2 colon-separated fields after prefix")
    pub_b64, tok_b64 = parts
    try:
        pub = b64url_decode(pub_b64)
        tok = b64url_decode(tok_b64)
    except ValueError as exc:
        raise ProtocolError(f"Invalid Base64URL in QR payload: {exc}") from exc
    validate_p256_pub_65b(pub)
    if len(tok) != 16:
        raise ProtocolError(f"QR token must be 16 bytes, got {len(tok)}")
    return pub, tok


def compute_pair_mac(qr_token16: bytes, iphone_pub65: bytes, android_static_pub65: bytes) -> bytes:
    """HMAC-SHA256(key=qr_token_16B, data=iphone_pub_65B || android_static_pub_65B)."""
    if len(qr_token16) != 16:
        raise ProtocolError("qr_token16 must be 16 bytes")
    validate_p256_pub_65b(iphone_pub65)
    validate_p256_pub_65b(android_static_pub65)
    return hmac_sha256(qr_token16, iphone_pub65 + android_static_pub65)


def verify_pair_mac(qr_token16: bytes, iphone_pub65: bytes, android_static_pub65: bytes, mac_b64: str) -> bool:
    """Constant-time verification of pairing MAC."""
    try:
        expected = compute_pair_mac(qr_token16, iphone_pub65, android_static_pub65)
        actual = b64url_decode(mac_b64)
    except (ValueError, ProtocolError):
        return False
    if len(actual) != 32:
        return False
    return constant_time_equal(expected, actual)


def derive_bridge_v1_keys(
    local_static_priv32: bytes,
    peer_static_pub65: bytes,
    local_eph_priv32: bytes,
    peer_eph_pub65: bytes,
    nc_iphone16: bytes,
    nc_android16: bytes,
    iphone_eph_pub65: bytes,
    android_eph_pub65: bytes,
) -> Dict[str, bytes]:
    """Execute the bridge-v1 HMAC-SHA256 KDF matching PROJECT.md § Interface Contracts §2."""
    validate_p256_pub_65b(peer_static_pub65)
    validate_p256_pub_65b(peer_eph_pub65)
    validate_p256_pub_65b(iphone_eph_pub65)
    validate_p256_pub_65b(android_eph_pub65)
    if len(nc_iphone16) != 16 or len(nc_android16) != 16:
        raise ProtocolError("Handshake nonces nc_iphone and nc_android must each be 16 bytes")

    ecdh_static = ecdh_p256_shared(local_static_priv32, peer_static_pub65)
    ecdh_eph = ecdh_p256_shared(local_eph_priv32, peer_eph_pub65)
    shared = ecdh_static + ecdh_eph  # 64B
    salt = nc_iphone16 + nc_android16  # 32B
    info = KDF_INFO_PREFIX + iphone_eph_pub65 + android_eph_pub65  # 139B

    prk = hmac_sha256(salt, shared)
    t1 = hmac_sha256(prk, info + b"\x01")
    t2 = hmac_sha256(prk, t1 + info + b"\x02")
    t3 = hmac_sha256(prk, t2 + info + b"\x03")
    hello_ok_mac = hmac_sha256(t3, HELLO_MAC_LABEL)

    return {
        "ecdh_static": ecdh_static,
        "ecdh_eph": ecdh_eph,
        "shared": shared,
        "salt": salt,
        "info": info,
        "prk": prk,
        "iphone_to_android_key": t1,
        "android_to_iphone_key": t2,
        "mac_key": t3,
        "hello_ok_mac": hello_ok_mac,
    }


def make_gcm_nonce(channel: int, counter: int) -> bytes:
    """12-byte deterministic counter nonce: [channelByte(1B) | 0x00*3 | counter(8B BE)]."""
    if channel not in (1, 2, 3, 4, 5):
        raise ProtocolError(f"Unsupported channel {channel}")
    if counter < 0 or counter > 0x7FFFFFFFFFFFFFFF:
        raise ProtocolError(f"Counter out of non-negative int64 range: {counter}")
    return struct.pack(">B3xQ", channel, counter)


class BridgeSession:
    """Reference AES-256-GCM + anti-replay session for Android or iPhone role."""

    def __init__(
        self,
        role: str,
        iphone_to_android_key: bytes,
        android_to_iphone_key: bytes,
    ) -> None:
        if role not in ("android", "iphone"):
            raise ValueError(f"Invalid role: {role}")
        if len(iphone_to_android_key) != 32 or len(android_to_iphone_key) != 32:
            raise ValueError("AES-256-GCM keys must be 32 bytes")
        self.role = role
        self.iphone_to_android_key = iphone_to_android_key
        self.android_to_iphone_key = android_to_iphone_key
        if role == "android":
            self.tx_key = android_to_iphone_key
            self.rx_key = iphone_to_android_key
            self.default_ctrl_tx = CH_ANDROID_TO_IOS_CTRL
            self.default_audio_tx = CH_ANDROID_TO_IOS_AUDIO
            self.default_audio_rx = CH_IOS_TO_ANDROID_AUDIO
            self.allowed_ctrl_rx = {CH_IOS_TO_ANDROID_CTRL}
        else:
            self.tx_key = iphone_to_android_key
            self.rx_key = android_to_iphone_key
            self.default_ctrl_tx = CH_IOS_TO_ANDROID_CTRL
            self.default_audio_tx = CH_IOS_TO_ANDROID_AUDIO
            self.default_audio_rx = CH_ANDROID_TO_IOS_AUDIO
            self.allowed_ctrl_rx = {CH_ANDROID_TO_IOS_CTRL, CH_ANDROID_TO_IOS_BULK}

        self.tx_counters: Dict[int, int] = {1: 0, 2: 0, 3: 0, 4: 0, 5: 0}
        self.rx_last: Dict[int, int] = {1: -1, 2: -1, 3: -1, 4: -1, 5: -1}
        self.rx_window: Dict[int, int] = {3: 0, 4: 0}

    def encrypt_control(
        self,
        msg_obj: dict,
        channel: Optional[int] = None,
        allow_deflate: bool = True,
        counter_override: Optional[int] = None,
    ) -> dict:
        ch = self.default_ctrl_tx if channel is None else channel
        if ch not in (1, 2, 5):
            raise ProtocolError(f"Invalid control channel {ch}")
        if self.role == "iphone" and ch != 1:
            raise ProtocolError("iPhone TX control must use channel 1")
        if self.role == "android" and ch not in (2, 5):
            raise ProtocolError("Android TX control must use channel 2 or 5")

        if counter_override is None:
            self.tx_counters[ch] += 1
            cnt = self.tx_counters[ch]
        else:
            cnt = counter_override

        raw_bytes = json.dumps(msg_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        payload = raw_bytes
        compressed = False
        if (
            ch == CH_ANDROID_TO_IOS_BULK
            and allow_deflate
            and msg_obj.get("t") in DEFLATE_ELIGIBLE_TYPES
            and len(raw_bytes) >= DEFLATE_MIN_BYTES
        ):
            zbytes = deflate_raw(raw_bytes, level=DEFLATE_LEVEL)
            if len(zbytes) < len(raw_bytes):
                payload = zbytes
                compressed = True

        iv = make_gcm_nonce(ch, cnt)
        ct_tag = aes_256_gcm_encrypt(self.tx_key, iv, payload)
        env: Dict[str, Any] = {
            "t": "xb" if ch == CH_ANDROID_TO_IOS_BULK else "x",
            "c": cnt,
            "d": b64url_encode(ct_tag),
        }
        if compressed:
            env["z"] = 1
        return env

    def decrypt_control(self, env: dict) -> dict:
        if not isinstance(env, dict):
            raise ProtocolError("Envelope must be dict")
        t = env.get("t")
        if t == "x":
            ch = CH_IOS_TO_ANDROID_CTRL if self.role == "android" else CH_ANDROID_TO_IOS_CTRL
        elif t == "xb":
            if self.role != "iphone":
                raise ProtocolError("Channel 5 ('xb') is Android -> iPhone only")
            ch = CH_ANDROID_TO_IOS_BULK
        else:
            raise ProtocolError(f"Unsupported encrypted envelope type: {t!r}")

        cnt = env.get("c")
        if not isinstance(cnt, int) or isinstance(cnt, bool) or cnt < 0:
            raise ProtocolError(f"Invalid envelope counter: {cnt!r}")

        last = self.rx_last[ch]
        if cnt <= last:
            raise ProtocolError(f"Replay or out-of-order on Ch{ch}: {cnt} <= {last}")

        d_str = env.get("d")
        if not isinstance(d_str, str):
            raise ProtocolError("Missing 'd' ciphertext field")
        ct_tag = b64url_decode(d_str)
        iv = make_gcm_nonce(ch, cnt)
        pt = aes_256_gcm_decrypt(self.rx_key, iv, ct_tag)

        # Only advance monotonic counter AFTER GCM tag succeeds.
        z_val = env.get("z")
        if z_val == 1 and not isinstance(z_val, bool):
            if ch != CH_ANDROID_TO_IOS_BULK:
                raise ProtocolError("'z':1 compression only allowed on Ch5 ('xb')")
            try:
                pt = inflate_raw(pt)
            except Exception as exc:
                raise ProtocolError(f"Corrupt raw Deflate stream: {exc}") from exc

        try:
            parsed = json.loads(pt.decode("utf-8"))
        except Exception as exc:
            raise ProtocolError(f"Invalid decrypted JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ProtocolError("Decrypted control payload must be a JSON object")

        self.rx_last[ch] = cnt
        return parsed

    def encrypt_audio(self, plaintext: bytes, counter_override: Optional[int] = None) -> bytes:
        ch = self.default_audio_tx
        if counter_override is None:
            self.tx_counters[ch] += 1
            cnt = self.tx_counters[ch]
        else:
            cnt = counter_override
        if cnt < 0 or cnt > 0xFFFFFFFF:
            raise ProtocolError(f"Audio 4-byte LE counter out of uint32 range: {cnt}")
        iv = make_gcm_nonce(ch, cnt)
        ct_tag = aes_256_gcm_encrypt(self.tx_key, iv, plaintext)
        return struct.pack("<I", cnt) + ct_tag

    def decrypt_audio(self, frame: bytes) -> Tuple[int, bytes]:
        if len(frame) < AUDIO_MIN_FRAME_BYTES:
            raise ProtocolError(f"Truncated audio frame: {len(frame)} < {AUDIO_MIN_FRAME_BYTES}")
        ch = self.default_audio_rx
        cnt = struct.unpack("<I", frame[:4])[0]
        last = self.rx_last[ch]
        window = self.rx_window[ch]

        if cnt <= last:
            diff = last - cnt
            if diff >= 64:
                raise ProtocolError(f"Audio Ch{ch} packet too old: diff={diff} >= 64 (cnt={cnt}, last={last})")
            if ((window >> diff) & 1) == 1:
                raise ProtocolError(f"Audio Ch{ch} duplicate replay: cnt={cnt}, last={last}")

        iv = make_gcm_nonce(ch, cnt)
        pt = aes_256_gcm_decrypt(self.rx_key, iv, frame[4:])

        # Update 64-bit sliding bitmask and high-water mark ONLY AFTER GCM verification succeeds.
        if cnt > last:
            if last < 0:
                new_window = 1
            else:
                shift = cnt - last
                if shift >= 64:
                    new_window = 1
                else:
                    new_window = ((window << shift) & 0xFFFFFFFFFFFFFFFF) | 1
            self.rx_window[ch] = new_window
            self.rx_last[ch] = cnt
        else:
            diff = last - cnt
            self.rx_window[ch] = window | (1 << diff)

        return cnt, pt


def compute_g0(mtu: int) -> int:
    """g0 = clamp(mtu - 3, 130, 512)."""
    return max(FRAG_MIN_G0, min(FRAG_MAX_G0, mtu - 3))


def fragment_json(json_str: str, g0: int, frag_id: Optional[str] = None) -> List[bytes]:
    """Fragment UTF-8 JSON string into BLE chunks <= g0 bytes without splitting UTF-8 codepoints."""
    if g0 < FRAG_MIN_G0 or g0 > FRAG_MAX_G0:
        raise ProtocolError(f"g0 {g0} outside clamped range [{FRAG_MIN_G0}, {FRAG_MAX_G0}]")
    raw = json_str.encode("utf-8")
    if len(raw) <= g0:
        return [raw]

    k = frag_id if frag_id is not None else secrets.token_hex(4)

    # Iteratively settle on total chunk count n so serialized envelope fits strictly within g0.
    est_n = 1
    while True:
        chunks: List[str] = []
        idx = 0
        total_chars = len(json_str)
        while idx < total_chars:
            lo = idx + 1
            hi = total_chars
            best = idx
            while lo <= hi:
                mid = (lo + hi) // 2
                cand = {
                    "t": "frag",
                    "k": k,
                    "i": len(chunks),
                    "n": max(est_n, len(chunks) + 1),
                    "d": json_str[idx:mid],
                }
                encoded_len = len(json.dumps(cand, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
                if encoded_len <= g0:
                    best = mid
                    lo = mid + 1
                else:
                    hi = mid - 1
            if best == idx:
                raise ProtocolError(f"Single character cannot fit into frag envelope with g0={g0}")
            chunks.append(json_str[idx:best])
            idx = best
        actual_n = len(chunks)
        if actual_n > FRAG_MAX_CHUNKS:
            raise ProtocolError(f"Fragment count {actual_n} exceeds maximum {FRAG_MAX_CHUNKS}")
        # Verify final serialized sizes with actual n
        out: List[bytes] = []
        oversized = False
        for i, d in enumerate(chunks):
            pkt = json.dumps(
                {"t": "frag", "k": k, "i": i, "n": actual_n, "d": d},
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            if len(pkt) > g0:
                oversized = True
                break
            out.append(pkt)
        if not oversized:
            return out
        est_n = max(actual_n, est_n * 10)


class FragmentReassembler:
    """Reference reassembler for {"t":"frag","k","i","n","d"} envelopes."""

    def __init__(self, max_pending: int = 16) -> None:
        self.max_pending = max_pending
        self._pending: OrderedDict[str, Tuple[int, Dict[int, str]]] = OrderedDict()

    @property
    def pending_keys(self) -> List[str]:
        return list(self._pending.keys())

    def clear(self) -> None:
        self._pending.clear()

    def feed(self, msg: dict) -> Optional[dict]:
        if not isinstance(msg, dict) or msg.get("t") != "frag":
            return None
        k = msg.get("k")
        i = msg.get("i")
        n = msg.get("n")
        d = msg.get("d")
        if not isinstance(k, str) or not k:
            return None
        if not isinstance(n, int) or isinstance(n, bool) or n < 1 or n > FRAG_MAX_CHUNKS:
            return None
        if not isinstance(i, int) or isinstance(i, bool) or i < 0 or i >= n:
            return None
        if not isinstance(d, str):
            return None

        if k in self._pending:
            expected_n, parts = self._pending[k]
            if expected_n != n:
                return None
            self._pending.move_to_end(k)
        else:
            if len(self._pending) >= self.max_pending:
                self._pending.popitem(last=False)
            parts = {}
            self._pending[k] = (n, parts)

        parts[i] = d
        if len(parts) < n:
            return None

        joined = "".join(parts[idx] for idx in range(n))
        del self._pending[k]
        try:
            obj = json.loads(joined)
        except Exception:
            return None
        return obj if isinstance(obj, dict) else None


def encode_audio_packet(seq: int, codec: int, frames: List[bytes]) -> bytes:
    """[seq(2B LE uint16) | codec(1B) | count(1B uint8) | N x (len(2B LE) | frameBytes)]."""
    if not (0 <= seq <= 0xFFFF):
        raise ProtocolError(f"seq {seq} out of uint16 range")
    if codec not in (AUDIO_CODEC_ULAW, AUDIO_CODEC_OPUS):
        raise ProtocolError(f"Unsupported codec byte {codec:#x}")
    if len(frames) > 255:
        raise ProtocolError("Frame count exceeds 255")
    parts = [struct.pack("<HBB", seq, codec, len(frames))]
    for f in frames:
        if len(f) > 0xFFFF:
            raise ProtocolError("Individual audio frame exceeds uint16 length")
        parts.append(struct.pack("<H", len(f)) + f)
    return b"".join(parts)


def decode_audio_packet(data: bytes) -> Tuple[int, int, List[bytes]]:
    """Decode audio plaintext packet cleanly without buffer over-reads."""
    if len(data) < 4:
        raise ProtocolError(f"Truncated audio packet header: {len(data)} < 4")
    seq, codec, count = struct.unpack("<HBB", data[:4])
    if codec not in (AUDIO_CODEC_ULAW, AUDIO_CODEC_OPUS):
        raise ProtocolError(f"Invalid audio codec byte {codec:#x}")
    pos = 4
    frames: List[bytes] = []
    for idx in range(count):
        if pos + 2 > len(data):
            raise ProtocolError(f"Truncated frame length at index {idx}")
        flen = struct.unpack("<H", data[pos:pos + 2])[0]
        pos += 2
        if pos + flen > len(data):
            raise ProtocolError(f"Frame {idx} length {flen} exceeds remaining bytes {len(data) - pos}")
        frames.append(data[pos:pos + flen])
        pos += flen
    return seq, codec, frames


def ulaw_encode_sample(sample: int) -> int:
    """ITU-T G.711 mu-law encode of signed 16-bit PCM sample (-32768..32767)."""
    if sample < -32768:
        sample = -32768
    elif sample > 32767:
        sample = 32767
    sign = 0x80 if sample < 0 else 0x00
    mag = -sample if sample < 0 else sample
    if mag > 32635:
        mag = 32635
    mag += 0x84
    exp = 7
    mask = 0x4000
    while exp > 0 and (mag & mask) == 0:
        exp -= 1
        mask >>= 1
    mant = (mag >> (exp + 3)) & 0x0F
    return (~(sign | (exp << 4) | mant)) & 0xFF


def ulaw_decode_sample(u_val: int) -> int:
    """ITU-T G.711 mu-law decode to signed 16-bit PCM."""
    u = (~u_val) & 0xFF
    sign = u & 0x80
    exp = (u >> 4) & 0x07
    mant = u & 0x0F
    t = ((mant << 3) + 0x84) << exp
    sample = t - 0x84
    return -sample if sign else sample


class PairingManagerModel:
    """Reference pairing & key-persistence state machine matching LinkKeyManager contract."""

    def __init__(self, static_priv: bytes, static_pub: bytes) -> None:
        self.static_priv = static_priv
        self.static_pub = static_pub
        self.iphone_pub: Optional[bytes] = None
        self.forgotten_pub: Optional[bytes] = None
        self.forgotten_ts_ms: int = 0
        self.qr_token: Optional[bytes] = None
        self.qr_opened_ms: int = 0

    def open_qr(self, now_ms: int, token: Optional[bytes] = None) -> str:
        self.qr_token = token if token is not None else secrets.token_bytes(16)
        self.qr_opened_ms = now_ms
        return build_qr_payload(self.static_pub, self.qr_token)

    def handle_pair(self, msg: dict, now_ms: int) -> Tuple[dict, bool]:
        if self.qr_token is None or (now_ms - self.qr_opened_ms) > QR_TTL_MS:
            return {"t": "pair_err", "err": "pairing window closed"}, False
        try:
            pub = b64url_decode(msg.get("pub", ""))
            validate_p256_pub_65b(pub)
        except (ValueError, ProtocolError):
            return {"t": "pair_err", "err": "bad code"}, False
        if not verify_pair_mac(self.qr_token, pub, self.static_pub, msg.get("mac", "")):
            return {"t": "pair_err", "err": "bad code"}, False

        replaced = self.iphone_pub is not None and not constant_time_equal(self.iphone_pub, pub)
        self.iphone_pub = pub
        self.forgotten_pub = None
        self.forgotten_ts_ms = 0
        self.qr_token = None
        return {"t": "pair_ok"}, replaced

    def forget(self, now_ms: int) -> None:
        if self.iphone_pub is not None:
            self.forgotten_pub = self.iphone_pub
            self.forgotten_ts_ms = now_ms
            self.iphone_pub = None

    def get_forgotten(self, now_ms: int) -> Optional[bytes]:
        if self.forgotten_pub is None:
            return None
        if (now_ms - self.forgotten_ts_ms) > FORGOTTEN_MAX_AGE_MS:
            self.forgotten_pub = None
            self.forgotten_ts_ms = 0
            return None
        return self.forgotten_pub

    def handle_hello(
        self,
        msg: dict,
        now_ms: int,
        eph_priv: bytes,
        eph_pub: bytes,
        nc_android: bytes,
    ) -> Tuple[dict, Optional[BridgeSession], bool]:
        peer_pub = self.iphone_pub
        is_forgotten = False
        if peer_pub is None:
            peer_pub = self.get_forgotten(now_ms)
            if peer_pub is None:
                return {"t": "hello_err", "err": "bridge not paired"}, None, False
            is_forgotten = True
        try:
            iphone_eph = b64url_decode(msg.get("e", ""))
            validate_p256_pub_65b(iphone_eph)
            nc_iphone = b64url_decode(msg.get("nc", ""))
            if len(nc_iphone) != 16:
                raise ProtocolError("nc must be 16 bytes")
        except (ValueError, ProtocolError):
            return {"t": "hello_err", "err": "bad hello"}, None, False

        keys = derive_bridge_v1_keys(
            local_static_priv32=self.static_priv,
            peer_static_pub65=peer_pub,
            local_eph_priv32=eph_priv,
            peer_eph_pub65=iphone_eph,
            nc_iphone16=nc_iphone,
            nc_android16=nc_android,
            iphone_eph_pub65=iphone_eph,
            android_eph_pub65=eph_pub,
        )
        reply = {
            "t": "hello_ok",
            "e": b64url_encode(eph_pub),
            "nc": b64url_encode(nc_android),
            "mac": b64url_encode(keys["hello_ok_mac"]),
        }
        sess = BridgeSession("android", keys["iphone_to_android_key"], keys["android_to_iphone_key"])
        return reply, sess, is_forgotten


class SmsQueueModel:
    """Reference offline SMS queue (pending-sms.json, max 6 inflight, sms_out max 100)."""

    def __init__(self) -> None:
        self.pending: List[dict] = []
        self.inflight: List[str] = []
        self.sms_out: OrderedDict[str, dict] = OrderedDict()

    def load_json(self, raw: str) -> None:
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                self.pending = [item for item in data if isinstance(item, dict) and "id" in item]
            else:
                self.pending = []
        except Exception:
            self.pending = []

    def dump_json(self) -> str:
        return json.dumps(self.pending, separators=(",", ":"), ensure_ascii=False)

    def enqueue_incoming(self, sms_obj: dict) -> None:
        if not any(x.get("id") == sms_obj.get("id") for x in self.pending):
            self.pending.append(sms_obj)

    def drain_inflight(self) -> List[dict]:
        dispatched: List[dict] = []
        for item in self.pending:
            if len(self.inflight) >= MAX_INFLIGHT_SMS:
                break
            sid = item["id"]
            if sid not in self.inflight:
                self.inflight.append(sid)
                dispatched.append(item)
        return dispatched

    def ack(self, sms_id: str) -> bool:
        before = len(self.pending)
        self.pending = [x for x in self.pending if x.get("id") != sms_id]
        if sms_id in self.inflight:
            self.inflight.remove(sms_id)
        return len(self.pending) < before

    def clear_all(self) -> None:
        self.pending.clear()
        self.inflight.clear()

    def record_outbound_send(self, sms_id: str) -> Optional[dict]:
        existing = self.sms_out.get(sms_id)
        if existing is not None:
            if existing["state"] == "sending":
                return None  # Ignore duplicate while in flight
            if existing["state"] == "ok":
                return {"t": "sms_status", "id": sms_id, "ok": True}
            # Prior failure -> allow retry
        self.sms_out[sms_id] = {"state": "sending"}
        while len(self.sms_out) > MAX_SMS_OUT_CACHE:
            for k in list(self.sms_out.keys()):
                if self.sms_out[k]["state"] != "sending":
                    del self.sms_out[k]
                    break
            else:
                self.sms_out.popitem(last=False)
        return {"t": "accepted", "id": sms_id}

    def finalize_outbound(self, sms_id: str, ok: bool, err: str = "") -> dict:
        self.sms_out[sms_id] = {"state": "ok" if ok else "err", "err": err}
        while len(self.sms_out) > MAX_SMS_OUT_CACHE:
            for k in list(self.sms_out.keys()):
                if self.sms_out[k]["state"] != "sending":
                    del self.sms_out[k]
                    break
            else:
                self.sms_out.popitem(last=False)
        res: Dict[str, Any] = {"t": "sms_status", "id": sms_id, "ok": ok}
        if not ok:
            res["err"] = err
        return res


class CallStateModel:
    """Reference Call Signaling state machine (dial emergency block, ring/answer/dtmf/hangup)."""

    EMERGENCY_NUMBERS = frozenset({"911", "112", "999", "000", "110", "119"})

    def __init__(self) -> None:
        self.state = "IDLE"  # IDLE | RINGING | ACTIVE
        self.active_id: Optional[str] = None
        self.answered_ids: set[str] = set()

    def incoming_ring(self, call_id: str, num: str, name: str = "") -> dict:
        self.state = "RINGING"
        self.active_id = call_id
        ev: Dict[str, Any] = {"t": "ring", "id": call_id, "num": num}
        if name:
            ev["name"] = name
        return ev

    def handle_dial(self, msg: dict, is_emergency_fn=None) -> Tuple[bool, dict]:
        call_id = str(msg.get("id", ""))
        to = str(msg.get("to", "")).strip()
        if not to:
            return False, {"t": "call_failed", "id": call_id, "err": "blank number"}
        is_em = is_emergency_fn(to) if is_emergency_fn else (to in self.EMERGENCY_NUMBERS)
        if is_em:
            return False, {"t": "call_failed", "id": call_id, "err": "emergency number blocked"}
        if self.state != "IDLE":
            return False, {"t": "call_failed", "id": call_id, "err": "call already active"}
        self.state = "ACTIVE"
        self.active_id = call_id
        return True, {"t": "connected", "id": call_id}

    def handle_answer(self, msg: dict) -> Optional[dict]:
        call_id = msg.get("id")
        if self.state != "RINGING" or call_id != self.active_id or call_id in self.answered_ids:
            return None
        self.answered_ids.add(call_id)
        self.state = "ACTIVE"
        return {"t": "connected", "id": call_id}

    def handle_dtmf(self, msg: dict) -> Optional[str]:
        if self.state != "ACTIVE":
            return None
        d = msg.get("d")
        if not isinstance(d, str) or len(d) != 1 or d not in "0123456789*#ABCD":
            return None
        return d

    def handle_hangup(self, msg: dict, why: str = "local") -> Optional[dict]:
        call_id = msg.get("id")
        if self.state == "IDLE" or call_id != self.active_id:
            return None
        self.state = "IDLE"
        self.active_id = None
        return {"t": "end", "id": call_id, "why": why}