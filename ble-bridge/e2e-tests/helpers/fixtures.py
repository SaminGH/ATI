"""Deterministic golden cryptographic and protocol fixtures for --self-test ONLY.

NEVER use these fixtures to mask or bypass missing workspace deliverables in Tiers 1-4.
"""

from __future__ import annotations

# Deterministic NIST P-256 scalars (1*G, 2*G, 3*G, 4*G) with FIPS 186-4 coordinates
ANDROID_STATIC_PRIV = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000001")
ANDROID_STATIC_PUB = bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)

IPHONE_STATIC_PRIV = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000002")
IPHONE_STATIC_PUB = bytes.fromhex(
    "047cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
    "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1"
)

ANDROID_EPH_PRIV = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
ANDROID_EPH_PUB = bytes.fromhex(
    "045ecbe4d1a6330a44c8f7ef951d4bf165e6c6b721efada985fb41661bc6e7fd6c"
    "8734640c4998ff7e374b06ce1a64a2ecd82ab036384fb83d9a79b127a27d5032"
)

IPHONE_EPH_PRIV = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000004")
IPHONE_EPH_PUB = bytes.fromhex(
    "04e2534a3532d08fbba02dde659ee62bd0031fe2db785596ef509302446b030852"
    "e0f1575a4c633cc719dfee5fda862d764efc96c3f30ee0055c42c23f184ed8c6"
)

QR_TOKEN = bytes.fromhex("00112233445566778899aabbccddeeff")
NC_IPHONE = bytes.fromhex("101112131415161718191a1b1c1d1e1f")
NC_ANDROID = bytes.fromhex("202122232425262728292a2b2c2d2e2f")
ADV_RAND = bytes.fromhex("cafe")

EXPECTED_SHARED_64B = bytes.fromhex(
    "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978"
    "741dd5bda817d95e4626537320e5d55179983028b2f82c99d500c5ee8624e3c4"
)
EXPECTED_IPHONE_TO_ANDROID_KEY = bytes.fromhex("8c7295104ac64f11cc5db6774f70afaefa8c828d1cb3b6e1e97060ef279671e9")
EXPECTED_ANDROID_TO_IPHONE_KEY = bytes.fromhex("6851bd21492548d5c419eb556691e26fb3752ed20ee99835b07651be568b7ea5")
EXPECTED_MAC_KEY = bytes.fromhex("fea86318c3bbe675875a6496cbfc3af117909c01d00741259d70faf68d409cf9")
EXPECTED_HELLO_OK_MAC = bytes.fromhex("feb26bc8b9cfa1d10901355779434741a429ef8895e9da7432c475838b49dcd3")
EXPECTED_PAIR_MAC = bytes.fromhex("eb750bb22a9a4ba2e25e242475a1263aa7425c18d8593d2bbb08e20ce9368b96")
EXPECTED_ADV_KEY = bytes.fromhex("64fe6920ccb7e819baeb59f66860525377f5b7211080f08480b091b143df0495")
EXPECTED_ADV_DATA = bytes.fromhex("cafe35579ccd")

# Invalid EC points for negative testing
INVALID_EC_POINT_OFF_CURVE = b"\x04" + (b"\x01" * 64)
INVALID_EC_POINT_INFINITY = b"\x04" + (b"\x00" * 64)
INVALID_EC_POINT_SHORT = b"\x04" + (b"\x11" * 32)

# Sample payloads
SAMPLE_CH1_PING = {"t": "ping"}
SAMPLE_CH2_SMS = {
    "t": "sms",
    "id": "sms-golden-001",
    "from": "+15551234567",
    "body": "سلام دنیا 🌍 test message",
    "ts": 1732570000000,
    "sim": 0,
    "name": "Alice",
}
SAMPLE_CH5_CONTACTS = {
    "t": "contacts",
    "v": "v1",
    "items": [
        {"n": f"Contact {i}", "p": f"+1555000{i:04d}"}
        for i in range(15)
    ],
}
SAMPLE_AUDIO_FRAMES = [bytes([i & 0xFF] * 160) for i in range(2)]
SAMPLE_SMS_QUEUE = [
    {"t": "sms", "id": f"q-{i}", "from": "+15550001111", "body": f"Queued {i}", "ts": 1732570000000 + i, "sim": i % 2}
    for i in range(8)
]
ADB_AES128_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
ADB_AES128_IV = bytes.fromhex("000000000000000000000001")
ADB_PEER_INFO = b"\x00" + (b"RSA_PUB_TEST" + b"\x00" * 8179)  # 8192B PeerInfo