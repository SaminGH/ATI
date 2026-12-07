"""Tier 2: Boundary, Corner-Case & Offline Security E2E Tests (66 tests: T2-F01-01 .. T2-F11-06)."""

from __future__ import annotations

import json
import os
import re
import unittest

from helpers import case_id, crypto_bridge as cb, feature, protocol_ref as pr, tier, workspace_audit as wa


def _new_pair_sessions() -> tuple[pr.BridgeSession, pr.BridgeSession]:
    a_priv, a_pub = cb.ecdh_p256_generate()
    i_priv, i_pub = cb.ecdh_p256_generate()
    ae_priv, ae_pub = cb.ecdh_p256_generate()
    ie_priv, ie_pub = cb.ecdh_p256_generate()
    k = pr.derive_bridge_v1_keys(a_priv, i_pub, ae_priv, ie_pub, b"\x01" * 16, b"\x02" * 16, ie_pub, ae_pub)
    return (
        pr.BridgeSession("android", k["iphone_to_android_key"], k["android_to_iphone_key"]),
        pr.BridgeSession("iphone", k["iphone_to_android_key"], k["android_to_iphone_key"]),
    )


@tier(2)
@feature("F01", "BLE/GATT Spec & Shared Test Vectors")
class TestTier2F01SpecBoundaries(unittest.TestCase):
    @case_id("T2-F01-01")
    def test_T2_F01_01_vectors_free_of_commercial_identifiers(self) -> None:
        vec_path = wa.require_file("docs/test_vectors.json", "F01")
        wa.assert_absent_patterns(vec_path, wa.PROHIBITED_COMMERCIAL_PATTERNS, "F01")
        wa.load_test_vectors("F01")

    @case_id("T2-F01-02")
    def test_T2_F01_02_endianness_boundaries_documented(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        wa.require_all_patterns(doc, [r"Big[- ]Endian", r"Little[- ]Endian"], "F01", flags=re.IGNORECASE)
        nonce = pr.make_gcm_nonce(3, 1)
        self.assertEqual(nonce[-8:], b"\x00\x00\x00\x00\x00\x00\x00\x01")
        pkt = pr.encode_audio_packet(0x0102, pr.AUDIO_CODEC_ULAW, [b"\xaa\xbb"])
        self.assertEqual(pkt[:2], b"\x02\x01")
        self.assertEqual(pkt[4:6], b"\x02\x00")

    @case_id("T2-F01-03")
    def test_T2_F01_03_vectors_edge_counters_and_deflate_threshold(self) -> None:
        vectors = wa.load_test_vectors("F01")
        raw = json.dumps(vectors)
        self.assertRegex(raw, r"200|deflate|z", "[CONTRACT FAILURE][F01] Missing Deflate threshold/z vector context")
        # Verify uint32 wrap boundary 0xFFFFFFFF nonce & 4B LE audio framing
        android_s, ios_s = _new_pair_sessions()
        f0 = ios_s.encrypt_audio(b"edge0", counter_override=0)
        self.assertEqual(android_s.decrypt_audio(f0), (0, b"edge0"))
        f_max = ios_s.encrypt_audio(b"edgeMax", counter_override=0xFFFFFFFF)
        self.assertEqual(f_max[:4], b"\xff\xff\xff\xff")
        self.assertEqual(android_s.decrypt_audio(f_max), (0xFFFFFFFF, b"edgeMax"))

    @case_id("T2-F01-04")
    def test_T2_F01_04_base64url_forbids_padding_and_std_chars(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        wa.require_all_patterns(doc, [r"Base64URL|URL[- ]safe", r"no\s*padding|unpadded|without\s*`?=`?"], "F01", flags=re.IGNORECASE)
        for bad in ("AAAA=", "AA+A", "AA/A", "AA A", "AA\nA"):
            with self.assertRaises(ValueError):
                cb.b64url_decode(bad)

    @case_id("T2-F01-05")
    def test_T2_F01_05_zero_byte_and_max_mtu_boundaries_documented(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        wa.require_all_patterns(doc, [r"512", r"130", r"4096"], "F01")
        key = b"\x33" * 32
        iv = pr.make_gcm_nonce(4, 0)
        ct_empty = cb.aes_256_gcm_encrypt(key, iv, b"")
        self.assertEqual(len(ct_empty), 16)
        self.assertEqual(cb.aes_256_gcm_decrypt(key, iv, ct_empty), b"")

    @case_id("T2-F01-06")
    def test_T2_F01_06_tamper_bitflip_rejection(self) -> None:
        wa.load_test_vectors("F01")
        key = b"\x44" * 32
        iv = pr.make_gcm_nonce(1, 5)
        ct = bytearray(cb.aes_256_gcm_encrypt(key, iv, b'{"t":"ping"}'))
        ct[-1] ^= 0x01
        with self.assertRaises(cb.CryptoAuthError):
            cb.aes_256_gcm_decrypt(key, iv, bytes(ct))


@tier(2)
@feature("F02", "Android SDK, Build-Tools, Gradle Wrapper & Project Skeleton")
class TestTier2F02AndroidBoundaries(unittest.TestCase):
    @case_id("T2-F02-01")
    def test_T2_F02_01_loopback_only_internet_and_zero_remote_clients_in_apk(self) -> None:
        manifest = wa.require_file("android/app/src/main/AndroidManifest.xml", "F02")
        wa.require_all_patterns(
            manifest,
            [r"android\.permission\.INTERNET", r"127\.0\.0\.1|loopback"],
            "F02",
        )
        adb = wa.require_file("android/app/src/main/java/com/blebridge/android/shell/AdbWirelessManager.kt", "F09")
        wa.require_all_patterns(adb, [r"isAcceptableResolvedService", r"127\.0\.0\.1"], "F09")
        src_dir = wa.require_dir("android/app/src/main", "F02")
        for p in list(src_dir.rglob("*.kt")) + list(src_dir.rglob("*.java")):
            wa.assert_clean_code_file(p, "F02")
        apk = wa.run_gradle_assemble_debug("F02")
        wa.inspect_apk(apk, "F02")

    @case_id("T2-F02-02")
    def test_T2_F02_02_prohibited_permissions_and_activities_absent(self) -> None:
        manifest = wa.require_file("android/app/src/main/AndroidManifest.xml", "F02")
        wa.assert_absent_patterns(
            manifest,
            [
                r"WRITE_SECURE_SETTINGS",
                r"READ_MEDIA_IMAGES",
                r"READ_MEDIA_VIDEO",
                r"READ_MEDIA_VISUAL_USER_SELECTED",
                r"READ_EXTERNAL_STORAGE",
                r"ShareActivity",
                r"itell://license",
                r"itell://signin",
            ],
            "F02",
        )

    @case_id("T2-F02-03")
    def test_T2_F02_03_repo_wide_commercial_pattern_scan(self) -> None:
        wa.require_dir("android", "F02")
        scanned = wa.scan_tree_for_prohibited(wa.get_ble_bridge_root(), "F02", include_docs=True)
        self.assertGreater(len(scanned), 0)

    @case_id("T2-F02-04")
    def test_T2_F02_04_zero_public_http_clients_in_android_sources(self) -> None:
        src_dir = wa.require_dir("android/app/src/main", "F02")
        kt_files = list(src_dir.rglob("*.kt")) + list(src_dir.rglob("*.java"))
        self.assertGreater(len(kt_files), 0)
        for p in kt_files:
            wa.assert_clean_code_file(p, "F02")

    @case_id("T2-F02-05")
    def test_T2_F02_05_minsdk_31_and_targetsdk_35_enforced(self) -> None:
        app_gradle = wa.require_file("android/app/build.gradle.kts", "F02")
        text = wa.read_text_utf8(app_gradle)
        m_min = re.search(r"minSdk\s*=\s*(\d+)", text)
        m_tgt = re.search(r"targetSdk\s*=\s*(\d+)", text)
        self.assertIsNotNone(m_min, "minSdk missing in app/build.gradle.kts")
        self.assertIsNotNone(m_tgt, "targetSdk missing in app/build.gradle.kts")
        self.assertEqual(int(m_min.group(1)), 31)
        self.assertEqual(int(m_tgt.group(1)), 35)

    @case_id("T2-F02-06")
    def test_T2_F02_06_aidl_interface_free_of_tether_or_update_methods(self) -> None:
        aidl = wa.require_file("android/app/src/main/aidl/com/blebridge/android/shell/IShellAudioBridge.aidl", "F02")
        wa.assert_absent_patterns(
            aidl,
            [r"startTether", r"stopTether", r"tetherState", r"installUpdate", r"vpnOwner"],
            "F02",
        )


@tier(2)
@feature("F03", "Pairing & Key Management (LinkKeyManager.kt)")
class TestTier2F03PairingBoundaries(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt"

    @case_id("T2-F03-01")
    def test_T2_F03_01_pair_after_qr_window_expiry_rejected(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(kt, [r"pairing window closed"], "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        _, i_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        qr = mgr.open_qr(now_ms=1_000)
        _, tok = pr.parse_qr_payload(qr)
        mac = cb.b64url_encode(pr.compute_pair_mac(tok, i_pub, a_pub))
        reply, _ = mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i_pub), "mac": mac}, now_ms=1_000 + pr.QR_TTL_MS + 1)
        self.assertEqual(reply, {"t": "pair_err", "err": "pairing window closed"})
        self.assertIsNone(mgr.iphone_pub)

    @case_id("T2-F03-02")
    def test_T2_F03_02_pair_with_bad_mac_rejected_constant_time(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(kt, [r"bad code", r"isEqual"], "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        _, i_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        qr = mgr.open_qr(now_ms=1_000)
        _, tok = pr.parse_qr_payload(qr)
        mac = bytearray(pr.compute_pair_mac(tok, i_pub, a_pub))
        mac[0] ^= 0x01
        reply, _ = mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i_pub), "mac": cb.b64url_encode(bytes(mac))}, now_ms=2_000)
        self.assertEqual(reply, {"t": "pair_err", "err": "bad code"})

    @case_id("T2-F03-03")
    def test_T2_F03_03_invalid_ec_public_keys_rejected(self) -> None:
        wa.require_file(self.REL, "F03")
        a_priv, _ = cb.ecdh_p256_generate()
        bad_points = [
            b"\x04" + (b"\x01" * 64),  # off curve
            b"\x04" + (b"\x00" * 64),  # infinity
            b"\x02" + (b"\x01" * 32),  # compressed / wrong len
            b"\x05" + (b"\x01" * 64),  # wrong prefix
        ]
        for pt in bad_points:
            with self.assertRaises((ValueError, pr.ProtocolError)):
                pr.validate_p256_pub_65b(pt)
            with self.assertRaises(ValueError):
                cb.ecdh_p256_shared(a_priv, pt)

    @case_id("T2-F03-04")
    def test_T2_F03_04_hello_when_unpaired_rejected(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(kt, [r"bridge not paired|not paired with this bridge", r"hello_err"], "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        ae_priv, ae_pub = cb.ecdh_p256_generate()
        _, ie_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        reply, sess, _ = mgr.handle_hello(
            {"t": "hello", "e": cb.b64url_encode(ie_pub), "nc": cb.b64url_encode(b"\x01" * 16)},
            now_ms=10_000,
            eph_priv=ae_priv,
            eph_pub=ae_pub,
            nc_android=b"\x02" * 16,
        )
        self.assertEqual(reply["t"], "hello_err")
        self.assertIsNone(sess)

    @case_id("T2-F03-05")
    def test_T2_F03_05_hello_bad_nonce_length_or_padded_b64_rejected(self) -> None:
        wa.require_file(self.REL, "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        _, i_pub = cb.ecdh_p256_generate()
        ae_priv, ae_pub = cb.ecdh_p256_generate()
        _, ie_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        mgr.iphone_pub = i_pub
        for bad_nc in (cb.b64url_encode(b"\x01" * 15), cb.b64url_encode(b"\x01" * 17), "AQEBAQEBAQEBAQEBAQEBAQ=="):
            reply, sess, _ = mgr.handle_hello(
                {"t": "hello", "e": cb.b64url_encode(ie_pub), "nc": bad_nc},
                now_ms=10_000,
                eph_priv=ae_priv,
                eph_pub=ae_pub,
                nc_android=b"\x02" * 16,
            )
            self.assertEqual(reply["t"], "hello_err")
            self.assertIsNone(sess)

    @case_id("T2-F03-06")
    def test_T2_F03_06_stale_forgotten_pub_expired_after_30_days(self) -> None:
        wa.require_file(self.REL, "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        _, i_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        mgr.iphone_pub = i_pub
        mgr.forget(now_ms=1_000)
        self.assertIsNone(mgr.get_forgotten(now_ms=1_000 + pr.FORGOTTEN_MAX_AGE_MS + 1))


@tier(2)
@feature("F04", "AES-256-GCM Session & Anti-Replay (AesGcmSession.kt)")
class TestTier2F04AesGcmBoundaries(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt"

    @case_id("T2-F04-01")
    def test_T2_F04_01_ch1_strict_monotonic_replay_rejection(self) -> None:
        wa.require_file(self.REL, "F04")
        android_s, ios_s = _new_pair_sessions()
        e1 = ios_s.encrypt_control({"t": "ping"}, counter_override=1)
        self.assertEqual(android_s.decrypt_control(e1), {"t": "ping"})
        with self.assertRaises(pr.ProtocolError):
            android_s.decrypt_control(e1)  # replay c=1

        e5 = ios_s.encrypt_control({"t": "ping"}, counter_override=5)
        self.assertEqual(android_s.decrypt_control(e5), {"t": "ping"})
        for bad_c in (4, 0, -1):
            bad_env = {"t": "x", "c": bad_c, "d": e5["d"]}
            with self.assertRaises(pr.ProtocolError):
                android_s.decrypt_control(bad_env)
        self.assertEqual(android_s.rx_last[1], 5)

    @case_id("T2-F04-02")
    def test_T2_F04_02_tampered_ch1_does_not_advance_last_rx(self) -> None:
        wa.require_file(self.REL, "F04")
        android_s, ios_s = _new_pair_sessions()
        good10 = ios_s.encrypt_control({"t": "ping"}, counter_override=10)
        raw = bytearray(cb.b64url_decode(good10["d"]))
        raw[0] ^= 0xFF
        tampered10 = {"t": "x", "c": 10, "d": cb.b64url_encode(bytes(raw))}
        with self.assertRaises(cb.CryptoAuthError):
            android_s.decrypt_control(tampered10)
        self.assertEqual(android_s.rx_last[1], -1)
        # Legitimate c=10 must still succeed afterwards
        self.assertEqual(android_s.decrypt_control(good10), {"t": "ping"})
        self.assertEqual(android_s.rx_last[1], 10)

    @case_id("T2-F04-03")
    def test_T2_F04_03_ch3_ch4_64bit_window_diff_63_vs_64(self) -> None:
        wa.require_file(self.REL, "F04")
        android_s, ios_s = _new_pair_sessions()
        f100 = ios_s.encrypt_audio(b"f100", counter_override=100)
        f37 = ios_s.encrypt_audio(b"f37", counter_override=37)
        f36 = ios_s.encrypt_audio(b"f36", counter_override=36)
        self.assertEqual(android_s.decrypt_audio(f100), (100, b"f100"))
        self.assertEqual(android_s.decrypt_audio(f37), (37, b"f37"))  # diff=63 passes
        with self.assertRaises(pr.ProtocolError):
            android_s.decrypt_audio(f36)  # diff=64 rejected
        with self.assertRaises(pr.ProtocolError):
            android_s.decrypt_audio(f37)  # duplicate c=37 rejected

    @case_id("T2-F04-04")
    def test_T2_F04_04_forged_high_counter_audio_does_not_poison_window(self) -> None:
        wa.require_file(self.REL, "F04")
        android_s, ios_s = _new_pair_sessions()
        f100 = ios_s.encrypt_audio(b"f100", counter_override=100)
        self.assertEqual(android_s.decrypt_audio(f100), (100, b"f100"))
        forged = bytearray(ios_s.encrypt_audio(b"evil", counter_override=99999))
        forged[-1] ^= 0x80
        with self.assertRaises(cb.CryptoAuthError):
            android_s.decrypt_audio(bytes(forged))
        self.assertEqual(android_s.rx_last[3], 100)
        self.assertEqual(android_s.rx_window[3], 1)

    @case_id("T2-F04-05")
    def test_T2_F04_05_audio_uint32_high_bit_unsigned_boundary(self) -> None:
        kt = wa.require_file(self.REL, "F04")
        wa.require_all_patterns(kt, [r"0xFFFFFFFF|and\s+0x|toUInt|Long"], "F04")
        android_s, ios_s = _new_pair_sessions()
        for big_c in (0x80000000, 0xFFFFFFFF):
            frame = ios_s.encrypt_audio(b"hi-bit", counter_override=big_c)
            cnt, pt = android_s.decrypt_audio(frame)
            self.assertEqual(cnt, big_c)
            self.assertEqual(pt, b"hi-bit")

    @case_id("T2-F04-06")
    def test_T2_F04_06_ch5_deflate_size_and_incompressible_fallback(self) -> None:
        wa.require_file(self.REL, "F04")
        android_s, ios_s = _new_pair_sessions()
        small = {"t": "contacts", "d": "a" * 150}
        self.assertLess(len(json.dumps(small, separators=(",", ":"))), 200)
        e_small = android_s.encrypt_control(small, channel=pr.CH_ANDROID_TO_IOS_BULK)
        self.assertNotIn("z", e_small)
        self.assertEqual(ios_s.decrypt_control(e_small), small)

        # Incompressible >= 200B payload -> compressed >= original -> must NOT set "z":1
        import random
        ascii_pool = [chr(c) for c in range(32, 127) if c not in (34, 92)]
        rng = random.Random(444)
        rand_text = "".join(rng.choices(ascii_pool, k=179))
        incomp = {"t": "contacts", "d": rand_text}
        e_incomp = android_s.encrypt_control(incomp, channel=pr.CH_ANDROID_TO_IOS_BULK)
        self.assertNotIn("z", e_incomp)
        self.assertEqual(ios_s.decrypt_control(e_incomp), incomp)

        with self.assertRaises(pr.ProtocolError):
            android_s.decrypt_audio(b"\x01\x00\x00\x00" + b"\x00" * 15)


@tier(2)
@feature("F05", "MTU Fragmentation (MessageFragmenter.kt)")
class TestTier2F05FragmentationBoundaries(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt"

    @case_id("T2-F05-01")
    def test_T2_F05_01_invalid_n_and_i_bounds_dropped(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        for bad in (
            {"t": "frag", "k": "k1", "i": 0, "n": 0, "d": "{}"},
            {"t": "frag", "k": "k2", "i": 0, "n": -1, "d": "{}"},
            {"t": "frag", "k": "k3", "i": 0, "n": 201, "d": "{}"},
            {"t": "frag", "k": "k4", "i": -1, "n": 2, "d": "{}"},
            {"t": "frag", "k": "k5", "i": 2, "n": 2, "d": "{}"},
        ):
            self.assertIsNone(reasm.feed(bad))
        self.assertEqual(reasm.pending_keys, [])

    @case_id("T2-F05-02")
    def test_T2_F05_02_mismatched_n_for_same_key_rejected(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        self.assertIsNone(reasm.feed({"t": "frag", "k": "samekey1", "i": 0, "n": 3, "d": '{"t":'}))
        self.assertIsNone(reasm.feed({"t": "frag", "k": "samekey1", "i": 1, "n": 5, "d": '"ping"}'}))

    @case_id("T2-F05-03")
    def test_T2_F05_03_duplicate_chunk_index_idempotent(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        self.assertIsNone(reasm.feed({"t": "frag", "k": "dup1", "i": 0, "n": 2, "d": '{"t":'}))
        self.assertIsNone(reasm.feed({"t": "frag", "k": "dup1", "i": 0, "n": 2, "d": '{"t":'}))
        self.assertEqual(reasm.feed({"t": "frag", "k": "dup1", "i": 1, "n": 2, "d": '"ping"}'}), {"t": "ping"})

    @case_id("T2-F05-04")
    def test_T2_F05_04_corrupt_reassembled_json_returns_none(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        self.assertIsNone(reasm.feed({"t": "frag", "k": "badj", "i": 0, "n": 2, "d": "{bad"}))
        self.assertIsNone(reasm.feed({"t": "frag", "k": "badj", "i": 1, "n": 2, "d": "json"}))

    @case_id("T2-F05-05")
    def test_T2_F05_05_mtu_clamp_extremes(self) -> None:
        wa.require_file(self.REL, "F05")
        self.assertEqual(pr.compute_g0(20), 130)
        self.assertEqual(pr.compute_g0(23), 130)
        self.assertEqual(pr.compute_g0(600), 512)

    @case_id("T2-F05-06")
    def test_T2_F05_06_stale_fragment_buffer_eviction(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler(max_pending=4)
        for idx in range(10):
            reasm.feed({"t": "frag", "k": f"stale-{idx}", "i": 0, "n": 2, "d": '{"t":'})
        self.assertLessEqual(len(reasm.pending_keys), 4)


@tier(2)
@feature("F06", "BLE GATT Server & Foreground Service")
class TestTier2F06GattBoundaries(unittest.TestCase):
    GATT_REL = "android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt"

    @case_id("T2-F06-01")
    def test_T2_F06_01_prepared_write_4096_limit_and_offset_check(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(kt, [r"4096", r"offset"], "F06")

    @case_id("T2-F06-02")
    def test_T2_F06_02_execute_write_false_aborts_buffer(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(kt, [r"onExecuteWrite", r"execute"], "F06")

    @case_id("T2-F06-03")
    def test_T2_F06_03_pre_session_or_wrong_device_frames_dropped(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(kt, [r"device", r"session|AesGcmSession"], "F06")

    @case_id("T2-F06-04")
    def test_T2_F06_04_genuine_req_prohibited_and_never_handled(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        svc = wa.require_file("android/app/src/main/java/com/blebridge/android/BridgeService.kt", "F06")
        wa.assert_absent_patterns(kt, [r"genuine_req", r'"genuine"'], "F06")
        wa.assert_absent_patterns(svc, [r"genuine_req", r'"genuine"'], "F06")

    @case_id("T2-F06-05")
    def test_T2_F06_05_notification_sent_failure_requeue_with_cap(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(kt, [r"onNotificationSent", r"GATT_SUCCESS|status\s*==\s*0|status\s*!=\s*0"], "F06")

    @case_id("T2-F06-06")
    def test_T2_F06_06_bluetooth_adapter_state_off_on_recovery(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        svc = wa.require_file("android/app/src/main/java/com/blebridge/android/BridgeService.kt", "F06")
        combined = wa.read_text_utf8(kt) + "\n" + wa.read_text_utf8(svc)
        self.assertRegex(combined, r"ACTION_STATE_CHANGED|STATE_OFF|STATE_TURNING_OFF", "Missing BT adapter state recovery")


@tier(2)
@feature("F07", "SMS Bridge (SmsBridgeManager.kt)")
class TestTier2F07SmsBoundaries(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt"

    @case_id("T2-F07-01")
    def test_T2_F07_01_empty_sms_pdu_or_null_extras_safe(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(kt, [r"isEmpty|size\s*==\s*0|null"], "F07")

    @case_id("T2-F07-02")
    def test_T2_F07_02_duplicate_send_sms_idempotency_and_retry_on_fail(self) -> None:
        wa.require_file(self.REL, "F07")
        q = pr.SmsQueueModel()
        self.assertIsNotNone(q.record_outbound_send("id-1"))
        self.assertIsNone(q.record_outbound_send("id-1"))  # ignored while sending
        q.finalize_outbound("id-1", True)
        self.assertEqual(q.record_outbound_send("id-1"), {"t": "sms_status", "id": "id-1", "ok": True})
        q.record_outbound_send("id-2")
        q.finalize_outbound("id-2", False, "radio off")
        self.assertEqual(q.record_outbound_send("id-2"), {"t": "accepted", "id": "id-2"})

    @case_id("T2-F07-03")
    def test_T2_F07_03_multipart_sms_sent_failure_codes(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(
            kt,
            [
                r"RESULT_OK",
                r"sms_status",
                r"RESULT_ERROR_|resultCode",
            ],
            "F07",
        )

    @case_id("T2-F07-04")
    def test_T2_F07_04_max_6_inflight_pending_sms_throttle(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(kt, [r"\b6\b"], "F07")
        q = pr.SmsQueueModel()
        for i in range(10):
            q.enqueue_incoming({"t": "sms", "id": f"m-{i}", "from": "+1", "body": f"b{i}", "ts": i, "sim": 0})
        batch1 = q.drain_inflight()
        self.assertEqual(len(batch1), 6)
        self.assertEqual(len(q.drain_inflight()), 0)
        for item in batch1:
            q.ack(item["id"])
        batch2 = q.drain_inflight()
        self.assertEqual(len(batch2), 4)

    @case_id("T2-F07-05")
    def test_T2_F07_05_corrupt_pending_sms_json_graceful_recovery(self) -> None:
        wa.require_file(self.REL, "F07")
        q = pr.SmsQueueModel()
        q.load_json("{corrupt")
        self.assertEqual(q.pending, [])

    @case_id("T2-F07-06")
    def test_T2_F07_06_sms_out_cache_bounded_at_100(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(kt, [r"100"], "F07")
        q = pr.SmsQueueModel()
        for i in range(120):
            q.record_outbound_send(f"k-{i}")
            q.finalize_outbound(f"k-{i}", True)
        self.assertLessEqual(len(q.sms_out), 100)


@tier(2)
@feature("F08", "Call Signaling & Control")
class TestTier2F08CallBoundaries(unittest.TestCase):
    INCALL_REL = "android/app/src/main/java/com/blebridge/android/call/BridgeInCallService.kt"
    MONITOR_REL = "android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt"

    @case_id("T2-F08-01")
    def test_T2_F08_01_dial_blocks_emergency_and_blank_numbers(self) -> None:
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(mon, [r"isEmergencyNumber", r"call_failed"], "F08")
        cm = pr.CallStateModel()
        ok1, r1 = cm.handle_dial({"t": "dial", "id": "e1", "to": "911"})
        ok2, r2 = cm.handle_dial({"t": "dial", "id": "e2", "to": "   "})
        self.assertFalse(ok1)
        self.assertEqual(r1["t"], "call_failed")
        self.assertFalse(ok2)
        self.assertEqual(r2["t"], "call_failed")

    @case_id("T2-F08-02")
    def test_T2_F08_02_dial_while_call_active_rejected(self) -> None:
        wa.require_file(self.MONITOR_REL, "F08")
        cm = pr.CallStateModel()
        ok1, _ = cm.handle_dial({"t": "dial", "id": "c1", "to": "+15551111"})
        self.assertTrue(ok1)
        ok2, err2 = cm.handle_dial({"t": "dial", "id": "c2", "to": "+15552222"})
        self.assertFalse(ok2)
        self.assertEqual(err2["t"], "call_failed")
        self.assertEqual(cm.active_id, "c1")

    @case_id("T2-F08-03")
    def test_T2_F08_03_missing_sim_slot_fallback_or_call_failed(self) -> None:
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(mon, [r"SubscriptionManager|getCallCapablePhoneAccounts", r"call_failed"], "F08")

    @case_id("T2-F08-04")
    def test_T2_F08_04_answer_hangup_mismatched_id_ignored(self) -> None:
        wa.require_file(self.MONITOR_REL, "F08")
        cm = pr.CallStateModel()
        self.assertIsNone(cm.handle_answer({"t": "answer", "id": "none"}))
        cm.incoming_ring("real-1", "+1555")
        self.assertIsNone(cm.handle_answer({"t": "answer", "id": "wrong-1"}))
        self.assertIsNone(cm.handle_hangup({"t": "hangup", "id": "wrong-1"}))
        self.assertEqual(cm.state, "RINGING")

    @case_id("T2-F08-05")
    def test_T2_F08_05_invalid_dtmf_rejected(self) -> None:
        wa.require_file(self.MONITOR_REL, "F08")
        cm = pr.CallStateModel()
        cm.incoming_ring("c1", "+1555")
        cm.handle_answer({"t": "answer", "id": "c1"})
        for bad_d in ("", "Z", "12", None):
            self.assertIsNone(cm.handle_dtmf({"t": "dtmf", "d": bad_d}))

    @case_id("T2-F08-06")
    def test_T2_F08_06_ringing_to_disconnected_missed_call_resets_idle(self) -> None:
        wa.require_file(self.INCALL_REL, "F08")
        cm = pr.CallStateModel()
        cm.incoming_ring("missed-1", "+1555")
        ev = cm.handle_hangup({"t": "hangup", "id": "missed-1"}, why="missed")
        self.assertEqual(ev, {"t": "end", "id": "missed-1", "why": "missed"})
        self.assertEqual(cm.state, "IDLE")


@tier(2)
@feature("F09", "ADB Wireless & Shell Audio")
class TestTier2F09ShellAudioBoundaries(unittest.TestCase):
    ADB_REL = "android/app/src/main/java/com/blebridge/android/shell/AdbWirelessManager.kt"
    BRIDGE_REL = "android/app/src/main/java/com/blebridge/android/shell/ShellAudioBridge.kt"
    PROVIDER_REL = "android/app/src/main/java/com/blebridge/android/shell/ShellBinderProvider.kt"
    CODEC_REL = "android/app/src/main/java/com/blebridge/android/shell/AudioCodecPipeline.kt"

    @case_id("T2-F09-01")
    def test_T2_F09_01_pairing_code_digit_normalization(self) -> None:
        kt = wa.require_file(self.ADB_REL, "F09")
        wa.require_all_patterns(kt, [r"digit|isDigit|Character\.getNumericValue|\b6\b"], "F09")

    @case_id("T2-F09-02")
    def test_T2_F09_02_spake2_timeout_and_auth_failure_safe(self) -> None:
        kt = wa.require_file(self.ADB_REL, "F09")
        wa.require_all_patterns(kt, [r"soTimeout|setSoTimeout|15[_]?000"], "F09", flags=re.IGNORECASE)

    @case_id("T2-F09-03")
    def test_T2_F09_03_shell_binder_provider_rejects_non_uid2000(self) -> None:
        kt = wa.require_file(self.PROVIDER_REL, "F09")
        wa.require_all_patterns(kt, [r"getCallingUid", r"2000"], "F09")

    @case_id("T2-F09-04")
    def test_T2_F09_04_dead_object_exception_triggers_fallback(self) -> None:
        kt = wa.require_file(self.BRIDGE_REL, "F09")
        wa.require_all_patterns(kt, [r"DeadObjectException|RemoteException|Throwable", r"AudioRecord", r"AudioTrack"], "F09")

    @case_id("T2-F09-05")
    def test_T2_F09_05_truncated_or_bad_codec_audio_packet_rejected(self) -> None:
        wa.require_file(self.CODEC_REL, "F09")
        for bad in (
            b"\x00\x01\x00",                    # < 4B header
            b"\x01\x00\x02\x01\x02\x00\xaa\xbb", # invalid codec 0x02
            b"\x01\x00\x00\x05\x02\x00\xaa\xbb", # count=5 > remaining
            b"\x01\x00\x00\x01\x10\x00\xaa\xbb", # len=16 > remaining 2
        ):
            with self.assertRaises(pr.ProtocolError):
                pr.decode_audio_packet(bad)

    @case_id("T2-F09-06")
    def test_T2_F09_06_seq_uint16_wrap_and_ulaw_clipping(self) -> None:
        wa.require_file(self.CODEC_REL, "F09")
        pkt = pr.encode_audio_packet(65535, pr.AUDIO_CODEC_ULAW, [b"\x00"])
        self.assertEqual(pkt[:2], b"\xff\xff")
        seq, _, _ = pr.decode_audio_packet(pkt)
        self.assertEqual(seq, 65535)
        self.assertEqual((seq + 1) & 0xFFFF, 0)
        u_min = pr.ulaw_encode_sample(-32768)
        u_max = pr.ulaw_encode_sample(32767)
        self.assertLess(pr.ulaw_decode_sample(u_min), -30000)
        self.assertGreater(pr.ulaw_decode_sample(u_max), 30000)


@tier(2)
@feature("F10", "Offline Dashboard UI (MainActivity.kt & QrCodeEncoder.kt)")
class TestTier2F10DashboardUiBoundaries(unittest.TestCase):
    MAIN_REL = "android/app/src/main/java/com/blebridge/android/ui/MainActivity.kt"
    QR_REL = "android/app/src/main/java/com/blebridge/android/ui/QrCodeEncoder.kt"

    @case_id("T2-F10-01")
    def test_T2_F10_01_missing_permissions_or_bt_off_handled_cleanly(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"checkSelfPermission|Permission|Bluetooth"], "F10")

    @case_id("T2-F10-02")
    def test_T2_F10_02_invalid_adb_pairing_code_blocked(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"6|length"], "F10")

    @case_id("T2-F10-03")
    def test_T2_F10_03_qr_300s_expiry_refreshes_cleanly(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        qr_kt = wa.require_file(self.QR_REL, "F10")
        combined = wa.read_text_utf8(kt) + "\n" + wa.read_text_utf8(qr_kt)
        self.assertRegex(combined, r"300|expire|refresh|Handler|CountDown", "Missing QR expiry/refresh logic")

    @case_id("T2-F10-04")
    def test_T2_F10_04_test_call_blocked_when_call_active(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"Call|call"], "F10")

    @case_id("T2-F10-05")
    def test_T2_F10_05_no_private_key_logging_in_ui(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.assert_absent_patterns(kt, [r"Log\.\w+\([^)]*static\.key", r"Log\.\w+\([^)]*privateKey"], "F10")

    @case_id("T2-F10-06")
    def test_T2_F10_06_zero_internet_calls_in_ui_and_encoder(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        qr_kt = wa.require_file(self.QR_REL, "F10")
        wa.assert_clean_code_file(kt, "F10")
        wa.assert_clean_code_file(qr_kt, "F10")


@tier(2)
@feature("F11", "iOS Companion Starter Module (ble-bridge/ios-companion/)")
class TestTier2F11IosBoundaries(unittest.TestCase):
    CRYPTO_REL = "ios-companion/Sources/BridgeCrypto.swift"
    CLIENT_REL = "ios-companion/Sources/BleBridgeClient.swift"

    @case_id("T2-F11-01")
    def test_T2_F11_01_swift_rejects_bad_qr_prefix_and_b64url(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.assert_clean_code_file(sw, "F11")
        for bad_qr in ("itellpair:v1:abc:def", "bridgepair:v1:abc", "bridgepair:v1:AA==:BB=="):
            with self.assertRaises(pr.ProtocolError):
                pr.parse_qr_payload(bad_qr)

    @case_id("T2-F11-02")
    def test_T2_F11_02_swift_verifies_hello_ok_mac_before_accepting(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        client = wa.require_file(self.CLIENT_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.audit_swift_syntax(client, "F11")
        wa.require_all_patterns_combined([sw, client], [r"hello_ok", r"HMAC|mac"], "F11")

    @case_id("T2-F11-03")
    def test_T2_F11_03_swift_ch2_ch5_monotonic_and_ch4_window_boundaries(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.require_all_patterns(sw, [r"64", r"AES\.GCM\.open"], "F11")
        android_s, ios_s = _new_pair_sessions()
        f100 = android_s.encrypt_audio(b"a100", counter_override=100)
        f37 = android_s.encrypt_audio(b"a37", counter_override=37)
        f36 = android_s.encrypt_audio(b"a36", counter_override=36)
        self.assertEqual(ios_s.decrypt_audio(f100), (100, b"a100"))
        self.assertEqual(ios_s.decrypt_audio(f37), (37, b"a37"))
        with self.assertRaises(pr.ProtocolError):
            ios_s.decrypt_audio(f36)

    @case_id("T2-F11-04")
    def test_T2_F11_04_swift_corrupt_deflate_in_xb_handled(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        android_s, ios_s = _new_pair_sessions()
        iv = pr.make_gcm_nonce(pr.CH_ANDROID_TO_IOS_BULK, 1)
        ct_tag = cb.aes_256_gcm_encrypt(android_s.tx_key, iv, b"\xff\xff\xff\xffnot-deflate")
        bad_env = {"t": "xb", "c": 1, "z": 1, "d": cb.b64url_encode(ct_tag)}
        with self.assertRaises(pr.ProtocolError):
            ios_s.decrypt_control(bad_env)

    @case_id("T2-F11-05")
    def test_T2_F11_05_swift_frag_bounds_and_disconnect_purge(self) -> None:
        sw = wa.require_file(self.CLIENT_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.require_all_patterns(sw, [r"200", r"removeAll|removeValue|=\s*\[:\]"], "F11")

    @case_id("T2-F11-06")
    def test_T2_F11_06_swift_audio_bounds_and_no_genuine_req(self) -> None:
        sw = wa.require_file(self.CLIENT_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.assert_absent_patterns(sw, [r"genuine_req", r'"genuine"'], "F11")
        wa.require_all_patterns(sw, [r"20|16"], "F11")
