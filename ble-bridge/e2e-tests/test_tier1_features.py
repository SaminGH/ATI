"""Tier 1: Independent Single-Feature E2E Tests (66 tests: T1-F01-01 .. T1-F11-06)."""

from __future__ import annotations

import json
import re
import struct
import unittest

from helpers import case_id, crypto_bridge as cb, feature, protocol_ref as pr, tier, workspace_audit as wa


def _verify_single_vector_bundle(vectors: dict, feat: str) -> None:
    """Independently recompute and verify test_vectors.json contents byte-for-byte."""
    # 1. Verify QR payload if present
    qr = wa.find_vector_value(vectors, "qr_payload", "qrPayload", "qr")
    if isinstance(qr, str):
        pub, tok = pr.parse_qr_payload(qr)
        self_rebuilt = pr.build_qr_payload(pub, tok)
        if self_rebuilt != qr:
            raise AssertionError(f"[{feat}] QR payload canonical mismatch: {qr!r} != {self_rebuilt!r}")

    # 2. Verify KDF / handshake / pair_mac / adv vectors (supporting both nested M1 schema and flat schema)
    qp = vectors.get("qr_and_pair", {}) if isinstance(vectors.get("qr_and_pair"), dict) else {}
    hk = vectors.get("hello_and_kdf", {}) if isinstance(vectors.get("hello_and_kdf"), dict) else {}

    a_s_priv_v = (
        qp.get("android_static", {}).get("priv_d_hex")
        or wa.find_vector_value(vectors, "android_static_priv", "androidStaticPriv", "android_static_private")
    )
    i_s_priv_v = (
        qp.get("iphone_static", {}).get("priv_d_hex")
        or wa.find_vector_value(vectors, "iphone_static_priv", "iphoneStaticPriv", "iphone_static_private")
    )
    a_e_priv_v = (
        hk.get("android_eph", {}).get("priv_d_hex")
        or wa.find_vector_value(vectors, "android_eph_priv", "androidEphPriv", "android_ephemeral_priv")
    )
    i_e_priv_v = (
        hk.get("iphone_eph", {}).get("priv_d_hex")
        or wa.find_vector_value(vectors, "iphone_eph_priv", "iphoneEphPriv", "iphone_ephemeral_priv")
    )
    nc_i_v = hk.get("nc_iphone_hex") or wa.find_vector_value(vectors, "nc_iphone", "ncIphone", "iphone_nonce")
    nc_a_v = hk.get("nc_android_hex") or wa.find_vector_value(vectors, "nc_android", "ncAndroid", "android_nonce")

    if all(v is not None for v in (a_s_priv_v, i_s_priv_v, a_e_priv_v, i_e_priv_v, nc_i_v, nc_a_v)):
        a_s_priv = wa.decode_vector_bytes(a_s_priv_v, cb.b64url_decode)
        i_s_priv = wa.decode_vector_bytes(i_s_priv_v, cb.b64url_decode)
        a_e_priv = wa.decode_vector_bytes(a_e_priv_v, cb.b64url_decode)
        i_e_priv = wa.decode_vector_bytes(i_e_priv_v, cb.b64url_decode)
        nc_i = wa.decode_vector_bytes(nc_i_v, cb.b64url_decode)
        nc_a = wa.decode_vector_bytes(nc_a_v, cb.b64url_decode)

        a_s_pub = cb.ecdh_p256_pub_from_priv(a_s_priv)
        i_s_pub = cb.ecdh_p256_pub_from_priv(i_s_priv)
        a_e_pub = cb.ecdh_p256_pub_from_priv(a_e_priv)
        i_e_pub = cb.ecdh_p256_pub_from_priv(i_e_priv)

        if "pub_x962_hex" in qp.get("android_static", {}):
            assert bytes.fromhex(qp["android_static"]["pub_x962_hex"]) == a_s_pub, f"[{feat}] android_static pub mismatch"
        if "pub_x962_hex" in qp.get("iphone_static", {}):
            assert bytes.fromhex(qp["iphone_static"]["pub_x962_hex"]) == i_s_pub, f"[{feat}] iphone_static pub mismatch"

        derived = pr.derive_bridge_v1_keys(
            a_s_priv, i_s_pub, a_e_priv, i_e_pub, nc_i, nc_a, i_e_pub, a_e_pub
        )
        i2a_v = hk.get("iphoneToAndroidKey_32B_hex") or wa.find_vector_value(vectors, "iphoneToAndroidKey", "iphone_to_android_key")
        a2i_v = hk.get("androidToIphoneKey_32B_hex") or wa.find_vector_value(vectors, "androidToIphoneKey", "android_to_iphone_key")
        mac_v = hk.get("macKey_32B_hex") or wa.find_vector_value(vectors, "macKey", "mac_key")
        hok_mac_v = hk.get("hello_ok_mac_hex") or wa.find_vector_value(vectors, "hello_ok_mac", "helloOkMac")

        if i2a_v is not None:
            assert wa.decode_vector_bytes(i2a_v, cb.b64url_decode) == derived["iphone_to_android_key"], (
                f"[{feat}] iphoneToAndroidKey mismatch in test_vectors.json"
            )
        if a2i_v is not None:
            assert wa.decode_vector_bytes(a2i_v, cb.b64url_decode) == derived["android_to_iphone_key"], (
                f"[{feat}] androidToIphoneKey mismatch in test_vectors.json"
            )
        if mac_v is not None:
            assert wa.decode_vector_bytes(mac_v, cb.b64url_decode) == derived["mac_key"], (
                f"[{feat}] macKey mismatch in test_vectors.json"
            )
        if hok_mac_v is not None:
            assert wa.decode_vector_bytes(hok_mac_v, cb.b64url_decode) == derived["hello_ok_mac"], (
                f"[{feat}] hello_ok_mac mismatch in test_vectors.json"
            )

        qr_tok_v = qp.get("qr_token_hex") or wa.find_vector_value(vectors, "qr_token", "qrToken")
        pair_mac_v = qp.get("pair_mac_hex") or wa.find_vector_value(vectors, "pair_mac", "pairMac")
        if qr_tok_v is not None and pair_mac_v is not None:
            qr_tok = wa.decode_vector_bytes(qr_tok_v, cb.b64url_decode)
            expected_pair_mac = pr.compute_pair_mac(qr_tok, i_s_pub, a_s_pub)
            assert wa.decode_vector_bytes(pair_mac_v, cb.b64url_decode) == expected_pair_mac, (
                f"[{feat}] pair_mac mismatch in test_vectors.json"
            )

        adv = vectors.get("advertising_token")
        if isinstance(adv, dict) and "rand_2B_hex" in adv and "mfr_data_6B_hex" in adv:
            adv_key = pr.compute_adv_key(a_s_priv, i_s_pub)
            if "adv_key_hex" in adv:
                assert bytes.fromhex(adv["adv_key_hex"]) == adv_key, f"[{feat}] adv_key_hex mismatch"
            built_adv = pr.build_rotating_adv_data(adv_key, bytes.fromhex(adv["rand_2B_hex"]))
            assert built_adv == bytes.fromhex(adv["mfr_data_6B_hex"]), f"[{feat}] mfr_data_6B_hex mismatch"

    # 3. Verify AES-256-GCM channel vectors (Ch1..Ch5)
    chans = vectors.get("aes_gcm_channels")
    if isinstance(chans, dict):
        for name, entry in chans.items():
            if not isinstance(entry, dict):
                continue
            ch = entry["channel"]
            cnt = entry["counter"]
            key = bytes.fromhex(entry["key_hex"])
            expected_nonce = pr.make_gcm_nonce(ch, cnt)
            assert bytes.fromhex(entry["nonce_12B_hex"]) == expected_nonce, f"[{feat}] {name} nonce mismatch"
            if "deflated_raw_hex" in entry and entry.get("compressed"):
                pt_raw = entry["plaintext_utf8"].encode("utf-8")
                deflated = cb.deflate_raw(pt_raw, level=6)
                if deflated != bytes.fromhex(entry["deflated_raw_hex"]):
                    # Accept any valid raw deflate whose inflated output matches pt_raw byte-for-byte
                    # (different zlib implementations can differ slightly in Huffman bit packing)
                    vec_deflated = bytes.fromhex(entry["deflated_raw_hex"])
                    assert cb.inflate_raw(vec_deflated) == pt_raw, f"[{feat}] {name} raw deflate inflate mismatch"
                    gcm_pt = vec_deflated
                else:
                    gcm_pt = deflated
            elif "plaintext_hex" in entry:
                gcm_pt = bytes.fromhex(entry["plaintext_hex"])
            elif "plaintext_utf8" in entry:
                gcm_pt = entry["plaintext_utf8"].encode("utf-8")
            else:
                raise AssertionError(f"[{feat}] {name} missing plaintext_hex/plaintext_utf8")
            ct_tag = cb.aes_256_gcm_encrypt(key, expected_nonce, gcm_pt)
            assert ct_tag == bytes.fromhex(entry["ct_plus_tag_hex"]), f"[{feat}] {name} ct_plus_tag mismatch"
            if "ct_plus_tag_b64url" in entry:
                assert cb.b64url_encode(ct_tag) == entry["ct_plus_tag_b64url"], f"[{feat}] {name} b64url mismatch"
            assert cb.aes_256_gcm_decrypt(key, expected_nonce, ct_tag) == gcm_pt

    # 4. Verify audio_frames, anti_replay_cases, & fragmentation vectors
    af = vectors.get("audio_frames")
    if isinstance(af, dict):
        for name, entry in af.items():
            if not isinstance(entry, dict):
                continue
            if "frames_hex" in entry and "encoded_hex" in entry:
                frames = [bytes.fromhex(fh) for fh in entry["frames_hex"]]
                encoded = pr.encode_audio_packet(entry["seq"], entry["codec"], frames)
                assert encoded == bytes.fromhex(entry["encoded_hex"]), f"[{feat}] audio_frames.{name} mismatch"
                assert pr.decode_audio_packet(encoded) == (entry["seq"], entry["codec"], frames)
            elif entry.get("count") == 0 and "encoded_hex" in entry:
                raw_pkt = bytes.fromhex(entry["encoded_hex"])
                seq, codec, frames = pr.decode_audio_packet(raw_pkt)
                assert (seq, codec, frames) == (entry["seq"], entry["codec"], []), (
                    f"[{feat}] audio_frames.{name} telemetry header mismatch"
                )
                tail = raw_pkt[4:]
                if "ack_bytes_offset" in entry:
                    expected_tail = b"rx" + struct.pack("<Q", entry["ack_bytes_offset"])
                    assert tail == expected_tail, f"[{feat}] audio_frames.{name} rx telemetry payload mismatch"
                elif all(k in entry for k in ("metric0", "metric1", "route_kind")):
                    expected_tail = b"vq" + struct.pack("<IIB", entry["metric0"], entry["metric1"], entry["route_kind"])
                    assert tail == expected_tail, f"[{feat}] audio_frames.{name} vq telemetry payload mismatch"

    ar = vectors.get("anti_replay_cases")
    if isinstance(ar, dict):
        i2a_v = hk.get("iphoneToAndroidKey_32B_hex") or wa.find_vector_value(vectors, "iphoneToAndroidKey", "iphone_to_android_key")
        a2i_v = hk.get("androidToIphoneKey_32B_hex") or wa.find_vector_value(vectors, "androidToIphoneKey", "android_to_iphone_key")
        i2a_key = wa.decode_vector_bytes(i2a_v, cb.b64url_decode) if i2a_v else (b"\x11" * 32)
        a2i_key = wa.decode_vector_bytes(a2i_v, cb.b64url_decode) if a2i_v else (b"\x22" * 32)

        ch1_cases = ar.get("ch1_monotonic")
        if isinstance(ch1_cases, list):
            a_sess = pr.BridgeSession("android", i2a_key, a2i_key)
            i_sess = pr.BridgeSession("iphone", i2a_key, a2i_key)
            for idx, step in enumerate(ch1_cases):
                cnt = step["counter"]
                env = i_sess.encrypt_control({"t": "ping", "step": idx}, counter_override=cnt)
                if step.get("tamper_tag"):
                    raw_d = bytearray(cb.b64url_decode(env["d"]))
                    raw_d[-1] ^= 0x80
                    env["d"] = cb.b64url_encode(bytes(raw_d))
                if step["expected_accept"]:
                    dec = a_sess.decrypt_control(env)
                    assert dec["step"] == idx
                else:
                    try:
                        a_sess.decrypt_control(env)
                    except (pr.ProtocolError, cb.CryptoAuthError):
                        pass
                    else:
                        raise AssertionError(f"[{feat}] ch1_monotonic step {idx} unexpectedly accepted: {step}")
                assert a_sess.rx_last[pr.CH_IOS_TO_ANDROID_CTRL] == step["expected_max_seen"], (
                    f"[{feat}] ch1_monotonic step {idx} max_seen mismatch"
                )

        ch3_cases = ar.get("ch3_sliding_bitmask_64")
        if isinstance(ch3_cases, list):
            a_sess = pr.BridgeSession("android", i2a_key, a2i_key)
            i_sess = pr.BridgeSession("iphone", i2a_key, a2i_key)
            for idx, step in enumerate(ch3_cases):
                cnt = step["counter"]
                frame = bytearray(i_sess.encrypt_audio(b"ar-audio", counter_override=cnt))
                if step.get("tamper_tag"):
                    frame[-1] ^= 0x80
                if step["expected_accept"]:
                    got_cnt, got_pt = a_sess.decrypt_audio(bytes(frame))
                    assert (got_cnt, got_pt) == (cnt, b"ar-audio")
                else:
                    try:
                        a_sess.decrypt_audio(bytes(frame))
                    except (pr.ProtocolError, cb.CryptoAuthError):
                        pass
                    else:
                        raise AssertionError(f"[{feat}] ch3_sliding_bitmask_64 step {idx} unexpectedly accepted: {step}")
                assert a_sess.rx_last[pr.CH_IOS_TO_ANDROID_AUDIO] == step["expected_max_seen"], (
                    f"[{feat}] ch3_sliding_bitmask_64 step {idx} max_seen mismatch"
                )
                assert f"{a_sess.rx_window[pr.CH_IOS_TO_ANDROID_AUDIO]:016x}" == step["expected_mask_hex"].lower(), (
                    f"[{feat}] ch3_sliding_bitmask_64 step {idx} mask mismatch"
                )

    frags = vectors.get("fragmentation")
    if isinstance(frags, dict):
        for name, entry in frags.items():
            if isinstance(entry, dict) and "chunks" in entry and "original_json" in entry:
                reasm = pr.FragmentReassembler()
                out = None
                for chunk in entry["chunks"]:
                    frag_obj = json.loads(chunk["frag_json"])
                    assert len(chunk["frag_json"].encode("utf-8")) <= entry["g0"], f"[{feat}] {name} chunk > g0"
                    out = reasm.feed(frag_obj)
                assert out == json.loads(entry["original_json"]), f"[{feat}] fragmentation.{name} reassembly mismatch"


@tier(1)
@feature("F01", "BLE/GATT Spec & Shared Test Vectors")
class TestTier1F01SpecAndVectors(unittest.TestCase):
    @case_id("T1-F01-01")
    def test_T1_F01_01_gatt_uuids_and_mtu_clamp_documented(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        wa.require_all_patterns(
            doc,
            [
                re.escape(pr.SERVICE_UUID),
                re.escape(pr.CONTROL_CHAR_UUID),
                re.escape(pr.AUDIO_CHAR_UUID),
                re.escape(pr.CCCD_UUID),
                r"PROPERTY_WRITE|Write",
                r"PROPERTY_WRITE_NO_RESPONSE|WriteWithoutResponse",
                r"PROPERTY_NOTIFY|Notify",
                r"130",
                r"512",
                r"mtu\s*-\s*3",
            ],
            "F01",
            flags=re.IGNORECASE,
        )
        self.assertEqual(pr.compute_g0(185), 182)

    @case_id("T1-F01-02")
    def test_T1_F01_02_pairing_kdf_nonce_and_antireplay_documented(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        wa.require_all_patterns(
            doc,
            [
                r"secp256r1|P-256",
                r"bridgepair:v1:",
                r"300[,_ ]?000",
                r"pair_ok|pair",
                r"hello_ok|hello",
                r"bridge-v1",
                r"iphoneToAndroidKey|T\(1\)",
                r"androidToIphoneKey|T\(2\)",
                r"macKey|T\(3\)",
                r"AES[-_/ ]?256[-_/ ]?GCM|AES/GCM/NoPadding",
                r"12[- ]?byte",
                r"64[- ]?bit",
                r"monotonic",
            ],
            "F01",
            flags=re.IGNORECASE,
        )

    @case_id("T1-F01-03")
    def test_T1_F01_03_json_message_types_and_audio_framing_documented(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        required_types = [
            "frag", "pair", "hello", "ready", "ping", "pong", "device", "unpaired",
            "dial", "answer", "hangup", "dtmf", "ring", "connected", "end", "status",
            "send_sms", "sms", "ack", "sms_status", "contacts_req", "calls_req",
            "smslog_req", "add_contact",
        ]
        wa.require_all_patterns(doc, [re.escape(t) for t in required_types], "F01")
        wa.require_all_patterns(doc, [r"0x00|u-law|mu-law", r"0x01|Opus"], "F01", flags=re.IGNORECASE)

    @case_id("T1-F01-04")
    def test_T1_F01_04_test_vectors_schema_completeness(self) -> None:
        vectors = wa.load_test_vectors("F01")
        raw = json.dumps(vectors)
        self.assertIn("bridgepair:v1:", raw)
        for token in ("iphoneToAndroidKey", "androidToIphoneKey", "macKey", "frag"):
            self.assertIsNotNone(
                wa.find_vector_value(vectors, token) or (token if token in raw else None),
                f"[CONTRACT FAILURE][F01] Missing {token} vector in docs/test_vectors.json",
            )
        # Verify at least Ch1..Ch5 / xb and audio framing representations exist
        self.assertRegex(raw, r'"xb"|ch5|channel.?5', "[CONTRACT FAILURE][F01] Missing Ch5/'xb' vector")
        self.assertRegex(raw, r'audio|ch3|ch4|channel.?3', "[CONTRACT FAILURE][F01] Missing Ch3/Ch4 audio vector")

    @case_id("T1-F01-05")
    def test_T1_F01_05_test_vectors_cryptographic_recomputation(self) -> None:
        vectors = wa.load_test_vectors("F01")
        _verify_single_vector_bundle(vectors, "F01")
        # Also verify KDF and AES-GCM consistency using crypto_bridge on the protocol contract
        a_priv, a_pub = cb.ecdh_p256_generate()
        i_priv, i_pub = cb.ecdh_p256_generate()
        ae_priv, ae_pub = cb.ecdh_p256_generate()
        ie_priv, ie_pub = cb.ecdh_p256_generate()
        nc_i = b"\x01" * 16
        nc_a = b"\x02" * 16
        k_a = pr.derive_bridge_v1_keys(a_priv, i_pub, ae_priv, ie_pub, nc_i, nc_a, ie_pub, ae_pub)
        k_i = pr.derive_bridge_v1_keys(i_priv, a_pub, ie_priv, ae_pub, nc_i, nc_a, ie_pub, ae_pub)
        self.assertEqual(k_a["iphone_to_android_key"], k_i["iphone_to_android_key"])
        self.assertEqual(k_a["android_to_iphone_key"], k_i["android_to_iphone_key"])
        self.assertEqual(k_a["hello_ok_mac"], k_i["hello_ok_mac"])

    @case_id("T1-F01-06")
    def test_T1_F01_06_adb_wireless_and_shell_audio_documented(self) -> None:
        doc = wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        wa.require_all_patterns(
            doc,
            [
                r"_adb-tls-pairing\._tcp",
                r"_adb-tls-connect\._tcp",
                r"adb-label",
                r"SPAKE2\+|spake2",
                r"IShellAudioBridge|UID\s*2000|app_process",
            ],
            "F01",
            flags=re.IGNORECASE,
        )


@tier(1)
@feature("F02", "Android SDK, Build-Tools, Gradle Wrapper & Project Skeleton")
class TestTier1F02AndroidBuildSetup(unittest.TestCase):
    @case_id("T1-F02-01")
    def test_T1_F02_01_sdk_tools_and_gradle_wrapper_present(self) -> None:
        tools_dir = wa.require_dir("tools", "F02")
        wa.require_file("android/gradlew.bat", "F02")
        wa.require_file("android/gradlew", "F02")
        wa.require_file("android/gradle/wrapper/gradle-wrapper.properties", "F02")
        wa.require_file("android/gradle/wrapper/gradle-wrapper.jar", "F02")
        wa.require_file("android/gradle.properties", "F02")
        # Check SDK platform 35 and build-tools 35 exist under ble-bridge/tools/android-sdk or local.properties sdk.dir
        sdk_roots = [tools_dir / "android-sdk"]
        local_sdk = wa.get_local_sdk_dir()
        if local_sdk is not None and local_sdk not in sdk_roots:
            sdk_roots.append(local_sdk)
        has_android_35 = any((sr / "platforms" / "android-35").is_dir() for sr in sdk_roots)
        has_bt_35 = any(
            (sr / "build-tools").is_dir()
            and any(p.is_dir() and p.name.startswith("35.") for p in (sr / "build-tools").iterdir())
            for sr in sdk_roots
        )
        self.assertTrue(has_android_35, f"[MISSING DELIVERABLE][F02] platforms/android-35 not found under {sdk_roots}")
        self.assertTrue(has_bt_35, f"[MISSING DELIVERABLE][F02] build-tools/35.* not found under {sdk_roots}")

    @case_id("T1-F02-02")
    def test_T1_F02_02_gradle_build_config_and_sdk_levels(self) -> None:
        wa.require_file("android/settings.gradle.kts", "F02")
        wa.require_file("android/build.gradle.kts", "F02")
        app_gradle = wa.require_file("android/app/build.gradle.kts", "F02")
        wa.require_all_patterns(
            app_gradle,
            [
                r'applicationId\s*=\s*"com\.blebridge\.android"',
                r"minSdk\s*=\s*31\b",
                r"targetSdk\s*=\s*35\b",
                r"compileSdk\s*=\s*35\b",
            ],
            "F02",
        )

    @case_id("T1-F02-03")
    def test_T1_F02_03_manifest_permissions_and_components(self) -> None:
        manifest = wa.require_file("android/app/src/main/AndroidManifest.xml", "F02")
        wa.require_all_patterns(
            manifest,
            [
                r"BLUETOOTH_ADVERTISE",
                r"BLUETOOTH_CONNECT",
                r"READ_PHONE_STATE",
                r"READ_PHONE_NUMBERS",
                r"ANSWER_PHONE_CALLS",
                r"CALL_PHONE",
                r"RECEIVE_SMS",
                r"READ_SMS",
                r"SEND_SMS",
                r"RECORD_AUDIO",
                r"FOREGROUND_SERVICE",
                r"FOREGROUND_SERVICE_CONNECTED_DEVICE",
                r"ACCESS_WIFI_STATE",
                r"CHANGE_WIFI_(NETWORK|MULTICAST)_STATE",
                r"BridgeService",
                r"BridgeInCallService",
                r"ShellBinderProvider",
                r"MainActivity",
            ],
            "F02",
        )

    @case_id("T1-F02-04")
    def test_T1_F02_04_gradlew_test_passes(self) -> None:
        res = wa.run_gradle_test("F02")
        self.assertGreater(res.tests_total, 0)
        self.assertEqual(res.tests_failures, 0)
        self.assertEqual(res.tests_errors, 0)

    @case_id("T1-F02-05")
    def test_T1_F02_05_gradlew_assemble_debug_produces_apk(self) -> None:
        apk = wa.run_gradle_assemble_debug("F02")
        self.assertTrue(apk.is_file())
        self.assertGreater(apk.stat().st_size, 1024)

    @case_id("T1-F02-06")
    def test_T1_F02_06_apk_badging_and_offline_manifest(self) -> None:
        apk = wa.run_gradle_assemble_debug("F02")
        info = wa.inspect_apk(apk, "F02")
        self.assertGreaterEqual(int(info["dex_count"]), 1)


@tier(1)
@feature("F03", "Pairing & Key Management (LinkKeyManager.kt)")
class TestTier1F03LinkKeyManager(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt"

    @case_id("T1-F03-01")
    def test_T1_F03_01_static_keypair_storage_and_x962(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(
            kt,
            [
                r"noBackupFilesDir",
                r"static\.key",
                r"static\.pub",
                r"secp256r1",
                r"0x04|65",
            ],
            "F03",
        )
        priv, pub = cb.ecdh_p256_generate()
        self.assertEqual(len(priv), 32)
        self.assertEqual(len(pub), 65)
        self.assertEqual(pub[0], 0x04)
        self.assertEqual(cb.ecdh_p256_pub_from_priv(priv), pub)

    @case_id("T1-F03-02")
    def test_T1_F03_02_qr_payload_format_and_window(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(
            kt,
            [
                r"bridgepair:v1:",
                r"300[_0]*L?|300_000|300000|5\s*\*\s*60|MINUTES\.toMillis\(\s*5\s*\)",
                r"URL_SAFE|NO_PADDING|getUrlEncoder|getUrlDecoder|\b11\b|\b9\b",
            ],
            "F03",
        )
        _, pub = cb.ecdh_p256_generate()
        tok = b"\xaa" * 16
        qr = pr.build_qr_payload(pub, tok)
        self.assertTrue(qr.startswith("bridgepair:v1:"))
        self.assertNotIn("=", qr)
        parsed_pub, parsed_tok = pr.parse_qr_payload(qr)
        self.assertEqual(parsed_pub, pub)
        self.assertEqual(parsed_tok, tok)

    @case_id("T1-F03-03")
    def test_T1_F03_03_pair_mac_verification_and_persistence(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(
            kt,
            [
                r"iphone\.pub",
                r"forgotten\.pub",
                r"HmacSHA256",
                r"isEqual",
                r"pair_ok",
            ],
            "F03",
        )
        a_priv, a_pub = cb.ecdh_p256_generate()
        i_priv, i_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        qr = mgr.open_qr(now_ms=1_000)
        parsed_a_pub, tok = pr.parse_qr_payload(qr)
        mac = cb.b64url_encode(pr.compute_pair_mac(tok, i_pub, parsed_a_pub))
        reply, replaced = mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i_pub), "mac": mac}, now_ms=10_000)
        self.assertEqual(reply, {"t": "pair_ok"})
        self.assertFalse(replaced)
        self.assertEqual(mgr.iphone_pub, i_pub)
        self.assertIsNone(mgr.qr_token)

    @case_id("T1-F03-04")
    def test_T1_F03_04_hello_kdf_vector_parity(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(
            kt,
            [
                r"bridge-v1",
                r'"bridge"|bridge',
                r"hello_ok",
                r"ECDH",
            ],
            "F03",
        )
        vectors = wa.load_test_vectors("F03")
        _verify_single_vector_bundle(vectors, "F03")

    @case_id("T1-F03-05")
    def test_T1_F03_05_rotating_adv_manufacturer_data(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(kt, [r"blebridge-adv-v1", r'"adv"|adv'], "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        i_priv, i_pub = cb.ecdh_p256_generate()
        adv_key_a = pr.compute_adv_key(a_priv, i_pub)
        adv_key_i = pr.compute_adv_key(i_priv, a_pub)
        self.assertEqual(adv_key_a, adv_key_i)
        mfg = pr.build_rotating_adv_data(adv_key_a, b"\x12\x34")
        self.assertEqual(len(mfg), 6)
        self.assertTrue(pr.verify_rotating_adv_data(adv_key_i, mfg))

    @case_id("T1-F03-06")
    def test_T1_F03_06_forget_device_30_day_retention(self) -> None:
        kt = wa.require_file(self.REL, "F03")
        wa.require_all_patterns(kt, [r"forgotten\.pub", r"2[_]?592[_]?000[_]?000|30L?\s*\*\s*24|DAYS\.toMillis\(\s*30\s*\)"], "F03")
        a_priv, a_pub = cb.ecdh_p256_generate()
        _, i_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        mgr.iphone_pub = i_pub
        mgr.forget(now_ms=100_000)
        self.assertIsNone(mgr.iphone_pub)
        self.assertEqual(mgr.get_forgotten(now_ms=100_000 + pr.FORGOTTEN_MAX_AGE_MS), i_pub)


@tier(1)
@feature("F04", "AES-256-GCM Session & Anti-Replay (AesGcmSession.kt)")
class TestTier1F04AesGcmSession(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt"

    def _pair_sessions(self) -> tuple[pr.BridgeSession, pr.BridgeSession]:
        a_priv, a_pub = cb.ecdh_p256_generate()
        i_priv, i_pub = cb.ecdh_p256_generate()
        ae_priv, ae_pub = cb.ecdh_p256_generate()
        ie_priv, ie_pub = cb.ecdh_p256_generate()
        k = pr.derive_bridge_v1_keys(a_priv, i_pub, ae_priv, ie_pub, b"\x11" * 16, b"\x22" * 16, ie_pub, ae_pub)
        return (
            pr.BridgeSession("android", k["iphone_to_android_key"], k["android_to_iphone_key"]),
            pr.BridgeSession("iphone", k["iphone_to_android_key"], k["android_to_iphone_key"]),
        )

    @case_id("T1-F04-01")
    def test_T1_F04_01_ch1_ch2_control_encrypt_decrypt(self) -> None:
        kt = wa.require_file(self.REL, "F04")
        wa.require_all_patterns(kt, [r"AES/GCM/NoPadding", r"128", r'"x"'], "F04")
        android_s, ios_s = self._pair_sessions()
        for idx in (1, 2, 3):
            env = ios_s.encrypt_control({"t": "ping", "seq": idx})
            self.assertEqual(env["t"], "x")
            self.assertEqual(env["c"], idx)
            self.assertEqual(android_s.decrypt_control(env), {"t": "ping", "seq": idx})

            env2 = android_s.encrypt_control({"t": "pong", "seq": idx})
            self.assertEqual(env2["t"], "x")
            self.assertEqual(env2["c"], idx)
            self.assertEqual(ios_s.decrypt_control(env2), {"t": "pong", "seq": idx})

    @case_id("T1-F04-02")
    def test_T1_F04_02_ch3_ch4_audio_binary_framing(self) -> None:
        kt = wa.require_file(self.REL, "F04")
        wa.require_all_patterns(kt, [r"20|16"], "F04")
        wa.require_any_pattern(
            kt,
            [
                r"LITTLE_ENDIAN",
                r"(?:0xff.*(?:ushr|shr|>>)|(?:ushr|shr|>>).*0xff)",
            ],
            "F04",
            flags=re.IGNORECASE | re.DOTALL,
        )
        android_s, ios_s = self._pair_sessions()
        raw_audio = pr.encode_audio_packet(7, pr.AUDIO_CODEC_ULAW, [b"\x55" * 160])
        f3 = ios_s.encrypt_audio(raw_audio)
        self.assertGreaterEqual(len(f3), 20)
        c3, pt3 = android_s.decrypt_audio(f3)
        self.assertEqual(c3, 1)
        self.assertEqual(pt3, raw_audio)

        f4 = android_s.encrypt_audio(raw_audio)
        self.assertGreaterEqual(len(f4), 20)
        c4, pt4 = ios_s.decrypt_audio(f4)
        self.assertEqual(c4, 1)
        self.assertEqual(pt4, raw_audio)

    @case_id("T1-F04-03")
    def test_T1_F04_03_ch5_bulk_deflate_compression(self) -> None:
        kt = wa.require_file(self.REL, "F04")
        wa.require_all_patterns(kt, [r'"xb"', r'"z"', r"Deflater|nowrap", r"200"], "F04")
        svc_path = wa.get_ble_bridge_root() / "android/app/src/main/java/com/blebridge/android/BridgeService.kt"
        if svc_path.is_file():
            wa.require_all_patterns_combined([kt, svc_path], [r"contacts", r"calls", r"smslog"], "F04")
        android_s, ios_s = self._pair_sessions()
        bulk = {"t": "contacts", "v": "1", "items": [{"n": "Test User", "p": "+15550000000"}] * 15}
        env = android_s.encrypt_control(bulk, channel=pr.CH_ANDROID_TO_IOS_BULK, allow_deflate=True)
        self.assertEqual(env["t"], "xb")
        self.assertEqual(env.get("z"), 1)
        self.assertEqual(ios_s.decrypt_control(env), bulk)

    @case_id("T1-F04-04")
    def test_T1_F04_04_ch3_ch4_64bit_sliding_window_out_of_order(self) -> None:
        kt = wa.require_file(self.REL, "F04")
        wa.require_all_patterns(kt, [r"64", r"shl|<<", r"ushr|>>>"], "F04")
        android_s, ios_s = self._pair_sessions()
        # Generate counters 7..11 on Ch3 and Ch4, deliver in order 10, 8, 9, 7, 11
        ch3_frames = {c: ios_s.encrypt_audio(f"p{c}".encode(), counter_override=c) for c in (7, 8, 9, 10, 11)}
        ch4_frames = {c: android_s.encrypt_audio(f"q{c}".encode(), counter_override=c) for c in (7, 8, 9, 10, 11)}
        for c in (10, 8, 9, 7, 11):
            cnt3, pt3 = android_s.decrypt_audio(ch3_frames[c])
            self.assertEqual((cnt3, pt3), (c, f"p{c}".encode()))
            cnt4, pt4 = ios_s.decrypt_audio(ch4_frames[c])
            self.assertEqual((cnt4, pt4), (c, f"q{c}".encode()))

    @case_id("T1-F04-05")
    def test_T1_F04_05_ciphertexts_and_tags_match_vectors(self) -> None:
        wa.require_file(self.REL, "F04")
        vectors = wa.load_test_vectors("F04")
        _verify_single_vector_bundle(vectors, "F04")
        # Also confirm 12B BE nonce layout directly against AES-256-GCM
        key = bytes(range(32))
        nonce = pr.make_gcm_nonce(2, 0x0102030405060708)
        self.assertEqual(nonce, bytes.fromhex("020000000102030405060708"))
        ct_tag = cb.aes_256_gcm_encrypt(key, nonce, b'{"t":"ready"}')
        self.assertEqual(cb.aes_256_gcm_decrypt(key, nonce, ct_tag), b'{"t":"ready"}')

    @case_id("T1-F04-06")
    def test_T1_F04_06_directional_key_isolation(self) -> None:
        wa.require_file(self.REL, "F04")
        android_s, ios_s = self._pair_sessions()
        self.assertNotEqual(android_s.tx_key, android_s.rx_key)
        env = ios_s.encrypt_control({"t": "ping"})
        # Re-labeling iPhone Ch1 ciphertext onto an iPhone receiver using android_to_iphone_key must fail GCM tag
        with self.assertRaises(cb.CryptoAuthError):
            ios_s.decrypt_control(env)


@tier(1)
@feature("F05", "MTU Fragmentation (MessageFragmenter.kt)")
class TestTier1F05MessageFragmenter(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt"

    @case_id("T1-F05-01")
    def test_T1_F05_01_small_json_unfragmented(self) -> None:
        kt = wa.require_file(self.REL, "F05")
        wa.require_all_patterns(kt, [r'"frag"', r"130", r"512", r"200"], "F05")
        msg = '{"t":"ping"}'
        chunks = pr.fragment_json(msg, pr.compute_g0(185))
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0], msg.encode("utf-8"))

    @case_id("T1-F05-02")
    def test_T1_F05_02_oversized_json_chunked_within_g0(self) -> None:
        wa.require_file(self.REL, "F05")
        g0 = pr.compute_g0(185)
        self.assertEqual(g0, 182)
        payload = json.dumps({"t": "sms", "body": "X" * 1500}, separators=(",", ":"))
        chunks = pr.fragment_json(payload, g0, frag_id="abcd1234")
        self.assertGreater(len(chunks), 8)
        for idx, c in enumerate(chunks):
            self.assertLessEqual(len(c), g0)
            obj = json.loads(c.decode("utf-8"))
            self.assertEqual(obj["t"], "frag")
            self.assertEqual(obj["k"], "abcd1234")
            self.assertEqual(obj["i"], idx)
            self.assertEqual(obj["n"], len(chunks))

    @case_id("T1-F05-03")
    def test_T1_F05_03_in_order_reassembly_evicts_key(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        orig = {"t": "device", "model": "Pixel", "extra": "A" * 500}
        chunks = pr.fragment_json(json.dumps(orig, separators=(",", ":")), 130, frag_id="k1111111")
        out = None
        for c in chunks:
            out = reasm.feed(json.loads(c.decode("utf-8")))
        self.assertEqual(out, orig)
        self.assertEqual(reasm.pending_keys, [])

    @case_id("T1-F05-04")
    def test_T1_F05_04_out_of_order_and_interleaved_reassembly(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        msg_a = {"t": "sms", "id": "a", "body": "A" * 400}
        msg_b = {"t": "sms", "id": "b", "body": "B" * 400}
        ca = [json.loads(x.decode()) for x in pr.fragment_json(json.dumps(msg_a, separators=(",", ":")), 130, "aaaa1111")]
        cb_ = [json.loads(x.decode()) for x in pr.fragment_json(json.dumps(msg_b, separators=(",", ":")), 130, "bbbb2222")]
        self.assertGreaterEqual(len(ca), 3)
        self.assertIsNone(reasm.feed(ca[-1]))
        self.assertIsNone(reasm.feed(cb_[1]))
        self.assertIsNone(reasm.feed(ca[0]))
        self.assertIsNone(reasm.feed(cb_[0]))
        got_a = None
        for chunk in ca[1:-1]:
            got_a = reasm.feed(chunk)
        self.assertEqual(got_a, msg_a)
        got_b = None
        for chunk in cb_[2:]:
            got_b = reasm.feed(chunk)
        self.assertEqual(got_b, msg_b)

    @case_id("T1-F05-05")
    def test_T1_F05_05_g0_clamp_formula(self) -> None:
        kt = wa.require_file(self.REL, "F05")
        wa.require_all_patterns(kt, [r"130", r"512", r"-\s*3|coerceIn"], "F05")
        self.assertEqual(pr.compute_g0(23), 130)
        self.assertEqual(pr.compute_g0(185), 182)
        self.assertEqual(pr.compute_g0(515), 512)
        self.assertEqual(pr.compute_g0(1024), 512)

    @case_id("T1-F05-06")
    def test_T1_F05_06_multibyte_utf8_safe_chunking(self) -> None:
        wa.require_file(self.REL, "F05")
        reasm = pr.FragmentReassembler()
        orig = {"t": "sms", "id": "u1", "body": ("سلام🎉" * 120)}
        chunks = pr.fragment_json(json.dumps(orig, separators=(",", ":"), ensure_ascii=False), 130, "utf80001")
        out = None
        for c in chunks:
            self.assertLessEqual(len(c), 130)
            out = reasm.feed(json.loads(c.decode("utf-8")))
        self.assertEqual(out, orig)


@tier(1)
@feature("F06", "BLE GATT Server & Foreground Service")
class TestTier1F06BleGattAndService(unittest.TestCase):
    GATT_REL = "android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt"
    SVC_REL = "android/app/src/main/java/com/blebridge/android/BridgeService.kt"

    @case_id("T1-F06-01")
    def test_T1_F06_01_gatt_service_characteristics_and_cccd(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(
            kt,
            [
                re.escape(pr.SERVICE_UUID),
                re.escape(pr.CONTROL_CHAR_UUID),
                re.escape(pr.AUDIO_CHAR_UUID),
                re.escape(pr.CCCD_UUID),
                r"PROPERTY_WRITE",
                r"PROPERTY_WRITE_NO_RESPONSE",
                r"PROPERTY_NOTIFY",
                r"PERMISSION_WRITE",
            ],
            "F06",
            flags=re.IGNORECASE,
        )

    @case_id("T1-F06-02")
    def test_T1_F06_02_advertising_with_rotating_0xffff_mfg_data(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(
            kt,
            [
                r"BluetoothLeAdvertiser|startAdvertising",
                r"0xFFFF|65535",
                r"addManufacturerData",
                r"stopAdvertising",
            ],
            "F06",
            flags=re.IGNORECASE,
        )

    @case_id("T1-F06-03")
    def test_T1_F06_03_cccd_notifications_and_mtu_changed(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(
            kt,
            [
                r"onDescriptorWriteRequest",
                r"ENABLE_NOTIFICATION_VALUE",
                r"onMtuChanged",
                r"sendResponse",
            ],
            "F06",
        )

    @case_id("T1-F06-04")
    def test_T1_F06_04_prepared_write_4096_and_execute_write(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(
            kt,
            [
                r"preparedWrite|isPreparedWrite",
                r"onExecuteWrite",
                r"4096",
            ],
            "F06",
        )

    @case_id("T1-F06-05")
    def test_T1_F06_05_priority_deque_scheduler_and_notification_flow(self) -> None:
        kt = wa.require_file(self.GATT_REL, "F06")
        wa.require_all_patterns(
            kt,
            [
                r"Deque|ArrayDeque|LinkedBlockingDeque",
                r"onNotificationSent",
                r"notifyCharacteristicChanged",
            ],
            "F06",
        )

    @case_id("T1-F06-06")
    def test_T1_F06_06_bridge_foreground_service_lifecycle(self) -> None:
        kt = wa.require_file(self.SVC_REL, "F06")
        wa.require_all_patterns(
            kt,
            [
                r"Service\s*\(",
                r"startForeground",
                r"FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE",
                r"onDestroy",
            ],
            "F06",
        )


@tier(1)
@feature("F07", "SMS Bridge (SmsBridgeManager.kt)")
class TestTier1F07SmsBridge(unittest.TestCase):
    REL = "android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt"

    @case_id("T1-F07-01")
    def test_T1_F07_01_sms_received_broadcast_and_json_fields(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(
            kt,
            [
                r"SMS_RECEIVED",
                r"pending-sms\.json",
                r'"sms"',
                r'"from"',
                r'"body"',
                r'"ts"',
                r'"sim"',
            ],
            "F07",
        )

    @case_id("T1-F07-02")
    def test_T1_F07_02_multipart_sms_pdu_concatenation(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(
            kt,
            [
                r"getMessagesFromIntent|createFromPdu",
                r"StringBuilder|joinToString",
            ],
            "F07",
        )

    @case_id("T1-F07-03")
    def test_T1_F07_03_content_observer_deduplication(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(
            kt,
            [
                r"ContentObserver",
                r"Telephony\.Sms\.CONTENT_URI|content://sms",
            ],
            "F07",
        )

    @case_id("T1-F07-04")
    def test_T1_F07_04_send_sms_dual_sim_multipart(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(
            kt,
            [
                r"SmsManager",
                r"SubscriptionManager",
                r"divideMessage",
                r"sendMultipartTextMessage",
                r"SMS_SENT",
            ],
            "F07",
        )

    @case_id("T1-F07-05")
    def test_T1_F07_05_sms_sent_status_and_cache(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(
            kt,
            [
                r"RESULT_OK",
                r"sms_status",
            ],
            "F07",
        )
        q = pr.SmsQueueModel()
        q.record_outbound_send("out-1")
        st = q.finalize_outbound("out-1", True)
        self.assertEqual(st, {"t": "sms_status", "id": "out-1", "ok": True})

    @case_id("T1-F07-06")
    def test_T1_F07_06_ack_removes_from_pending_sms_json(self) -> None:
        kt = wa.require_file(self.REL, "F07")
        wa.require_all_patterns(kt, [r'"ack"', r"pending-sms\.json"], "F07")
        q = pr.SmsQueueModel()
        q.enqueue_incoming({"t": "sms", "id": "s1", "from": "+1", "body": "hi", "ts": 1, "sim": 0})
        self.assertEqual(len(q.drain_inflight()), 1)
        self.assertTrue(q.ack("s1"))
        self.assertEqual(json.loads(q.dump_json()), [])


@tier(1)
@feature("F08", "Call Signaling & Control")
class TestTier1F08CallSignaling(unittest.TestCase):
    INCALL_REL = "android/app/src/main/java/com/blebridge/android/call/BridgeInCallService.kt"
    MONITOR_REL = "android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt"

    @case_id("T1-F08-01")
    def test_T1_F08_01_incoming_ring_and_contact_lookup(self) -> None:
        incall = wa.require_file(self.INCALL_REL, "F08")
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(incall, [r"InCallService", r"onCallAdded"], "F08")
        wa.require_all_patterns(mon, [r'"ring"', r"STATE_RINGING|CALL_STATE_RINGING"], "F08")
        cm = pr.CallStateModel()
        self.assertEqual(cm.incoming_ring("c1", "+1555", "Alice"), {"t": "ring", "id": "c1", "num": "+1555", "name": "Alice"})

    @case_id("T1-F08-02")
    def test_T1_F08_02_active_connected_event(self) -> None:
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(mon, [r'"connected"', r"STATE_ACTIVE|CALL_STATE_OFFHOOK"], "F08")

    @case_id("T1-F08-03")
    def test_T1_F08_03_disconnected_end_event(self) -> None:
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(mon, [r'"end"', r"STATE_DISCONNECTED|CALL_STATE_IDLE"], "F08")

    @case_id("T1-F08-04")
    def test_T1_F08_04_dial_places_call_with_sim_account(self) -> None:
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(mon, [r"TelecomManager", r"placeCall", r"getCallCapablePhoneAccounts", r"tel:"], "F08")
        cm = pr.CallStateModel()
        ok, ev = cm.handle_dial({"t": "dial", "id": "d1", "to": "+15551234", "sim": 0})
        self.assertTrue(ok)
        self.assertEqual(ev["t"], "connected")

    @case_id("T1-F08-05")
    def test_T1_F08_05_answer_and_hangup_idempotency(self) -> None:
        incall = wa.require_file(self.INCALL_REL, "F08")
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns_combined(
            [mon, incall],
            [r"acceptRingingCall|answer\(|answerCall", r"endCall|disconnect\(|hangup"],
            "F08",
        )
        cm = pr.CallStateModel()
        cm.incoming_ring("c2", "+1555")
        self.assertEqual(cm.handle_answer({"t": "answer", "id": "c2"}), {"t": "connected", "id": "c2"})
        self.assertIsNone(cm.handle_answer({"t": "answer", "id": "c2"}))
        self.assertEqual(cm.handle_hangup({"t": "hangup", "id": "c2"}), {"t": "end", "id": "c2", "why": "local"})

    @case_id("T1-F08-06")
    def test_T1_F08_06_dtmf_tone_handling(self) -> None:
        incall = wa.require_file(self.INCALL_REL, "F08")
        mon = wa.require_file(self.MONITOR_REL, "F08")
        wa.require_all_patterns(incall, [r"playDtmfTone"], "F08")
        wa.require_all_patterns(mon, [r"dtmf"], "F08")
        cm = pr.CallStateModel()
        cm.incoming_ring("c3", "+1555")
        cm.handle_answer({"t": "answer", "id": "c3"})
        self.assertEqual(cm.handle_dtmf({"t": "dtmf", "d": "5"}), "5")


@tier(1)
@feature("F09", "ADB Wireless & Shell Audio")
class TestTier1F09AdbWirelessAndShellAudio(unittest.TestCase):
    ADB_REL = "android/app/src/main/java/com/blebridge/android/shell/AdbWirelessManager.kt"
    BRIDGE_REL = "android/app/src/main/java/com/blebridge/android/shell/ShellAudioBridge.kt"
    PROVIDER_REL = "android/app/src/main/java/com/blebridge/android/shell/ShellBinderProvider.kt"
    CODEC_REL = "android/app/src/main/java/com/blebridge/android/shell/AudioCodecPipeline.kt"
    AIDL_REL = "android/app/src/main/aidl/com/blebridge/android/shell/IShellAudioBridge.aidl"

    @case_id("T1-F09-01")
    def test_T1_F09_01_mdns_adb_service_discovery(self) -> None:
        kt = wa.require_file(self.ADB_REL, "F09")
        wa.require_all_patterns(
            kt,
            [
                r"NsdManager",
                r"_adb-tls-pairing\._tcp",
                r"_adb-tls-connect\._tcp",
            ],
            "F09",
        )

    @case_id("T1-F09-02")
    def test_T1_F09_02_tls_spake2_aes128gcm_pairing(self) -> None:
        kt = wa.require_file(self.ADB_REL, "F09")
        wa.require_all_patterns(
            kt,
            [
                r"exportKeyingMaterial",
                r"adb-label",
                r"adb pair client",
                r"adb pair server",
                r"adb pairing_auth aes-128-gcm key",
                r"8192",
            ],
            "F09",
        )
        # Verify AES-128-GCM 16-byte tag operation via crypto_bridge
        key16 = b"\x01" * 16
        iv12 = b"\x00" * 11 + b"\x01"
        peer_info = b"\x00" + b"TEST_RSA" + (b"\x00" * 8183)
        ct = cb.aes_128_gcm_encrypt(key16, iv12, peer_info)
        self.assertEqual(len(ct), 8192 + 16)
        self.assertEqual(cb.aes_128_gcm_decrypt(key16, iv12, ct), peer_info)

    @case_id("T1-F09-03")
    def test_T1_F09_03_shell_binder_provider_uid2000_attach(self) -> None:
        kt = wa.require_file(self.PROVIDER_REL, "F09")
        wa.require_all_patterns(
            kt,
            [
                r"ContentProvider",
                r'"attach"',
                r"2000",
                r"getCallingUid",
                r"IShellAudioBridge",
            ],
            "F09",
        )

    @case_id("T1-F09-04")
    def test_T1_F09_04_shell_audio_bridge_and_aidl_contract(self) -> None:
        aidl = wa.require_file(self.AIDL_REL, "F09")
        kt = wa.require_file(self.BRIDGE_REL, "F09")
        adb = wa.require_file(self.ADB_REL, "F09")
        wa.require_all_patterns(aidl, [r"interface\s+IShellAudioBridge", r"ParcelFileDescriptor"], "F09")
        wa.require_all_patterns(kt, [r"IShellAudioBridge"], "F09")
        wa.require_all_patterns_combined([kt, adb], [r"app_process"], "F09")

    @case_id("T1-F09-05")
    def test_T1_F09_05_audio_codec_pipeline_framing_and_ulaw(self) -> None:
        kt = wa.require_file(self.CODEC_REL, "F09")
        wa.require_all_patterns(kt, [r"0x00|ULAW|u-law", r"0x01|OPUS|Opus", r"LITTLE_ENDIAN"], "F09", flags=re.IGNORECASE)
        raw_frames = [b"\x7f\x80\xff\x00" * 40, b"\x55" * 160]
        pkt = pr.encode_audio_packet(513, pr.AUDIO_CODEC_ULAW, raw_frames)
        self.assertEqual(pkt[:4], b"\x01\x02\x00\x02")
        seq, codec, decoded = pr.decode_audio_packet(pkt)
        self.assertEqual((seq, codec, decoded), (513, pr.AUDIO_CODEC_ULAW, raw_frames))
        # G.711 u-law zero/positive/negative round-trip
        self.assertAlmostEqual(pr.ulaw_decode_sample(pr.ulaw_encode_sample(2000)), 2000, delta=128)
        self.assertAlmostEqual(pr.ulaw_decode_sample(pr.ulaw_encode_sample(-2000)), -2000, delta=128)

    @case_id("T1-F09-06")
    def test_T1_F09_06_audiorecord_audiotrack_fallback(self) -> None:
        kt = wa.require_file(self.BRIDGE_REL, "F09")
        wa.require_all_patterns(kt, [r"AudioRecord", r"AudioTrack"], "F09")


@tier(1)
@feature("F10", "Offline Dashboard UI (MainActivity.kt & QrCodeEncoder.kt)")
class TestTier1F10OfflineDashboardUi(unittest.TestCase):
    MAIN_REL = "android/app/src/main/java/com/blebridge/android/ui/MainActivity.kt"
    QR_REL = "android/app/src/main/java/com/blebridge/android/ui/QrCodeEncoder.kt"

    @case_id("T1-F10-01")
    def test_T1_F10_01_qr_encoder_offline_implementation(self) -> None:
        qr_kt = wa.require_file(self.QR_REL, "F10")
        wa.require_all_patterns(qr_kt, [r"Bitmap", r"encode|QR"], "F10")

    @case_id("T1-F10-02")
    def test_T1_F10_02_dashboard_pairing_and_link_status(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"BridgeService", r"QR|qr", r"status|Status"], "F10")

    @case_id("T1-F10-03")
    def test_T1_F10_03_adb_wireless_pairing_wizard_ui(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"AdbWireless|pairing|Wireless", r"6|code"], "F10", flags=re.IGNORECASE)

    @case_id("T1-F10-04")
    def test_T1_F10_04_service_controls_and_test_call_trigger(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"startForegroundService|startService", r"stopService", r"Call|call"], "F10")

    @case_id("T1-F10-05")
    def test_T1_F10_05_ui_resources_100pct_offline(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.assert_clean_code_file(kt, "F10")

    @case_id("T1-F10-06")
    def test_T1_F10_06_lifecycle_and_qr_state_consistency(self) -> None:
        kt = wa.require_file(self.MAIN_REL, "F10")
        wa.require_all_patterns(kt, [r"onCreate", r"onResume|onStart|onDestroy"], "F10")


@tier(1)
@feature("F11", "iOS Companion Starter Module (ble-bridge/ios-companion/)")
class TestTier1F11IosCompanion(unittest.TestCase):
    PKG_REL = "ios-companion/Package.swift"
    CRYPTO_REL = "ios-companion/Sources/BridgeCrypto.swift"
    CLIENT_REL = "ios-companion/Sources/BleBridgeClient.swift"
    TESTS_REL = "ios-companion/Tests/BridgeVectorTests.swift"

    @case_id("T1-F11-01")
    def test_T1_F11_01_package_swift_offline_targets_only(self) -> None:
        pkg = wa.require_file(self.PKG_REL, "F11")
        wa.audit_swift_syntax(pkg, "F11")
        wa.require_all_patterns(pkg, [r"swift-tools-version", r"Package\s*\(", r"\.iOS"], "F11")
        wa.assert_absent_patterns(pkg, [r"dependencies\s*:\s*\[[^\]]*\.package\s*\("], "F11", multiline=True)

    @case_id("T1-F11-02")
    def test_T1_F11_02_bridge_crypto_swift_pairing_and_kdf(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.require_all_patterns(
            sw,
            [
                r"import\s+CryptoKit",
                r"P256\.KeyAgreement",
                r"bridgepair:v1:",
                r"bridge-v1",
                r'"bridge"',
                r"HMAC<SHA256>|HMAC",
            ],
            "F11",
        )
        vectors = wa.load_test_vectors("F11")
        _verify_single_vector_bundle(vectors, "F11")

    @case_id("T1-F11-03")
    def test_T1_F11_03_bridge_crypto_swift_aes_gcm_and_deflate(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        client = wa.require_file(self.CLIENT_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.audit_swift_syntax(client, "F11")
        wa.require_all_patterns(sw, [r"AES\.GCM"], "F11")
        wa.require_all_patterns_combined(
            [sw, client],
            [r"Compression|COMPRESSION_ZLIB|zlib", r'"xb"', r'"z"'],
            "F11",
        )

    @case_id("T1-F11-04")
    def test_T1_F11_04_bridge_crypto_swift_antireplay_rules(self) -> None:
        sw = wa.require_file(self.CRYPTO_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.require_all_patterns(sw, [r"UInt64", r"<<|>>", r"AES\.GCM\.open"], "F11")

    @case_id("T1-F11-05")
    def test_T1_F11_05_ble_bridge_client_uuids_and_frag(self) -> None:
        sw = wa.require_file(self.CLIENT_REL, "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.require_all_patterns(
            sw,
            [
                r"import\s+CoreBluetooth",
                re.escape(pr.SERVICE_UUID),
                re.escape(pr.CONTROL_CHAR_UUID),
                re.escape(pr.AUDIO_CHAR_UUID),
                r'"frag"',
                r"130",
                r"512",
            ],
            "F11",
            flags=re.IGNORECASE,
        )

    @case_id("T1-F11-06")
    def test_T1_F11_06_ios_models_and_vector_tests(self) -> None:
        sw_client = wa.require_file(self.CLIENT_REL, "F11")
        sw_tests = wa.require_file(self.TESTS_REL, "F11")
        wa.audit_swift_syntax(sw_client, "F11")
        wa.audit_swift_syntax(sw_tests, "F11")
        wa.require_all_patterns(sw_client, [r"CallEvent", r"SmsMessage"], "F11")
        wa.require_all_patterns(sw_tests, [r"XCTest|Testing", r"func\s+test"], "F11")
        vectors = wa.load_test_vectors("F11")
        wa.assert_swift_references_vectors(sw_tests, vectors, "F11")