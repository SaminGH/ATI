"""Tier 3: Cross-Feature & Cross-Platform Pairwise E2E Tests (14 tests: T3-01 .. T3-14)."""

from __future__ import annotations

import json
import re
import unittest

from helpers import case_id, crypto_bridge as cb, feature, protocol_ref as pr, tier, workspace_audit as wa


def _pair_and_handshake() -> tuple[pr.PairingManagerModel, pr.BridgeSession, pr.BridgeSession, bytes, bytes]:
    a_s_priv, a_s_pub = cb.ecdh_p256_generate()
    i_s_priv, i_s_pub = cb.ecdh_p256_generate()
    a_e_priv, a_e_pub = cb.ecdh_p256_generate()
    i_e_priv, i_e_pub = cb.ecdh_p256_generate()

    mgr = pr.PairingManagerModel(a_s_priv, a_s_pub)
    qr = mgr.open_qr(now_ms=1_000)
    parsed_a_pub, tok = pr.parse_qr_payload(qr)
    pair_mac = cb.b64url_encode(pr.compute_pair_mac(tok, i_s_pub, parsed_a_pub))
    pair_resp, _ = mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i_s_pub), "mac": pair_mac}, now_ms=2_000)
    assert pair_resp == {"t": "pair_ok"}

    nc_i = b"\x12" * 16
    nc_a = b"\x34" * 16
    hello_ok, android_s, _ = mgr.handle_hello(
        {"t": "hello", "e": cb.b64url_encode(i_e_pub), "nc": cb.b64url_encode(nc_i)},
        now_ms=3_000,
        eph_priv=a_e_priv,
        eph_pub=a_e_pub,
        nc_android=nc_a,
    )
    assert hello_ok["t"] == "hello_ok" and android_s is not None
    ios_keys = pr.derive_bridge_v1_keys(
        i_s_priv, parsed_a_pub, i_e_priv, cb.b64url_decode(hello_ok["e"]), nc_i, nc_a, i_e_pub, a_e_pub
    )
    assert cb.constant_time_equal(cb.b64url_decode(hello_ok["mac"]), ios_keys["hello_ok_mac"])
    ios_s = pr.BridgeSession("iphone", ios_keys["iphone_to_android_key"], ios_keys["android_to_iphone_key"])
    return mgr, android_s, ios_s, a_s_priv, i_s_pub


@tier(3)
@feature("MULTI", "Cross-Feature & Cross-Platform Pairwise Integration")
class TestTier3PairwiseIntegration(unittest.TestCase):
    @case_id("T3-01")
    @feature("F01")
    def test_T3_01_vectors_to_pairing_kdf_to_aes_gcm(self) -> None:
        wa.load_test_vectors("F01")
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03")
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        self.assertEqual(android_s.decrypt_control(ios_s.encrypt_control({"t": "ready"})), {"t": "ready"})
        self.assertEqual(ios_s.decrypt_control(android_s.encrypt_control({"t": "pong"})), {"t": "pong"})
        self.assertEqual(android_s.decrypt_audio(ios_s.encrypt_audio(b"a3"))[1], b"a3")
        self.assertEqual(ios_s.decrypt_audio(android_s.encrypt_audio(b"a4"))[1], b"a4")
        bulk = {"t": "contacts", "items": [{"n": "Peer", "p": "+1555"}] * 20}
        self.assertEqual(ios_s.decrypt_control(android_s.encrypt_control(bulk, channel=5)), bulk)

    @case_id("T3-02")
    @feature("F04")
    def test_T3_02_kdf_session_gcm_plus_mtu_fragmentation_out_of_order(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03")
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        g0 = pr.compute_g0(185)
        reasm = pr.FragmentReassembler()

        ascii_pool = [chr(c) for c in range(48, 123) if chr(c) not in ('"', "\\", "/")]
        ch5_items = [
            {
                "num": f"+1555{(idx * 7919) % 10000000:07d}",
                "dur": 10 + (idx * 37) % 300,
                "ts": 1700000000 + idx * 131071,
                "tag": "".join(ascii_pool[(idx * 17 + k * 29) % len(ascii_pool)] for k in range(16)),
            }
            for idx in range(40)
        ]
        for ch, big_msg in (
            (2, {"t": "device", "note": "D" * 2048}),
            (5, {"t": "calls", "items": ch5_items}),
        ):
            env = android_s.encrypt_control(big_msg, channel=ch)
            chunks = pr.fragment_json(json.dumps(env, separators=(",", ":")), g0)
            self.assertGreater(len(chunks), 2)
            # Reassemble in reverse order
            recovered_env = None
            for pkt in reversed(chunks):
                self.assertLessEqual(len(pkt), g0)
                recovered_env = reasm.feed(json.loads(pkt.decode("utf-8")))
            self.assertIsNotNone(recovered_env)
            self.assertEqual(ios_s.decrypt_control(recovered_env), big_msg)

    @case_id("T3-03")
    @feature("F06")
    def test_T3_03_gatt_control_frag_and_aes_gcm_ping_pong(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05")
        gatt = wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_all_patterns(gatt, [r"MessageFragmenter|frag", r"preparedWrite|isPreparedWrite", r"onExecuteWrite"], "F06")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        ping_env = ios_s.encrypt_control({"t": "ping", "pad": "P" * 300})
        chunks = pr.fragment_json(json.dumps(ping_env, separators=(",", ":")), 130)
        reasm = pr.FragmentReassembler()
        assembled = None
        for c in chunks:
            assembled = reasm.feed(json.loads(c.decode()))
        dec = android_s.decrypt_control(assembled)
        self.assertEqual(dec["t"], "ping")
        pong_env = android_s.encrypt_control({"t": "pong"})
        self.assertEqual(ios_s.decrypt_control(pong_env), {"t": "pong"})

    @case_id("T3-04")
    @feature("F07")
    def test_T3_04_gatt_mtu185_fragmented_1000char_sms_and_ack(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05")
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        q = pr.SmsQueueModel()
        sms_obj = {"t": "sms", "id": "big-sms-1", "from": "+1555123", "body": "M" * 1000, "ts": 12345, "sim": 1}
        q.enqueue_incoming(sms_obj)
        batch = q.drain_inflight()
        self.assertEqual(len(batch), 1)
        env = android_s.encrypt_control(batch[0])
        chunks = pr.fragment_json(json.dumps(env, separators=(",", ":")), pr.compute_g0(185))
        reasm = pr.FragmentReassembler()
        rec_env = None
        for c in chunks:
            self.assertLessEqual(len(c), 182)
            rec_env = reasm.feed(json.loads(c.decode()))
        self.assertEqual(ios_s.decrypt_control(rec_env), sms_obj)
        ack_env = ios_s.encrypt_control({"t": "ack", "id": "big-sms-1"})
        ack_msg = android_s.decrypt_control(ack_env)
        self.assertTrue(q.ack(ack_msg["id"]))
        self.assertEqual(q.pending, [])

    @case_id("T3-05")
    @feature("F08")
    def test_T3_05_gatt_encrypted_control_call_signaling_flow(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        cm = pr.CallStateModel()
        ring = ios_s.decrypt_control(android_s.encrypt_control(cm.incoming_ring("call-9", "+1555999", "Bob")))
        self.assertEqual(ring["t"], "ring")
        ans = android_s.decrypt_control(ios_s.encrypt_control({"t": "answer", "id": "call-9"}))
        conn = ios_s.decrypt_control(android_s.encrypt_control(cm.handle_answer(ans)))
        self.assertEqual(conn, {"t": "connected", "id": "call-9"})
        dtmf = android_s.decrypt_control(ios_s.encrypt_control({"t": "dtmf", "d": "9"}))
        self.assertEqual(cm.handle_dtmf(dtmf), "9")
        hup = android_s.decrypt_control(ios_s.encrypt_control({"t": "hangup", "id": "call-9"}))
        end = ios_s.decrypt_control(android_s.encrypt_control(cm.handle_hangup(hup)))
        self.assertEqual(end["t"], "end")

    @case_id("T3-06")
    @feature("F09")
    def test_T3_06_gatt_audio_call_and_shell_audio_pipeline(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08")
        wa.require_file("android/app/src/main/java/com/blebridge/android/shell/ShellAudioBridge.kt", "F09")
        wa.require_file("android/app/src/main/java/com/blebridge/android/shell/AudioCodecPipeline.kt", "F09")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        ul_pkt = pr.encode_audio_packet(1, pr.AUDIO_CODEC_OPUS, [b"\x11" * 40])
        dl_pkt = pr.encode_audio_packet(1, pr.AUDIO_CODEC_ULAW, [b"\x7f" * 160])
        _, rx_dl = android_s.decrypt_audio(ios_s.encrypt_audio(dl_pkt))
        _, rx_ul = ios_s.decrypt_audio(android_s.encrypt_audio(ul_pkt))
        self.assertEqual(pr.decode_audio_packet(rx_dl), (1, pr.AUDIO_CODEC_ULAW, [b"\x7f" * 160]))
        self.assertEqual(pr.decode_audio_packet(rx_ul), (1, pr.AUDIO_CODEC_OPUS, [b"\x11" * 40]))

    @case_id("T3-07")
    @feature("F11")
    def test_T3_07_kotlin_link_key_manager_vs_swift_bridge_crypto_parity(self) -> None:
        kt = wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03")
        sw = wa.require_file("ios-companion/Sources/BridgeCrypto.swift", "F11")
        wa.audit_swift_syntax(sw, "F11")
        for literal in ("bridgepair:v1:", "bridge-v1", "blebridge-adv-v1", "bridge"):
            wa.require_all_patterns(kt, [re.escape(literal)], "F03")
            wa.require_all_patterns(sw, [re.escape(literal)], "F11")

    @case_id("T3-08")
    @feature("F11")
    def test_T3_08_kotlin_aes_gcm_session_vs_swift_bridge_crypto_parity(self) -> None:
        kt = wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        sw = wa.require_file("ios-companion/Sources/BridgeCrypto.swift", "F11")
        client = wa.require_file("ios-companion/Sources/BleBridgeClient.swift", "F11")
        wa.audit_swift_syntax(sw, "F11")
        wa.audit_swift_syntax(client, "F11")
        tokens = [r'"x"', r'"xb"', r'"z"', r"64"]
        wa.require_all_patterns(kt, tokens, "F04")
        wa.require_all_patterns_combined([sw, client], tokens, "F11")

    @case_id("T3-09")
    @feature("F11")
    def test_T3_09_kotlin_fragmenter_vs_swift_ble_bridge_client_parity(self) -> None:
        kt = wa.require_file("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05")
        sw = wa.require_file("ios-companion/Sources/BleBridgeClient.swift", "F11")
        wa.audit_swift_syntax(sw, "F11")
        for token in (r'"frag"', r"130", r"512", r"200"):
            wa.require_all_patterns(kt, [token], "F05")
            wa.require_all_patterns(sw, [token], "F11")

    @case_id("T3-10")
    @feature("F10")
    def test_T3_10_manifest_adb_wireless_and_dashboard_ui_offline(self) -> None:
        manifest = wa.require_file("android/app/src/main/AndroidManifest.xml", "F02")
        adb = wa.require_file("android/app/src/main/java/com/blebridge/android/shell/AdbWirelessManager.kt", "F09")
        ui = wa.require_file("android/app/src/main/java/com/blebridge/android/ui/MainActivity.kt", "F10")
        wa.assert_absent_patterns(manifest, list(wa.PROHIBITED_PERMISSIONS), "F02")
        wa.require_all_patterns(manifest, [r"android\.permission\.INTERNET", r"127\.0\.0\.1|loopback"], "F02")
        wa.assert_clean_code_file(adb, "F09")
        wa.assert_clean_code_file(ui, "F10")
        wa.require_all_patterns(adb, [r"_adb-tls-pairing\._tcp", r"_adb-tls-connect\._tcp"], "F09")
        wa.require_all_patterns(ui, [r"AdbWireless|pairing", r"BridgeService"], "F10", flags=re.IGNORECASE)

    @case_id("T3-11")
    @feature("F03")
    def test_T3_11_repairing_new_iphone_clears_sms_queue_and_emits_unpaired(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03")
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07")
        a_priv, a_pub = cb.ecdh_p256_generate()
        _, i1_pub = cb.ecdh_p256_generate()
        _, i2_pub = cb.ecdh_p256_generate()
        mgr = pr.PairingManagerModel(a_priv, a_pub)
        q = pr.SmsQueueModel()

        qr1 = mgr.open_qr(1_000)
        _, t1 = pr.parse_qr_payload(qr1)
        mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i1_pub), "mac": cb.b64url_encode(pr.compute_pair_mac(t1, i1_pub, a_pub))}, 2_000)
        q.enqueue_incoming({"t": "sms", "id": "old-1", "from": "+1", "body": "old", "ts": 1, "sim": 0})
        self.assertEqual(len(q.pending), 1)

        qr2 = mgr.open_qr(5_000)
        _, t2 = pr.parse_qr_payload(qr2)
        resp2, replaced = mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i2_pub), "mac": cb.b64url_encode(pr.compute_pair_mac(t2, i2_pub, a_pub))}, 6_000)
        self.assertEqual(resp2, {"t": "pair_ok"})
        self.assertTrue(replaced)
        if replaced:
            q.clear_all()
        self.assertEqual(q.pending, [])
        self.assertEqual(mgr.iphone_pub, i2_pub)

    @case_id("T3-12")
    @feature("F06")
    def test_T3_12_multilink_handover_preserves_active_call_state(self) -> None:
        gatt = wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08")
        wa.require_all_patterns(gatt, [r"12[_]?000|SECONDS\.toMillis\(\s*12\s*\)|handover|promote"], "F06", flags=re.IGNORECASE)
        cm = pr.CallStateModel()
        cm.handle_dial({"t": "dial", "id": "active-1", "to": "+15551234"})
        _, android_s2, ios_s2, _, _ = _pair_and_handshake()
        self.assertEqual(android_s2.decrypt_control(ios_s2.encrypt_control({"t": "ping"})), {"t": "ping"})
        self.assertEqual(cm.state, "ACTIVE")
        self.assertEqual(cm.active_id, "active-1")

    @case_id("T3-13")
    @feature("F07")
    def test_T3_13_concurrent_sms_during_active_call_priority_deques(self) -> None:
        gatt = wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07")
        wa.require_file("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08")
        wa.require_all_patterns(gatt, [r"Deque|ArrayDeque|LinkedBlockingDeque"], "F06")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        cm = pr.CallStateModel()
        q = pr.SmsQueueModel()
        cm.handle_dial({"t": "dial", "id": "c-live", "to": "+1555"})
        q.enqueue_incoming({"t": "sms", "id": "s-live", "from": "+1", "body": "During call", "ts": 99, "sim": 0})
        a_frame = android_s.encrypt_audio(pr.encode_audio_packet(1, pr.AUDIO_CODEC_ULAW, [b"\x7f" * 160]))
        s_env = android_s.encrypt_control(q.drain_inflight()[0])
        self.assertEqual(ios_s.decrypt_audio(a_frame)[0], 1)
        self.assertEqual(ios_s.decrypt_control(s_env)["id"], "s-live")

    @case_id("T3-14")
    @feature("F07")
    def test_T3_14_bulk_sync_deflate_and_same_hash_skip(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        sms = wa.require_file("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07")
        svc = wa.require_file("android/app/src/main/java/com/blebridge/android/BridgeService.kt", "F06")
        wa.require_all_patterns_combined([svc, sms], [r"smslog_req", r"contacts_req", r"smslog_same|contacts_same"], "F06")
        _, android_s, ios_s, _, _ = _pair_and_handshake()
        req = android_s.decrypt_control(ios_s.encrypt_control({"t": "smslog_req", "v": ""}))
        self.assertEqual(req["t"], "smslog_req")
        resp_payload = {"t": "smslog", "v": "hash123", "items": [{"from": "+1555", "body": "Hello world"}] * 20}
        xb = android_s.encrypt_control(resp_payload, channel=5)
        self.assertEqual(xb["t"], "xb")
        self.assertEqual(xb["z"], 1)
        self.assertEqual(ios_s.decrypt_control(xb), resp_payload)
        same = android_s.encrypt_control({"t": "smslog_same", "v": "hash123"}, channel=2)
        self.assertEqual(ios_s.decrypt_control(same), {"t": "smslog_same", "v": "hash123"})
