"""Tier 4: Real-World End-to-End Application Scenarios (7 tests: T4-01 .. T4-07)."""

from __future__ import annotations

import json
import re
import unittest

from helpers import case_id, crypto_bridge as cb, feature, protocol_ref as pr, tier, workspace_audit as wa


def _full_pair_and_handshake(
    now_ms: int = 1_000,
) -> tuple[pr.PairingManagerModel, pr.BridgeSession, pr.BridgeSession, bytes, bytes, bytes, bytes]:
    a_s_priv, a_s_pub = cb.ecdh_p256_generate()
    i_s_priv, i_s_pub = cb.ecdh_p256_generate()
    a_e_priv, a_e_pub = cb.ecdh_p256_generate()
    i_e_priv, i_e_pub = cb.ecdh_p256_generate()

    mgr = pr.PairingManagerModel(a_s_priv, a_s_pub)
    qr = mgr.open_qr(now_ms=now_ms)
    parsed_a_pub, tok = pr.parse_qr_payload(qr)
    mac = cb.b64url_encode(pr.compute_pair_mac(tok, i_s_pub, parsed_a_pub))
    resp, _ = mgr.handle_pair({"t": "pair", "pub": cb.b64url_encode(i_s_pub), "mac": mac}, now_ms=now_ms + 500)
    assert resp == {"t": "pair_ok"}

    nc_i = b"\xa1" * 16
    nc_a = b"\xb2" * 16
    hello_ok, a_sess, _ = mgr.handle_hello(
        {"t": "hello", "e": cb.b64url_encode(i_e_pub), "nc": cb.b64url_encode(nc_i)},
        now_ms=now_ms + 1_000,
        eph_priv=a_e_priv,
        eph_pub=a_e_pub,
        nc_android=nc_a,
    )
    assert hello_ok["t"] == "hello_ok" and a_sess is not None
    keys = pr.derive_bridge_v1_keys(
        i_s_priv, parsed_a_pub, i_e_priv, cb.b64url_decode(hello_ok["e"]), nc_i, nc_a, i_e_pub, a_e_pub
    )
    assert cb.constant_time_equal(cb.b64url_decode(hello_ok["mac"]), keys["hello_ok_mac"])
    i_sess = pr.BridgeSession("iphone", keys["iphone_to_android_key"], keys["android_to_iphone_key"])
    return mgr, a_sess, i_sess, a_s_priv, a_s_pub, i_s_priv, i_s_pub


@tier(4)
@feature("MULTI", "Real-World End-to-End Scenarios")
class TestTier4Scenarios(unittest.TestCase):
    @case_id("T4-01")
    @feature("F08")
    def test_T4_01_full_offline_call_lifecycle(self) -> None:
        for rel, feat in (
            ("android/app/src/main/java/com/blebridge/android/BridgeService.kt", "F06"),
            ("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03"),
            ("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04"),
            ("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05"),
            ("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06"),
            ("android/app/src/main/java/com/blebridge/android/call/BridgeInCallService.kt", "F08"),
            ("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08"),
            ("android/app/src/main/java/com/blebridge/android/shell/ShellAudioBridge.kt", "F09"),
            ("android/app/src/main/java/com/blebridge/android/shell/AudioCodecPipeline.kt", "F09"),
        ):
            wa.require_file(rel, feat)

        _, a_sess, i_sess, _, _, _, _ = _full_pair_and_handshake()
        cm = pr.CallStateModel()

        # Ready handshake
        self.assertEqual(a_sess.decrypt_control(i_sess.encrypt_control({"t": "ready"})), {"t": "ready"})
        # Incoming call ring
        ring_msg = i_sess.decrypt_control(a_sess.encrypt_control(cm.incoming_ring("call-101", "+15550101", "Alice")))
        self.assertEqual(ring_msg, {"t": "ring", "id": "call-101", "num": "+15550101", "name": "Alice"})
        # iPhone answers
        ans = a_sess.decrypt_control(i_sess.encrypt_control({"t": "answer", "id": "call-101"}))
        conn = i_sess.decrypt_control(a_sess.encrypt_control(cm.handle_answer(ans)))
        self.assertEqual(conn, {"t": "connected", "id": "call-101"})

        # Bidirectional encrypted voice frames (Ch4 Android -> iOS, Ch3 iOS -> Android)
        for seq in range(5):
            ul_raw = pr.encode_audio_packet(seq, pr.AUDIO_CODEC_OPUS, [bytes([seq + 1]) * 40])
            dl_raw = pr.encode_audio_packet(seq, pr.AUDIO_CODEC_ULAW, [bytes([0x7F - seq]) * 160])
            _, dec_ul = i_sess.decrypt_audio(a_sess.encrypt_audio(ul_raw))
            _, dec_dl = a_sess.decrypt_audio(i_sess.encrypt_audio(dl_raw))
            self.assertEqual(pr.decode_audio_packet(dec_ul), (seq, pr.AUDIO_CODEC_OPUS, [bytes([seq + 1]) * 40]))
            self.assertEqual(pr.decode_audio_packet(dec_dl), (seq, pr.AUDIO_CODEC_ULAW, [bytes([0x7F - seq]) * 160]))

        # DTMF '1' & Hangup
        dtmf_cmd = a_sess.decrypt_control(i_sess.encrypt_control({"t": "dtmf", "d": "1"}))
        self.assertEqual(cm.handle_dtmf(dtmf_cmd), "1")
        hup_cmd = a_sess.decrypt_control(i_sess.encrypt_control({"t": "hangup", "id": "call-101"}))
        end_ev = i_sess.decrypt_control(a_sess.encrypt_control(cm.handle_hangup(hup_cmd)))
        self.assertEqual(end_ev["t"], "end")
        self.assertEqual(cm.state, "IDLE")

    @case_id("T4-02")
    @feature("F07")
    def test_T4_02_dual_sim_multipart_sms_and_offline_queue_resilience(self) -> None:
        for rel, feat in (
            ("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03"),
            ("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04"),
            ("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05"),
            ("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06"),
            ("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07"),
        ):
            wa.require_file(rel, feat)

        q = pr.SmsQueueModel()
        # 8 incoming SMS while BLE disconnected (including 450-char Unicode multipart on SIM 0 & SIM 1)
        for i in range(8):
            body = ("پیام چندبخشی 📱 " * 30) if i in (2, 7) else f"Offline msg {i}"
            q.enqueue_incoming({"t": "sms", "id": f"off-{i}", "from": f"+1555000{i}", "body": body, "ts": 1000 + i, "sim": i % 2})
        persisted = q.dump_json()

        # Reconnect & reload pending-sms.json
        q2 = pr.SmsQueueModel()
        q2.load_json(persisted)
        _, a_sess, i_sess, _, _, _, _ = _full_pair_and_handshake()
        g0 = pr.compute_g0(185)
        reasm = pr.FragmentReassembler()

        batch1 = q2.drain_inflight()
        self.assertEqual(len(batch1), 6)
        for item in batch1:
            env = a_sess.encrypt_control(item)
            chunks = pr.fragment_json(json.dumps(env, separators=(",", ":"), ensure_ascii=False), g0)
            rec = None
            for c in chunks:
                self.assertLessEqual(len(c), g0)
                rec = reasm.feed(json.loads(c.decode("utf-8"))) if len(chunks) > 1 else json.loads(c.decode("utf-8"))
            self.assertEqual(i_sess.decrypt_control(rec), item)
            ack = a_sess.decrypt_control(i_sess.encrypt_control({"t": "ack", "id": item["id"]}))
            self.assertTrue(q2.ack(ack["id"]))

        batch2 = q2.drain_inflight()
        self.assertEqual(len(batch2), 2)
        for item in batch2:
            self.assertEqual(i_sess.decrypt_control(a_sess.encrypt_control(item)), item)
            q2.ack(item["id"])
        self.assertEqual(json.loads(q2.dump_json()), [])

        # Outbound multipart send_sms on SIM 1 + duplicate replay returns cached ok:true
        send_cmd = a_sess.decrypt_control(i_sess.encrypt_control({"t": "send_sms", "id": "tx-1", "to": "+1555", "body": "X" * 350, "sim": 1}))
        self.assertIsNotNone(q2.record_outbound_send(send_cmd["id"]))
        st = i_sess.decrypt_control(a_sess.encrypt_control(q2.finalize_outbound("tx-1", True)))
        self.assertEqual(st, {"t": "sms_status", "id": "tx-1", "ok": True})
        self.assertEqual(q2.record_outbound_send("tx-1"), {"t": "sms_status", "id": "tx-1", "ok": True})

    @case_id("T4-03")
    @feature("F03")
    def test_T4_03_repairing_and_forgotten_device_handover(self) -> None:
        for rel, feat in (
            ("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03"),
            ("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04"),
            ("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06"),
            ("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07"),
            ("android/app/src/main/java/com/blebridge/android/ui/MainActivity.kt", "F10"),
        ):
            wa.require_file(rel, feat)

        mgr, _, _, _, a_s_pub, i1_s_priv, _ = _full_pair_and_handshake(now_ms=1_000)
        q = pr.SmsQueueModel()
        q.enqueue_incoming({"t": "sms", "id": "old-sms", "from": "+1", "body": "old", "ts": 1, "sim": 0})

        # Forget iPhone A
        mgr.forget(now_ms=5_000)
        ae_priv, ae_pub = cb.ecdh_p256_generate()
        ie_priv, ie_pub = cb.ecdh_p256_generate()
        nc_i, nc_a = b"\x01" * 16, b"\x02" * 16
        hello_ok, a_sess_f, is_forgotten = mgr.handle_hello(
            {"t": "hello", "e": cb.b64url_encode(ie_pub), "nc": cb.b64url_encode(nc_i)},
            now_ms=6_000,
            eph_priv=ae_priv,
            eph_pub=ae_pub,
            nc_android=nc_a,
        )
        self.assertEqual(hello_ok["t"], "hello_ok")
        self.assertTrue(is_forgotten)
        assert a_sess_f is not None
        i1_keys = pr.derive_bridge_v1_keys(i1_s_priv, a_s_pub, ie_priv, ae_pub, nc_i, nc_a, ie_pub, ae_pub)
        i1_sess = pr.BridgeSession("iphone", i1_keys["iphone_to_android_key"], i1_keys["android_to_iphone_key"])
        self.assertEqual(a_sess_f.decrypt_control(i1_sess.encrypt_control({"t": "ready"})), {"t": "ready"})
        unpaired = i1_sess.decrypt_control(a_sess_f.encrypt_control({"t": "unpaired"}))
        self.assertEqual(unpaired, {"t": "unpaired"})

        # Pair new iPhone B
        _, i2_pub = cb.ecdh_p256_generate()
        qr2 = mgr.open_qr(now_ms=10_000)
        _, tok2 = pr.parse_qr_payload(qr2)
        pair2, replaced = mgr.handle_pair(
            {"t": "pair", "pub": cb.b64url_encode(i2_pub), "mac": cb.b64url_encode(pr.compute_pair_mac(tok2, i2_pub, a_s_pub))},
            now_ms=11_000,
        )
        self.assertEqual(pair2, {"t": "pair_ok"})
        q.clear_all()
        self.assertEqual(q.pending, [])
        self.assertEqual(mgr.iphone_pub, i2_pub)

    @case_id("T4-04")
    @feature("F09")
    def test_T4_04_adb_wireless_shell_audio_and_live_fallback(self) -> None:
        wa.require_file("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06")
        wa.require_file("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08")
        adb = wa.require_file("android/app/src/main/java/com/blebridge/android/shell/AdbWirelessManager.kt", "F09")
        bridge = wa.require_file("android/app/src/main/java/com/blebridge/android/shell/ShellAudioBridge.kt", "F09")
        provider = wa.require_file("android/app/src/main/java/com/blebridge/android/shell/ShellBinderProvider.kt", "F09")
        aidl = wa.require_file("android/app/src/main/aidl/com/blebridge/android/shell/IShellAudioBridge.aidl", "F09")
        ui = wa.require_file("android/app/src/main/java/com/blebridge/android/ui/MainActivity.kt", "F10")

        wa.require_all_patterns(adb, [r"_adb-tls-pairing\._tcp", r"_adb-tls-connect\._tcp", r"adb-label"], "F09")
        wa.require_all_patterns(provider, [r"2000", r'"attach"'], "F09")
        wa.require_all_patterns(aidl, [r"IShellAudioBridge", r"ParcelFileDescriptor"], "F09")
        wa.require_all_patterns(bridge, [r"AudioRecord", r"AudioTrack", r"IShellAudioBridge"], "F09")
        wa.require_all_patterns(ui, [r"AdbWireless|pairing"], "F10", flags=re.IGNORECASE)

        # Verify status event framing after fallback activation
        _, a_sess, i_sess, _, _, _, _ = _full_pair_and_handshake()
        status_env = a_sess.encrypt_control({"t": "status", "audio": True, "err": "shell fallback active"})
        self.assertEqual(i_sess.decrypt_control(status_env), {"t": "status", "audio": True, "err": "shell fallback active"})

    @case_id("T4-05")
    @feature("F02")
    def test_T4_05_full_build_to_apk_and_kotlin_swift_vector_parity(self) -> None:
        wa.require_file("docs/BLE_AES_PROTOCOL.md", "F01")
        vectors = wa.load_test_vectors("F01")
        test_res = wa.run_gradle_test("F02")
        self.assertGreater(test_res.tests_total, 0)
        apk = wa.run_gradle_assemble_debug("F02")
        wa.inspect_apk(apk, "F02")

        kt_lkm = wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/LinkKeyManager.kt", "F03")
        kt_aes = wa.require_file("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04")
        sw_pkg = wa.require_file("ios-companion/Package.swift", "F11")
        sw_crypto = wa.require_file("ios-companion/Sources/BridgeCrypto.swift", "F11")
        sw_client = wa.require_file("ios-companion/Sources/BleBridgeClient.swift", "F11")
        sw_tests = wa.require_file("ios-companion/Tests/BridgeVectorTests.swift", "F11")

        for sw in (sw_pkg, sw_crypto, sw_client, sw_tests):
            wa.audit_swift_syntax(sw, "F11")
        for token in ("bridgepair:v1:", "bridge-v1", "blebridge-adv-v1"):
            wa.require_all_patterns(kt_lkm, [re.escape(token)], "F03")
            wa.require_all_patterns(sw_crypto, [re.escape(token)], "F11")
        wa.require_all_patterns(kt_aes, [r'"xb"', r'"z"'], "F04")
        wa.require_all_patterns_combined([sw_crypto, sw_client], [r'"xb"', r'"z"'], "F11")
        wa.assert_swift_references_vectors(sw_tests, vectors, "F11")
        self.assertIn("bridgepair:v1:", json.dumps(vectors))

    @case_id("T4-06")
    @feature("F02")
    def test_T4_06_whole_project_offline_security_and_commercial_isolation_audit(self) -> None:
        root = wa.get_ble_bridge_root()
        wa.require_dir("docs", "F01")
        wa.require_dir("android", "F02")
        wa.require_dir("ios-companion", "F11")
        scanned = wa.scan_tree_for_prohibited(root, "F02", include_docs=True)
        self.assertGreaterEqual(len(scanned), 15, f"Expected >= 15 audited project files, found {len(scanned)}")
        apk = wa.run_gradle_assemble_debug("F02")
        wa.inspect_apk(apk, "F02")

    @case_id("T4-07")
    @feature("F04")
    def test_T4_07_sustained_high_load_concurrency_and_antireplay_stress(self) -> None:
        for rel, feat in (
            ("android/app/src/main/java/com/blebridge/android/crypto/AesGcmSession.kt", "F04"),
            ("android/app/src/main/java/com/blebridge/android/ble/MessageFragmenter.kt", "F05"),
            ("android/app/src/main/java/com/blebridge/android/ble/BleGattBridgeServer.kt", "F06"),
            ("android/app/src/main/java/com/blebridge/android/sms/SmsBridgeManager.kt", "F07"),
            ("android/app/src/main/java/com/blebridge/android/call/CallStateMonitor.kt", "F08"),
        ):
            wa.require_file(rel, feat)

        _, a_sess, i_sess, _, _, _, _ = _full_pair_and_handshake()

        # 500 Ch3 & Ch4 audio frames with out-of-order jitter + replay/tamper injection
        ch3_frames = [i_sess.encrypt_audio(pr.encode_audio_packet(c & 0xFFFF, pr.AUDIO_CODEC_ULAW, [bytes([c & 0xFF]) * 40]), counter_override=c) for c in range(1, 501)]
        ch4_frames = [a_sess.encrypt_audio(pr.encode_audio_packet(c & 0xFFFF, pr.AUDIO_CODEC_OPUS, [bytes([c & 0xFF]) * 20]), counter_override=c) for c in range(1, 501)]

        # Reorder in blocks of 16 (max jitter <= 15 < 64)
        reordered_indices = []
        for base in range(0, 500, 16):
            block = list(range(base, min(base + 16, 500)))
            reordered_indices.extend(reversed(block))

        for step, idx in enumerate(reordered_indices):
            c3, pt3 = a_sess.decrypt_audio(ch3_frames[idx])
            self.assertEqual(c3, idx + 1)
            self.assertEqual(pr.decode_audio_packet(pt3)[0], (idx + 1) & 0xFFFF)

            c4, pt4 = i_sess.decrypt_audio(ch4_frames[idx])
            self.assertEqual(c4, idx + 1)
            self.assertEqual(pr.decode_audio_packet(pt4)[0], (idx + 1) & 0xFFFF)

            if step % 25 == 0:
                # Inject duplicate replay & forged high-counter packet -> both must reject without corrupting window
                with self.assertRaises(pr.ProtocolError):
                    a_sess.decrypt_audio(ch3_frames[idx])
                bad = bytearray(i_sess.encrypt_audio(b"forged", counter_override=999_999))
                bad[-1] ^= 0x55
                with self.assertRaises(cb.CryptoAuthError):
                    a_sess.decrypt_audio(bytes(bad))

        self.assertEqual(a_sess.rx_last[3], 500)
        self.assertEqual(i_sess.rx_last[4], 500)

        # Concurrently deliver 25 fragmented Ch2 & Ch5 bulk/SMS messages
        reasm = pr.FragmentReassembler()
        g0 = pr.compute_g0(185)
        for m in range(25):
            if m % 2 == 0:
                msg = {"t": "sms", "id": f"stress-{m}", "from": "+1555", "body": f"Msg {m} " + ("Z" * 240), "ts": m, "sim": 0}
                env = a_sess.encrypt_control(msg, channel=2)
            else:
                msg = {"t": "contacts", "v": f"v{m}", "items": [{"n": f"N{j}", "p": "+1555"} for j in range(12)]}
                env = a_sess.encrypt_control(msg, channel=5)
                self.assertEqual(env.get("z"), 1)
            chunks = pr.fragment_json(json.dumps(env, separators=(",", ":")), g0)
            rec = None
            for c in chunks:
                self.assertLessEqual(len(c), g0)
                rec = reasm.feed(json.loads(c.decode("utf-8"))) if len(chunks) > 1 else json.loads(c.decode("utf-8"))
            self.assertEqual(i_sess.decrypt_control(rec), msg)