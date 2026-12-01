"""Standalone 100% offline 4-tier E2E test runner for ble-bridge."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import unittest
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from unittest.mock import patch

SUITE_DIR = Path(__file__).resolve().parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from helpers import case_id, crypto_bridge as cb, feature, fixtures, protocol_ref as pr, tier, workspace_audit as wa

ALL_FEATURES = [f"F{i:02d}" for i in range(1, 12)]


def _extract_meta(test: unittest.TestCase) -> Tuple[int, str, str]:
    method_name = getattr(test, "_testMethodName", "")
    method = getattr(test, method_name, None)
    t_num = getattr(method, "_e2e_tier", getattr(test.__class__, "_e2e_tier", 0))
    f_id = getattr(method, "_e2e_feature", getattr(test.__class__, "_e2e_feature", "F00"))
    cid = getattr(method, "_e2e_case_id", method_name)
    return int(t_num), str(f_id), str(cid)


class E2ETestResult(unittest.TestResult):
    """Custom TestResult tracking per-test, per-tier, and per-feature status."""

    def __init__(self, verbose: bool = False) -> None:
        super().__init__()
        self.verbose = verbose
        self.records: List[dict] = []
        self.tier_stats: Dict[int, Dict[str, int]] = defaultdict(
            lambda: {"total": 0, "pass": 0, "fail": 0, "error": 0, "skip": 0}
        )
        self.feature_stats: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {"total": 0, "pass": 0, "fail": 0, "error": 0, "skip": 0}
        )
        self.feature_first_failure: Dict[str, str] = {}

    def _record(self, test: unittest.TestCase, status: str, detail: str = "") -> None:
        t_num, f_id, cid = _extract_meta(test)
        self.records.append({
            "id": cid,
            "tier": t_num,
            "feature": f_id,
            "status": status,
            "detail": detail,
        })
        self.tier_stats[t_num]["total"] += 1
        self.feature_stats[f_id]["total"] += 1
        key = status.lower()
        self.tier_stats[t_num][key] += 1
        self.feature_stats[f_id][key] += 1
        if status != "PASS" and f_id not in self.feature_first_failure:
            first_line = detail.strip().splitlines()[-1] if detail.strip() else status
            self.feature_first_failure[f_id] = f"{cid}: {first_line}"
        if self.verbose or status != "PASS":
            print(f"[T{t_num}][{f_id}] {cid} ... {status}")
            if self.verbose and detail and status != "PASS":
                for line in detail.strip().splitlines()[-4:]:
                    print(f"    {line}")

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        self._record(test, "PASS")

    def addFailure(self, test: unittest.TestCase, err) -> None:
        super().addFailure(test, err)
        msg = self._exc_info_to_string(err, test)
        self._record(test, "FAIL", msg)

    def addError(self, test: unittest.TestCase, err) -> None:
        super().addError(test, err)
        msg = self._exc_info_to_string(err, test)
        self._record(test, "ERROR", msg)

    def addSkip(self, test: unittest.TestCase, reason: str) -> None:
        super().addSkip(test, reason)
        self._record(test, "SKIP", reason)


@tier(0)
@feature("SELF", "Framework Self-Test")
class SelfTestSuite(unittest.TestCase):
    """Genuine verification of crypto_bridge, protocol_ref, workspace_audit, and negative cases."""

    @case_id("SELF-01")
    def test_01_p256_ecdh_and_x962_against_nist_vectors(self) -> None:
        self.assertEqual(cb.ecdh_p256_pub_from_priv(fixtures.ANDROID_STATIC_PRIV), fixtures.ANDROID_STATIC_PUB)
        self.assertEqual(cb.ecdh_p256_pub_from_priv(fixtures.IPHONE_STATIC_PRIV), fixtures.IPHONE_STATIC_PUB)
        s_a = cb.ecdh_p256_shared(fixtures.ANDROID_STATIC_PRIV, fixtures.IPHONE_STATIC_PUB)
        s_i = cb.ecdh_p256_shared(fixtures.IPHONE_STATIC_PRIV, fixtures.ANDROID_STATIC_PUB)
        self.assertEqual(s_a, s_i)
        self.assertEqual(s_a, fixtures.EXPECTED_SHARED_64B[:32])

        # Negative: reject off-curve, infinity, short points
        for bad in (
            fixtures.INVALID_EC_POINT_OFF_CURVE,
            fixtures.INVALID_EC_POINT_INFINITY,
            fixtures.INVALID_EC_POINT_SHORT,
        ):
            with self.assertRaises((ValueError, pr.ProtocolError)):
                pr.validate_p256_pub_65b(bad)
            with self.assertRaises(ValueError):
                cb.ecdh_p256_shared(fixtures.ANDROID_STATIC_PRIV, bad)

    @case_id("SELF-02")
    def test_02_qr_pair_mac_bridge_v1_kdf_and_adv_data(self) -> None:
        qr = pr.build_qr_payload(fixtures.ANDROID_STATIC_PUB, fixtures.QR_TOKEN)
        pub, tok = pr.parse_qr_payload(qr)
        self.assertEqual((pub, tok), (fixtures.ANDROID_STATIC_PUB, fixtures.QR_TOKEN))
        self.assertNotIn("=", qr)

        pair_mac = pr.compute_pair_mac(fixtures.QR_TOKEN, fixtures.IPHONE_STATIC_PUB, fixtures.ANDROID_STATIC_PUB)
        self.assertEqual(pair_mac, fixtures.EXPECTED_PAIR_MAC)
        self.assertTrue(pr.verify_pair_mac(fixtures.QR_TOKEN, fixtures.IPHONE_STATIC_PUB, fixtures.ANDROID_STATIC_PUB, cb.b64url_encode(pair_mac)))
        # Negative: flipped MAC bit must fail
        bad_mac = bytearray(pair_mac)
        bad_mac[0] ^= 0x01
        self.assertFalse(pr.verify_pair_mac(fixtures.QR_TOKEN, fixtures.IPHONE_STATIC_PUB, fixtures.ANDROID_STATIC_PUB, cb.b64url_encode(bytes(bad_mac))))

        kdf = pr.derive_bridge_v1_keys(
            fixtures.ANDROID_STATIC_PRIV,
            fixtures.IPHONE_STATIC_PUB,
            fixtures.ANDROID_EPH_PRIV,
            fixtures.IPHONE_EPH_PUB,
            fixtures.NC_IPHONE,
            fixtures.NC_ANDROID,
            fixtures.IPHONE_EPH_PUB,
            fixtures.ANDROID_EPH_PUB,
        )
        self.assertEqual(kdf["shared"], fixtures.EXPECTED_SHARED_64B)
        self.assertEqual(kdf["iphone_to_android_key"], fixtures.EXPECTED_IPHONE_TO_ANDROID_KEY)
        self.assertEqual(kdf["android_to_iphone_key"], fixtures.EXPECTED_ANDROID_TO_IPHONE_KEY)
        self.assertEqual(kdf["mac_key"], fixtures.EXPECTED_MAC_KEY)
        self.assertEqual(kdf["hello_ok_mac"], fixtures.EXPECTED_HELLO_OK_MAC)

        adv_key = pr.compute_adv_key(fixtures.ANDROID_STATIC_PRIV, fixtures.IPHONE_STATIC_PUB)
        self.assertEqual(adv_key, fixtures.EXPECTED_ADV_KEY)
        adv_data = pr.build_rotating_adv_data(adv_key, fixtures.ADV_RAND)
        self.assertEqual(adv_data, fixtures.EXPECTED_ADV_DATA)
        self.assertTrue(pr.verify_rotating_adv_data(adv_key, adv_data))
        self.assertFalse(pr.verify_rotating_adv_data(adv_key, adv_data[:-1] + bytes([adv_data[-1] ^ 1])))

    @case_id("SELF-03")
    def test_03_aes_gcm_channels_antireplay_deflate_and_uint32_wrap(self) -> None:
        a_s = pr.BridgeSession("android", fixtures.EXPECTED_IPHONE_TO_ANDROID_KEY, fixtures.EXPECTED_ANDROID_TO_IPHONE_KEY)
        i_s = pr.BridgeSession("iphone", fixtures.EXPECTED_IPHONE_TO_ANDROID_KEY, fixtures.EXPECTED_ANDROID_TO_IPHONE_KEY)

        # Ch1 & Ch2 round-trip + monotonic rejection + pre-auth safety
        e1 = i_s.encrypt_control(fixtures.SAMPLE_CH1_PING)
        self.assertEqual(a_s.decrypt_control(e1), fixtures.SAMPLE_CH1_PING)
        with self.assertRaises(pr.ProtocolError):
            a_s.decrypt_control(e1)  # replay

        e2 = a_s.encrypt_control(fixtures.SAMPLE_CH2_SMS)
        tampered = dict(e2)
        raw_d = bytearray(cb.b64url_decode(tampered["d"]))
        raw_d[-1] ^= 0x80
        tampered["d"] = cb.b64url_encode(bytes(raw_d))
        with self.assertRaises(cb.CryptoAuthError):
            i_s.decrypt_control(tampered)
        self.assertEqual(i_s.rx_last[2], -1)
        self.assertEqual(i_s.decrypt_control(e2), fixtures.SAMPLE_CH2_SMS)

        # Ch5 Deflate z=1 + raw inflate
        xb = a_s.encrypt_control(fixtures.SAMPLE_CH5_CONTACTS, channel=5)
        self.assertEqual(xb["t"], "xb")
        self.assertEqual(xb["z"], 1)
        self.assertEqual(i_s.decrypt_control(xb), fixtures.SAMPLE_CH5_CONTACTS)

        # Ch3/Ch4 64-bit sliding bitmask & uint32 high-bit boundary
        f100 = i_s.encrypt_audio(b"f100", counter_override=100)
        f37 = i_s.encrypt_audio(b"f37", counter_override=37)
        f36 = i_s.encrypt_audio(b"f36", counter_override=36)
        self.assertEqual(a_s.decrypt_audio(f100), (100, b"f100"))
        self.assertEqual(a_s.decrypt_audio(f37), (37, b"f37"))
        with self.assertRaises(pr.ProtocolError):
            a_s.decrypt_audio(f36)

        f_high = i_s.encrypt_audio(b"msb", counter_override=0xFFFFFFFF)
        self.assertEqual(a_s.decrypt_audio(f_high), (0xFFFFFFFF, b"msb"))

        # AES-128-GCM (ADB pairing PeerInfo)
        ct128 = cb.aes_128_gcm_encrypt(fixtures.ADB_AES128_KEY, fixtures.ADB_AES128_IV, fixtures.ADB_PEER_INFO)
        self.assertEqual(cb.aes_128_gcm_decrypt(fixtures.ADB_AES128_KEY, fixtures.ADB_AES128_IV, ct128), fixtures.ADB_PEER_INFO)
        with self.assertRaises(cb.CryptoAuthError):
            cb.aes_128_gcm_decrypt(fixtures.ADB_AES128_KEY, fixtures.ADB_AES128_IV, ct128[:-1] + bytes([ct128[-1] ^ 1]))

    @case_id("SELF-04")
    def test_04_fragmentation_audio_codec_and_base64url_negatives(self) -> None:
        reasm = pr.FragmentReassembler()
        big_json = json.dumps({"t": "sms", "body": "سلام🎉" * 100}, separators=(",", ":"), ensure_ascii=False)
        chunks = pr.fragment_json(big_json, 130, frag_id="self0001")
        self.assertGreater(len(chunks), 3)
        out = None
        for c in reversed(chunks):
            self.assertLessEqual(len(c), 130)
            out = reasm.feed(json.loads(c.decode("utf-8")))
        self.assertEqual(out, json.loads(big_json))

        # Audio framing + u-law
        pkt = pr.encode_audio_packet(65535, pr.AUDIO_CODEC_ULAW, fixtures.SAMPLE_AUDIO_FRAMES)
        self.assertEqual(pr.decode_audio_packet(pkt), (65535, pr.AUDIO_CODEC_ULAW, fixtures.SAMPLE_AUDIO_FRAMES))
        with self.assertRaises(pr.ProtocolError):
            pr.decode_audio_packet(pkt[:-5])

        # Base64URL strictness
        for bad_b64 in ("AQ==", "AA+B", "AA/B", "AA B"):
            with self.assertRaises(ValueError):
                cb.b64url_decode(bad_b64)

    @case_id("SELF-05")
    def test_05_workspace_audit_positive_and_negative_checks(self) -> None:
        tmp_dir = SUITE_DIR / ".selftest_tmp"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        try:
            (tmp_dir / "android" / "app" / "src" / "main").mkdir(parents=True)
            (tmp_dir / "ios-companion" / "Sources").mkdir(parents=True)
            clean_kt = tmp_dir / "android" / "app" / "src" / "main" / "Clean.kt"
            clean_kt.write_text('package com.blebridge.android\nval id = "7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01"\n', encoding="utf-8")
            bad_kt = tmp_dir / "android" / "app" / "src" / "main" / "Bad.kt"
            bad_kt.write_text('val url = "https://itellapp.com/api"\n', encoding="utf-8")
            good_sw = tmp_dir / "ios-companion" / "Sources" / "Good.swift"
            good_sw.write_text('import CryptoKit\nlet s = "hello {not unmatched}"\n/* nested /* ok */ */\n', encoding="utf-8")
            bad_sw = tmp_dir / "ios-companion" / "Sources" / "Bad.swift"
            bad_sw.write_text('func broken() {\n', encoding="utf-8")

            # Missing deliverable fails loudly
            with self.assertRaises(AssertionError) as ctx_miss:
                wa.require_file("does_not_exist.kt", "F01", root=tmp_dir)
            self.assertIn("MISSING DELIVERABLE", str(ctx_miss.exception))

            # Prohibited pattern fails loudly
            with self.assertRaises(AssertionError) as ctx_sec:
                wa.scan_tree_for_prohibited(tmp_dir, "F02", include_docs=False)
            self.assertIn("SECURITY VIOLATION", str(ctx_sec.exception))

            # Clean Swift passes, unbalanced Swift fails
            wa.audit_swift_syntax(good_sw, "F11")
            with self.assertRaises(AssertionError):
                wa.audit_swift_syntax(bad_sw, "F11")
        finally:
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)

    @case_id("SELF-06")
    def test_06_workspace_audit_hardening_and_edge_cases(self) -> None:
        tmp_dir = SUITE_DIR / ".selftest_tmp_hardening"
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)
        try:
            (tmp_dir / "android" / "app" / "src" / "main").mkdir(parents=True)
            (tmp_dir / "ios-companion" / "Sources").mkdir(parents=True)
            (tmp_dir / "docs").mkdir(parents=True)

            # 1. Swift raw strings, interpolation, regex literals vs division, and genuine syntax errors
            adv_sw = tmp_dir / "ios-companion" / "Sources" / "Adv.swift"
            adv_sw.write_text(
                'import Foundation\n'
                'let raw1 = #"{"t":"frag","k":"abcd"}"#\n'
                'let raw2 = #"\\"#\n'
                'let raw3 = ##"quote "# inside"##\n'
                'let mlRaw = #"""\n{"a": "b"}\n"""#\n'
                'let interp = "val = \\([1, 2].map { "\\($0 + (1))" }.joined(separator: ","))"\n'
                'let rawInterp = #"x = \\#(raw1)"#\n'
                'let rx1 = /abc"def[\\/]/\n'
                'let rx2 = #/"hello"#/#\n'
                'let div = (10 + 2) / 3 + 4/2\n',
                encoding="utf-8",
            )
            wa.audit_swift_syntax(adv_sw, "F11")

            for bad_name, bad_src in (
                ("BadRaw.swift", 'let s = #"unterminated\n'),
                ("BadInterp.swift", 'let s = "x = \\(a + {)"\n'),
                ("BadLineStr.swift", 'let s = "line1\nline2"\n'),
            ):
                p = tmp_dir / "ios-companion" / "Sources" / bad_name
                p.write_text(bad_src, encoding="utf-8")
                with self.assertRaises(AssertionError):
                    wa.audit_swift_syntax(p, "F11")
                p.unlink()

            # 2. Comment https:// allowed vs runtime https:// rejected; comments still ban PROHIBITED_ALWAYS_PATTERNS
            ok_kt = tmp_dir / "android" / "app" / "src" / "main" / "OkComments.kt"
            ok_kt.write_text(
                "// Spec: https://developer.android.com/guide/topics/connectivity/bluetooth\n"
                "/* RFC: https://datatracker.ietf.org/doc/html/rfc5869\n"
                " * https://developer.apple.com/documentation/cryptokit\n"
                " */\n"
                "class OkComments { fun ping() = 1 }\n",
                encoding="utf-8",
            )
            wa.assert_clean_code_file(ok_kt, "F02")

            bad_comment_kt = tmp_dir / "android" / "app" / "src" / "main" / "BadComment.kt"
            bad_comment_kt.write_text("// legacy itellapp.com endpoint\nclass BadComment\n", encoding="utf-8")
            with self.assertRaises(AssertionError) as ctx_bc:
                wa.assert_clean_code_file(bad_comment_kt, "F02")
            self.assertIn("SECURITY VIOLATION", str(ctx_bc.exception))
            bad_comment_kt.unlink()

            bad_url_kt = tmp_dir / "android" / "app" / "src" / "main" / "BadRuntimeUrl.kt"
            bad_url_kt.write_text('/* ok */ val u = "https://example.com/api"\n', encoding="utf-8")
            with self.assertRaises(AssertionError) as ctx_bu:
                wa.assert_clean_code_file(bad_url_kt, "F02")
            self.assertIn("SECURITY VIOLATION", str(ctx_bu.exception))
            bad_url_kt.unlink()

            # 3. Markdown exclusion prose allowed vs real violation / brand / non-doc URL rejected
            ok_md = tmp_dir / "docs" / "SPEC.md"
            ok_md.write_text(
                "# Bridge Spec\n"
                "Reference: https://datatracker.ietf.org/doc/html/rfc5869\n\n"
                "## 8. Strictly Excluded Features\n"
                "- No genuine_req or playintegrity attestation.\n"
                "- Must not call installUpdate, startTether, or photos_req.\n",
                encoding="utf-8",
            )
            wa.scan_tree_for_prohibited(tmp_dir, "F02", include_docs=True)

            # Non-negated identifier inside exclusion heading -> MUST fail
            ok_md.write_text(
                "## 8. Strictly Excluded Features\n- Implements genuine_req challenge.\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                wa.scan_tree_for_prohibited(tmp_dir, "F02", include_docs=True)

            # Negated identifier outside exclusion heading -> MUST fail
            ok_md.write_text("## 4. Control\n- No genuine_req.\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                wa.scan_tree_for_prohibited(tmp_dir, "F02", include_docs=True)

            # Brand / legacy UUID inside exclusion heading -> MUST fail
            ok_md.write_text("## 8. Strictly Excluded Features\n- No itellapp.com or 7e1a0001.\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                wa.scan_tree_for_prohibited(tmp_dir, "F02", include_docs=True)

            # External non-doc URL in markdown -> MUST fail
            ok_md.write_text("# Spec\nSee https://evil.example.org/payload\n", encoding="utf-8")
            with self.assertRaises(AssertionError):
                wa.scan_tree_for_prohibited(tmp_dir, "F02", include_docs=True)
            ok_md.unlink()

            # 4. Multiline .package( in Package.swift rejected
            pkg = tmp_dir / "ios-companion" / "Package.swift"
            pkg.write_text(
                "// swift-tools-version: 5.9\n"
                "let package = Package(\n"
                '    name: "Test",\n'
                "    dependencies: [\n"
                '        .package(url: "https://example.com/pkg.git", from: "1.0.0")\n'
                "    ]\n"
                ")\n",
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                wa.assert_absent_patterns(pkg, [r"dependencies\s*:\s*\[[^\]]*\.package\s*\("], "F11", multiline=True)

            # 5. protocol_ref non-bool 'z' check: z=True must NOT trigger raw inflate
            a_s = pr.BridgeSession("android", fixtures.EXPECTED_IPHONE_TO_ANDROID_KEY, fixtures.EXPECTED_ANDROID_TO_IPHONE_KEY)
            i_s = pr.BridgeSession("iphone", fixtures.EXPECTED_IPHONE_TO_ANDROID_KEY, fixtures.EXPECTED_ANDROID_TO_IPHONE_KEY)
            xb_uncomp = a_s.encrypt_control({"t": "contacts", "list": []}, channel=5, allow_deflate=False)
            xb_bool_z = dict(xb_uncomp)
            xb_bool_z["z"] = True
            self.assertEqual(i_s.decrypt_control(xb_bool_z), {"t": "contacts", "list": []})

            # 6. get_java_env tools/jdk-21 preference + run_gradle_task TimeoutExpired caching + --offline
            (tmp_dir / "tools" / "jdk-21" / "bin").mkdir(parents=True)
            (tmp_dir / "tools" / "jdk-21" / "bin" / "java.exe").write_bytes(b"")
            (tmp_dir / "tools" / ".gradle").mkdir(parents=True)
            (tmp_dir / "tools" / "android-sdk").mkdir(parents=True)
            (tmp_dir / "android" / "gradlew.bat").write_text("@echo off\n", encoding="utf-8")
            jenv = wa.get_java_env(tmp_dir)
            self.assertEqual(Path(jenv["JAVA_HOME"]), (tmp_dir / "tools" / "jdk-21").resolve())
            self.assertEqual(Path(jenv["GRADLE_USER_HOME"]), (tmp_dir / "tools" / ".gradle").resolve())
            self.assertEqual(Path(jenv["ANDROID_HOME"]), (tmp_dir / "tools" / "android-sdk").resolve())

            wa.clear_gradle_cache()
            with patch("helpers.workspace_audit.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="gradlew", timeout=600)) as mock_run:
                res1 = wa.run_gradle_task("test", "F02", root=tmp_dir)
                res2 = wa.run_gradle_task("test", "F02", root=tmp_dir)
                self.assertEqual(mock_run.call_count, 1)
                self.assertIn("--offline", res1.command)
                self.assertEqual(res1.returncode, -1)
                self.assertIn("timed out", res1.stderr.lower())
                self.assertIs(res1, res2)
            wa.clear_gradle_cache()

            # 7. assert_swift_references_vectors rejects stub and accepts real vector references
            stub_sw = tmp_dir / "ios-companion" / "BridgeVectorTests.swift"
            stub_sw.write_text("import XCTest\nfinal class BridgeVectorTests: XCTestCase { func testStub() {} }\n", encoding="utf-8")
            sample_vecs = {
                "hello_and_kdf": {
                    "iphoneToAndroidKey_32B_hex": "4b631ac9d96340cb9eb3a87972cb843d3da1514697e31f44a8e5123cb0a95cea",
                    "androidToIphoneKey_32B_hex": "c5c26273f41c81b7ce489e982f90b29b63bac3ac650439143d1ac69261d77a86",
                }
            }
            with self.assertRaises(AssertionError):
                wa.assert_swift_references_vectors(stub_sw, sample_vecs, "F11")
            stub_sw.write_text(
                'let k1 = "4b631ac9d96340cb9eb3a87972cb843d3da1514697e31f44a8e5123cb0a95cea"\n'
                'let k2 = "c5c26273f41c81b7ce489e982f90b29b63bac3ac650439143d1ac69261d77a86"\n',
                encoding="utf-8",
            )
            wa.assert_swift_references_vectors(stub_sw, sample_vecs, "F11")
        finally:
            wa.clear_gradle_cache()
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)


def _load_tier_suite(tier_arg: str) -> unittest.TestSuite:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    tier_modules = {
        "1": "test_tier1_features",
        "2": "test_tier2_boundaries",
        "3": "test_tier3_pairwise",
        "4": "test_tier4_scenarios",
    }
    selected = ["1", "2", "3", "4"] if tier_arg == "all" else [tier_arg]
    for t in selected:
        mod_name = tier_modules[t]
        mod = __import__(mod_name)
        suite.addTests(loader.loadTestsFromModule(mod))
    return suite


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Standalone offline E2E test runner for ble-bridge")
    parser.add_argument("--tier", choices=["1", "2", "3", "4", "all"], default="all", help="Tier to run (default: all)")
    parser.add_argument("--self-test", action="store_true", help="Run framework/crypto/oracle self-test against golden fixtures")
    parser.add_argument("--root", type=str, default=None, help="Override ble-bridge root directory")
    parser.add_argument("--json-out", type=str, default=None, help="Write structured JSON report to path")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose per-test output")
    args = parser.parse_args(argv)

    if args.root:
        wa.set_ble_bridge_root(Path(args.root))
    wa.clear_gradle_cache()

    if args.self_test:
        suite = unittest.TestLoader().loadTestsFromTestCase(SelfTestSuite)
        mode = "self-test"
    else:
        suite = _load_tier_suite(args.tier)
        mode = f"tier-{args.tier}"

    result = E2ETestResult(verbose=args.verbose)
    try:
        suite.run(result)
    finally:
        cb.close_worker()

    print("\n=== Per-Tier Roll-Up ===")
    for t_num in sorted(result.tier_stats):
        st = result.tier_stats[t_num]
        label = "Self-Test" if t_num == 0 else f"Tier {t_num}"
        print(
            f"{label}: {st['pass']}/{st['total']} passed, "
            f"{st['fail']} failed, {st['error']} errors, {st['skip']} skipped"
        )

    if not args.self_test:
        print("\n=== Per-Feature Matrix (F01..F11) ===")
        for f_id in ALL_FEATURES:
            st = result.feature_stats.get(f_id, {"total": 0, "pass": 0, "fail": 0, "error": 0, "skip": 0})
            if st["total"] == 0:
                continue
            status = "PASS" if (st["fail"] == 0 and st["error"] == 0 and st["skip"] == 0) else "FAIL"
            extra = f" | first: {result.feature_first_failure[f_id]}" if f_id in result.feature_first_failure else ""
            print(f"{f_id}: {st['pass']}/{st['total']} passed [{status}]{extra}")

    passed = result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)
    ok = (
        result.testsRun > 0
        and len(result.failures) == 0
        and len(result.errors) == 0
        and len(result.skipped) == 0
    )
    print(
        f"\nSummary ({mode}, root={wa.get_ble_bridge_root()}): "
        f"run={result.testsRun}, passed={passed}, failures={len(result.failures)}, "
        f"errors={len(result.errors)}, skipped={len(result.skipped)} -> {'PASS' if ok else 'FAIL'}"
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "mode": mode,
            "root": str(wa.get_ble_bridge_root()),
            "ok": ok,
            "tests_run": result.testsRun,
            "passed": passed,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "skipped": len(result.skipped),
            "tier_stats": dict(result.tier_stats),
            "feature_stats": dict(result.feature_stats),
            "records": result.records,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())