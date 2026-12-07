# ATI — Android to iPhone (BLE Call & SMS Bridge)

Completely offline Android-to-iPhone Bluetooth Low Energy (BLE) bridge system (`com.blebridge.android`) for real-device call signaling, encrypted two-way call audio (with ADB Wireless TLS 1.3 + SPAKE2+ `com.android.shell` hybrid capture and `AudioRecord`/`AudioTrack` fallback), and SMS bridging using **ECDH P-256 (`secp256r1`)** pairing and **AES-256-GCM** transport encryption.

## Repository Structure

- `ble-bridge/docs/` — Protocol specification (`BLE_AES_PROTOCOL.md`) and shared deterministic crypto/framing test vectors (`test_vectors.json`)
- `ble-bridge/android/` — Offline Android Kotlin/Gradle application (`minSdk = 31`, `targetSdk = 35`) and 118 JVM unit tests
- `ble-bridge/ios-companion/` — Compatible Swift `CoreBluetooth` + `CryptoKit` companion package (`Package.swift`, `Sources/`, `Tests/`)
- `ble-bridge/e2e-tests/` — 4-tier offline verification & contract audit suite (153 checks across F01–F11)

## Implemented Features

- **BLE Pairing & `bridge-v1` Session Crypto (`F03`, `F04`, `F05`):** P-256 ECDH + HKDF-SHA256 key agreement, rotating encrypted advertising tags, 5-channel AES-256-GCM framing, DEFLATE Ch-5 bulk compression (`"z": 1`), MTU fragmentation & reassembly (`"t": "frag"`).
- **BLE GATT Server & Foreground Service (`F06`):** Custom GATT characteristics (`Control`, `Audio` with dual-path Rx/Tx & 3-deque scheduler), persistent peer metadata, Contacts/Call-Log/SMS-Log sync engines.
- **Offline SMS Bridge (`F07`):** Inbound SMS PDU decoding (`SmsIncomingDeduplicator`), durable JSON queue (`SmsQueueStore`, max 6 unacked in-flight), outbound `SmsManager` multi-part dual-SIM dispatch & `sms_status` tracking (bounded at 100 entries).
- **Call Signaling & `InCallService` (`F08`):** `BridgeInCallService` + `CallStateMonitor` supporting `dial`, `answer`, `hangup`, `dtmf` (`0-9*#ABCD`), emergency-number blocking, active-call conflict rejection, and `TelecomManager.placeCall` SIM selection.
- **ADB Wireless & Hybrid Call Audio (`F09`):** Offline TLS 1.3 `exportKeyingMaterial` + Edwards25519 SPAKE2+ 6-digit pairing (`AdbWirelessManager`), notification-driven pairing workflow (`AdbPairingCoordinator`, `AdbPairingNotificationHelper`, `AdbPairingActionReceiver`), `ShellBinderProvider` UID `2000` handover, `ShellMain` PCM pipe host, and Opus (`MediaCodec`) / G.711 u-law `AudioCodecPipeline`.
- **Offline Dashboard, Logging & Hardening (`F10`):** Pure-Kotlin ISO/IEC 18004 QR matrix encoder (`QrCodeEncoder`), 300 s pairing QR countdown, ADB Wireless PIN wizard, persistent diagnostic logging (`BridgeLogStore`), crash resilience (`CrashGuard`, `BleBridgeApplication`), permissions/Bluetooth checks, and zero network permissions or URLs.

## Verified Status

- **Gradle Unit Tests:** `118/118` passed (`0 failures`, `0 skipped`)
- **Debug APK Build:** `assembleDebug --offline` succeeded (`minSdk = 31`, `targetSdk = 35`, zero `INTERNET` permission)
- **4-Tier E2E Suite (`run_e2e.py`):** `153/153` passed across Tier 1 (66/66), Tier 2 (66/66), Tier 3 (14/14), and Tier 4 (7/7)
