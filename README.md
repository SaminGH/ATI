# ATI — Android to iPhone (BLE Call & SMS Bridge)

Completely offline Android-to-iPhone Bluetooth Low Energy (BLE) bridge system (`com.blebridge.android`) for real-device call signaling, encrypted two-way call audio (with ADB Wireless + `com.android.shell` hybrid capture), and SMS bridging using **ECDH P-256 (`secp256r1`)** pairing and **AES-256-GCM** transport encryption.

## Repository Structure

- `ble-bridge/docs/` — Protocol specification (`BLE_AES_PROTOCOL.md`) and shared deterministic crypto/framing test vectors (`test_vectors.json`)
- `ble-bridge/android/` — Offline Android Kotlin/Gradle application (`minSdk = 31`, `targetSdk = 35`) and JVM unit tests
- `ble-bridge/ios-companion/` — Compatible Swift `CoreBluetooth` + `CryptoKit` companion package (`Package.swift`, `Sources/`, `Tests/`)
- `ble-bridge/e2e-tests/` — 4-tier offline verification & contract audit suite
