# BLE-AES Offline Bridge Protocol Specification (`bridge-v1`)

**Package:** `com.blebridge.android`  
**Protocol Version:** `bridge-v1` (Pairing URI `bridgepair:v1`)  
**Scope:** 100% offline Android-to-iPhone Bluetooth Low Energy (BLE) GATT protocol for call signaling, full-duplex encrypted call audio, SMS bridging, contacts/call-log/SMS-log sync, and local ADB-over-TLS (`adbd`) shell audio bootstrap.

---

## 1. Design Principles & Identifier Namespace

`ble-bridge` uses a dedicated UUID and domain-separation namespace so Android and iOS companion instances pair exclusively with each other, while maintaining exact cryptographic, binary-framing, and JSON-schema fidelity to the reference bridge architecture:

| Component | Identifier / Constant | Notes |
|---|---|---|
| Android Application ID | `com.blebridge.android` | Local ContentProvider authority `com.blebridge.android.shell` |
| GATT Primary Service UUID | `7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01` | Advertised in BLE primary service UUID list |
| GATT Control Characteristic | `7e1b0002-5b8f-4c2a-9d3e-2f6a1b0c9d01` | JSON control, pairing, handshake, bulk sync |
| GATT Audio Characteristic | `7e1b0003-5b8f-4c2a-9d3e-2f6a1b0c9d01` | Binary encrypted audio frames & telemetry |
| GATT CCCD Descriptor | `00002902-0000-1000-8000-00805f9b34fb` | Standard Client Characteristic Configuration |
| BLE Advertising Domain | `"blebridge-adv-v1"` | HMAC key derivation for rotating manufacturer token |
| QR Pairing URI Prefix | `"bridgepair:v1:"` | Unchanged wire prefix |
| KDF Info & Verification String | `"bridge-v1"`, `"bridge"` | Unchanged HKDF-style label and MAC confirmation string |
| ADB PeerInfo Device Name | `"BleBridge@" + Build.MODEL` | Shown in Android Wireless Debugging paired devices |
| ADB Client X.509 CN | `"BleBridge"` | Local self-signed RSA-2048 TLS 1.3 client cert CN |
| Shell Process & Env Vars | `blebridge_shell`, `BLEBRIDGE_TOKEN`, `BLEBRIDGE_VERSION`, `BLEBRIDGE_PACKAGE` | Internal UID 2000 `app_process` IPC |

---

## 2. BLE GATT Profile & Transport Layer

### 2.1 GATT Service & Characteristics

Android acts as the **BLE GATT Server (Peripheral)** and iPhone acts as the **BLE GATT Client (Central)**.

| Attribute | UUID | Properties / Type | Permissions | Notes |
|---|---|---|---|---|
| Primary Service | `7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01` | `SERVICE_TYPE_PRIMARY` | — | Only bridge service registered |
| Control Characteristic | `7e1b0002-5b8f-4c2a-9d3e-2f6a1b0c9d01` | `0x1C` (`PROPERTY_WRITE \| PROPERTY_WRITE_NO_RESPONSE \| PROPERTY_NOTIFY`) | `0x10` (`PERMISSION_WRITE`) | Pairing, handshake, Ch 1/2/5 encrypted JSON |
| Control CCCD | `00002902-0000-1000-8000-00805f9b34fb` | Descriptor on Control | `0x11` (`PERMISSION_READ \| PERMISSION_WRITE`) | `0x01 0x00` enables notifications |
| Audio Characteristic | `7e1b0003-5b8f-4c2a-9d3e-2f6a1b0c9d01` | `0x1C` (`PROPERTY_WRITE_NO_RESPONSE \| PROPERTY_WRITE \| PROPERTY_NOTIFY`) | `0x10` (`PERMISSION_WRITE`) | Ch 3/4 binary encrypted audio frames |
| Audio CCCD | `00002902-0000-1000-8000-00805f9b34fb` | Descriptor on Audio | `0x11` (`PERMISSION_READ \| PERMISSION_WRITE`) | `0x01 0x00` enables notifications |

- Notifications are always sent with `confirm = false` (GATT Notification, never Indication).
- On API 33+, `BluetoothGattServer.notifyCharacteristicChanged(device, characteristic, false, value)` is used; on API 31–32, `characteristic.setValue(value)` followed by `notifyCharacteristicChanged(device, characteristic, false)` is used.

### 2.2 BLE Advertising & Optional Rotating Manufacturer Token

Android advertises via `BluetoothLeAdvertiser`:
- `AdvertiseData` includes `.addServiceUuid(ParcelUuid(7e1b0001-5b8f-4c2a-9d3e-2f6a1b0c9d01))` and `.setIncludeDeviceName(false)`.
- **Optional Rotating Manufacturer Data (when paired):** When `iphone.pub` is stored, Android MAY attach 6 bytes of Manufacturer Specific Data under Manufacturer ID `0xFFFF` (`65535`) so the paired iPhone can identify its peer across BLE MAC address rotations without exposing any static identifier:
  1. `ecdh_static = ECDH(androidStaticPriv, iphoneStaticPub)` (32 bytes, big-endian shared X coordinate).
  2. `adv_key = HMAC-SHA256(key = ecdh_static, data = "blebridge-adv-v1")` (32 bytes, UTF-8).
  3. `rand = SecureRandom(2 bytes)`.
  4. `tag = HMAC-SHA256(key = adv_key, data = "adv" || rand)[0..4)` (first 4 bytes of MAC).
  5. `mfr_data_6B = rand(2B) || tag(4B)` (6 bytes total).
- The iOS companion verifies an advertisement by computing `adv_key` once from `ECDH(iphoneStaticPriv, androidStaticPub)` and checking `HMAC-SHA256(adv_key, "adv" || mfr[0..2))[0..4) == mfr[2..6)`.

### 2.3 MTU Negotiation, Payload Clamp & Prepared Writes

- **Effective Maximum JSON Payload Size (`g0`):**
  ```text
  g0 = clamp(mtu - 3, 130, 512)
  ```
  - Default prior to `onMtuChanged`: `g0 = 182` (corresponding to `mtu = 185`).
  - Persists `link_mtu` across reconnects/restarts in case iOS does not re-report MTU on a cached link.
  - When `mtu < 400`, adaptive rate pacing initializes `q1 = 300` B/s if not already set.
- **Prepared Writes (Long Writes):**
  - If `onCharacteristicWriteRequest` receives `preparedWrite == true`:
    - Keyed per `(device.address, characteristic.uuid)`.
    - `offset == 0` clears any stale buffer for that key.
    - Reject/discard buffer if `offset != buffer.size()` or `buffer.size() + value.length > 4096`.
    - Otherwise appends `value` to the `ByteArrayOutputStream`.
    - When `onExecuteWrite(device, requestId, execute)` fires: responds with `GATT_SUCCESS (0)`; if `execute == true`, drains and processes all accumulated buffers for `device.address` in order; if `execute == false`, discards them.

### 2.4 Notification Scheduler (`c0` / `d0` / `e0`) & Adaptive Rate Pacing

Android serializes outgoing GATT notifications (`f0` in-flight atomic guard, 1500 ms notification watchdog) across three prioritized `LinkedBlockingDeque` queues:

1. **`c0` (High-Priority Control):** `pair_ok`/`pair_err`, `hello_ok`/`hello_err`, `restart`, `unpaired`, `device`, `ping`/`pong`, call signaling (`ring`/`connected`/`end`/etc.), `sms`/`sms_status`, `*_changed`.
2. **`d0` (Real-Time Audio):** Ch 4 encrypted audio frames (`7e1b0003-...`). Dropped (not re-queued) if a GATT write fails transiently to avoid stale voice latency.
3. **`e0` (Low-Priority Bulk Sync):** Ch 5 `"t":"xb"` sync pages (`contacts`, `calls`, `smslog`).

**Dequeue Priority Rules:**
- **Active Call (`callState != 0`):**
  - Bulk sync (`e0`) is suppressed (`!inCall`).
  - Anti-starvation alternation: if the previous notification was popped from `c0` (`h1 == true`) and `d0` is non-empty, `d0` is served next; otherwise `c0` then `d0`.
- **Idle (`callState == 0`):** `c0` -> `d0` -> `e0`.
- **Flow-Control Window (`fc == 1`):**
  - Android tracks cumulative notified Control bytes (`x1`) and subtracts iPhone-acknowledged bytes (`y1` from Ch 3 `"rx"` telemetry).
  - Unacknowledged bytes in flight `j = x1 - y1` must remain `<= z1` (dynamic window) before dequeueing additional `c0`/`e0` frames; a 3000 ms stall timer recovers stalled windows.
- **Adaptive Rate Pacing (`fc == 0` and `q1 > 0`):**
  - After `onNotificationSent(status == 0)` for `c0`/`e0`:
    - Delay before next send: `delayMs = (bytesSent * 1000) / effectiveRate`, where `effectiveRate = max(q1, t1)` if iPhone wrote on BLE within the last 300 ms, else `q1`.
    - Congestion backoff: if confirmation RTT `> 400 ms`, `q1 = max((q1 * 3) / 4, 80)`, `t1 = max((t1 * 3) / 4, 80)`, reset fast counter.
    - Ramp up: after `40` consecutive confirmations with RTT `< 100 ms`, `q1 = min((q1 * 11) / 10 + 1, 300)` and `t1 = min((t1 * 11) / 10 + 1, 2400)`.
  - Failed `notifyCharacteristicChanged` (non-zero return): re-queues `c0`/`e0` at head (`addFirst`) and retries after `30 ms` (or `150 ms` on `onNotificationSent` error status, up to `20` retries).

### 2.5 Reconnect `restart` Notification

When `onServiceAdded(GATT_SUCCESS)` fires and an already-connected bonded BLE device is present, Android sends an unencrypted `{"t":"restart"}` notification on Control (`7e1b0002-...`) to prompt iOS to initiate a fresh `hello` handshake.

---

## 3. JSON Fragmentation (`"t":"frag"`)

Any serialized JSON payload (encrypted `"t":"x"` / `"t":"xb"` or plaintext handshake) sent over the Control characteristic whose UTF-8 byte length exceeds `g0` MUST be fragmented.

### 3.1 Chunking Algorithm (TX)

1. Serialize `msg` to UTF-8 JSON string `s`. Let `utf8Bytes = s.toByteArray(UTF_8)`.
2. If `utf8Bytes.length <= g0`: emit `[utf8Bytes]` as a single packet (no `"t":"frag"` wrapper).
3. Otherwise:
   - Generate 8-character stream key `k = UUID.randomUUID().toString().take(8)`.
   - Compute initial upper-bound character chunk size `iMin`:
     ```text
     if (g0 > 360):
         iMin = g0 - 100
     else:
         iMin = max(30, min(120, g0 - 100))
     ```
     *(Example: `mtu = 185 -> g0 = 182 -> iMin = max(30, min(120, 82)) = 82` initial max chars; `mtu = 515 -> g0 = 512 -> iMin = 412` initial max chars.)*
   - **Adaptive UTF-8 Byte-Budget Clamp (Mandatory):** Because JSON string serialization expands escaped characters (`"` -> `\"`, `\` -> `\\`, `/` -> `\/` in `org.json.JSONObject`, and control characters `\b`, `\f`, `\n`, `\r`, `\t`, `\u00XX`) and multi-byte UTF-8 code points occupy 2–4 bytes each, a naive fixed `iMin` slice can cause the serialized `"t":"frag"` JSON envelope to exceed `g0` bytes. Implementations MUST clamp each chunk's end offset dynamically against the actual serialized UTF-8 byte budget:
     1. Maintain an estimated total chunk count `estN` (initially `1`).
     2. Starting at `offset = 0`, find the largest `end <= min(offset + iMin, s.length)` (stepping back if `end` would split a UTF-16 surrogate pair) such that the UTF-8 byte length of the serialized envelope
        ```json
        {"t":"frag","k":"<8-char-id>","i":<i>,"n":<max(estN, i + 1)>,"d":"<chunk>"}
        ```
        is **strictly `<= g0`**. (Use binary search or decrement `end` until `fragJsonUtf8Bytes.length <= g0`; fail if a single code point cannot fit within `g0`.)
     3. Repeat until `offset == s.length`, producing `n` chunks (`1 <= n <= 200`; reject if `n > 200`).
     4. Re-serialize each chunk with the finalized `n`; if `n` required more decimal digits than `estN` and caused any chunk's UTF-8 byte length to exceed `g0`, set `estN = max(n, estN * 10)` and repeat step 2.
   - Emit each chunk `i` (`0 <= i < n`) as its UTF-8 serialized JSON packet (`packet.length <= g0` guaranteed for every chunk).

### 3.2 Reassembly Rules (RX)

When a received Control JSON object has `"t": "frag"`:
1. Extract `k = optString("k")`, `n = optInt("n")`, `i = optInt("i")`, `d = optString("d")`.
2. Validate `1 <= n <= 200` and `0 <= i < n`. Drop immediately if invalid.
3. Look up or allocate `String[n]` for key `k`. If an existing array for `k` has `array.length != n`, drop the fragment (do not overwrite).
4. Store `array[i] = d`.
5. When all `n` slots are non-null, remove `k` from the reassembly map, concatenate `array[0] + ... + array[n - 1]`, parse as `JSONObject`, and dispatch the reassembled JSON message.
6. All partial fragment buffers are cleared on disconnect/session reset (no per-fragment TTL).

---

## 4. Cryptographic Pairing & `bridge-v1` Handshake

### 4.1 Curve, Point Encoding & Base64 Rules

- **Elliptic Curve:** `secp256r1` (NIST P-256 / prime256v1).
- **Public Key Wire Format:** 65-byte uncompressed ANSI X9.62 point:
  `0x04 || X (32 bytes, big-endian unsigned) || Y (32 bytes, big-endian unsigned)`.
  - When converting `BigInteger` coordinates via `toByteArray()`:
    - If `len > 32` (leading `0x00` sign byte), take the last 32 bytes `[len - 32 .. len)`.
    - If `len < 32`, left-pad with `(32 - len)` zero bytes (`0x00`).
  - Decoding validates `bytes.length == 65 && bytes[0] == 0x04` and parses `X = BigInteger(1, bytes[1..33))`, `Y = BigInteger(1, bytes[33..65))`.
- **Base64 Encoding (`b64url`):**
  - RFC 4648 §5 URL-safe alphabet (`-` and `_`), **no padding (`=`)**, **no line wrapping**.
  - Android flags: `Base64.encodeToString(bytes, 11)` (`URL_SAFE (8) | NO_PADDING (1) | NO_WRAP (2)`), `Base64.decode(str, 9)` (`URL_SAFE (8) | NO_PADDING (1)`).
  - Swift: `.base64EncodedString()` with `+ -> -`, `/ -> _`, strip `=`.

### 4.2 Persistent Key Files (`noBackupFilesDir/link/`)

| File | Contents | Lifecycle |
|---|---|---|
| `static.key` | PKCS#8 DER-encoded P-256 static private key | Created once on first run; rotated only on reset |
| `static.pub` | 65-byte X9.62 Android static public key | Paired with `static.key` |
| `iphone.pub` | 65-byte X9.62 paired iPhone static public key | Written on valid `pair`; deleted on unpair |
| `forgotten.pub` | Previously paired `iphone.pub` | Kept for `2,592,000,000 ms` (30 days) after local unpair so Android can inform the orphaned iPhone via `{"t":"unpaired"}` on its next `hello` + `ready` |

### 4.3 QR Pairing Flow (`pair`)

1. **QR Payload Generation (Android):**
   - Generate fresh `qr_token = SecureRandom(16 bytes)`.
   - Open pairing window for `300,000 ms` (5 minutes).
   - Display QR string:
     ```text
     bridgepair:v1:<b64url(androidStaticPub65B)>:<b64url(qrToken16B)>
     ```
2. **Pair Request (iPhone -> Android, unencrypted Control):**
   - iPhone parses `androidStaticPub65B` and `qrToken16B` from the QR string, generates/loads its static P-256 keypair, and computes:
     ```text
     mac = HMAC-SHA256(key = qrToken16B, data = iphoneStaticPub65B || androidStaticPub65B)
     ```
   - Sends:
     ```json
     {"t":"pair","pub":"<b64url(iphoneStaticPub65B)>","mac":"<b64url(mac32B)>"}
     ```
3. **Pair Verification & Response (Android -> iPhone, unencrypted Control):**
   - Check pairing window is open (`qrToken != null && System.currentTimeMillis() <= expiresAt`). If closed, reply `{"t":"pair_err","err":"pairing window closed"}`.
   - Decode `pub` (must be valid 65B P-256 point) and `mac`, verify constant-time equality (`MessageDigest.isEqual`) against `HMAC-SHA256(qrToken16B, iphonePub65B || androidStaticPub65B)`. On mismatch, reply `{"t":"pair_err","err":"bad code"}`.
   - On success: persist `iphone.pub`, close pairing window (`qrToken = null`), delete `forgotten.pub`, clear any prior session (`W = null`; if replacing a different iPhone pubkey, send `{"t":"unpaired"}` to old session and clear `pending-sms.json` / cached peer prefs), and reply:
     ```json
     {"t":"pair_ok"}
     ```

### 4.4 Session Handshake & `bridge-v1` KDF (`hello` / `hello_ok`)

1. **`hello` (iPhone -> Android, unencrypted Control):**
   - iPhone generates ephemeral P-256 keypair `(iphoneEphPriv, iphoneEphPub)` and 16-byte random nonce `nc_iphone`.
   - Sends:
     ```json
     {"t":"hello","e":"<b64url(iphoneEphPub65B)>","nc":"<b64url(nc_iphone16B)>"}
     ```
2. **KDF Computation (both peers):**
   - Android validates `nc_iphone.length == 16`, `e` decodes to a valid 65B P-256 point, and either `iphone.pub` or non-expired `forgotten.pub` is present. Otherwise replies:
     `{"t":"hello_err","err":"not paired with this bridge"}` (if `iphone.pub` exists) or `{"t":"hello_err","err":"bridge not paired"}`.
   - Android generates ephemeral P-256 keypair `(androidEphPriv, androidEphPub)` and 16-byte random nonce `nc_android`.
   - Both sides compute the dual-ECDH shared secret (64 bytes):
     ```text
     ecdh_static = ECDH(myStaticPriv, peerStaticPub)   // 32B BE X-coordinate
     ecdh_eph    = ECDH(myEphPriv, peerEphPub)         // 32B BE X-coordinate
     shared      = ecdh_static || ecdh_eph             // 64 bytes
     ```
   - HKDF-Extract & 3-round chained HKDF-Expand with `HMAC-SHA256`:
     ```text
     salt = nc_iphone(16B) || nc_android(16B)                                    // 32 bytes
     info = "bridge-v1"(9B ASCII) || iphoneEphPub(65B) || androidEphPub(65B)     // 139 bytes
     prk  = HMAC-SHA256(key = salt, data = shared)                               // 32 bytes

     T(1) = HMAC-SHA256(key = prk, data = info || 0x01)                          // 32 bytes -> iphoneToAndroidKey
     T(2) = HMAC-SHA256(key = prk, data = T(1) || info || 0x02)                  // 32 bytes -> androidToIphoneKey
     T(3) = HMAC-SHA256(key = prk, data = T(2) || info || 0x03)                  // 32 bytes -> macKey
     ```
   - Key roles:
     - `T(1)` = `iphoneToAndroidKey` (Android `rxKey` for Channels 1 & 3; iOS `txKey` for Channels 1 & 3)
     - `T(2)` = `androidToIphoneKey` (Android `txKey` for Channels 2, 4 & 5; iOS `rxKey` for Channels 2, 4 & 5)
     - `T(3)` = `macKey`
   - Confirmation MAC:
     ```text
     hello_ok_mac = HMAC-SHA256(key = macKey, data = "bridge")   // 6B ASCII "bridge"
     ```
3. **`hello_ok` (Android -> iPhone, unencrypted Control):**
   ```json
   {"t":"hello_ok","e":"<b64url(androidEphPub65B)>","nc":"<b64url(nc_android16B)>","mac":"<b64url(hello_ok_mac32B)>"}
   ```
   - iOS verifies `mac` against `HMAC-SHA256(macKey, "bridge")` before activating session keys and sending encrypted `{"t":"ready",...}` on Channel 1.
   - Android schedules a `12,000 ms` timeout waiting for the first decryptable Channel 1 `"t":"x"` message (`ready`).

### 4.5 Multi-Link Handover & `forgotten.pub` Unpair Notice

- **Multi-Link Handover:** If an active authenticated session exists on `BluetoothDevice A` (still subscribed on Control CCCD) and another `BluetoothDevice B` sends `hello`, Android creates a candidate session in `pendingSessions[B]` (`a0`) and replies with `hello_ok`, without tearing down `A`. Only when `B` sends a `"t":"x"` message whose AES-GCM tag verifies under `pendingSessions[B]` does Android atomically promote `B` as the active link.
- **`forgotten.pub` Flow:** When Android unpairs locally, it moves `iphone.pub` to `forgotten.pub`. If that iPhone reconnects and sends `hello`, Android completes the handshake using `forgotten.pub` (`Z = bluetoothDevice`), waits for decryptable `"t":"ready"` proving it holds the old static key, and immediately sends encrypted `{"t":"unpaired"}` before tearing down the session.

---

## 5. AES-256-GCM Framing, Compression & Anti-Replay

### 5.1 Cipher & Nonce Construction

- **Algorithm:** `AES/GCM/NoPadding`, 256-bit key (`32` bytes), **128-bit (`16`-byte) authentication tag**, **NO Additional Authenticated Data (AAD)**.
- **Ciphertext Layout:** Standard JCA/CryptoKit concatenated `ciphertext || tag(16B)`.
- **12-Byte Deterministic Nonce:**
  ```text
  [ channelByte (1B) | 0x00 | 0x00 | 0x00 | counter (8B Big-Endian int64) ]
  ```
  - All TX counters `txCounter[1..5]` start at `0` and pre-increment before use (`++txCounter[ch]`), so the **first encrypted packet on every channel uses `counter = 1`**.
  - All RX max-seen counters `maxRx[1..5]` initialize to `-1`.

### 5.2 Channel Definitions

| Ch | Direction | Transport | Wire Envelope | Key Used | Anti-Replay Rule |
|---|---|---|---|---|---|
| `1` | iOS -> Android | Control (`7e1b0002`) | `{"t":"x","c":<cnt>,"d":"<b64url(ct\|\|tag)>"}` | `iphoneToAndroidKey` | Strict monotonic (`cnt > maxRx[1]`) |
| `2` | Android -> iOS | Control (`7e1b0002`) | `{"t":"x","c":<cnt>,"d":"<b64url(ct\|\|tag)>"}` | `androidToIphoneKey` | Strict monotonic (`cnt > maxRx[2]`) |
| `3` | iOS -> Android | Audio (`7e1b0003`) | `[cnt(4B LE uint32) \| ct \|\| tag]` (min 20B) | `iphoneToAndroidKey` | 64-bit sliding bitmask |
| `4` | Android -> iOS | Audio (`7e1b0003`) | `[cnt(4B LE uint32) \| ct \|\| tag]` (min 20B) | `androidToIphoneKey` | 64-bit sliding bitmask |
| `5` | Android -> iOS | Control (`7e1b0002`) | `{"t":"xb","c":<cnt>,"d":"<b64url(ct\|\|tag)>","z":1?}` | `androidToIphoneKey` | Strict monotonic (`cnt > maxRx[5]`) |

- Note on Ch 3 & Ch 4 wire header: only the low 32 bits of `counter` are transmitted on the wire as 4-byte **little-endian** `uint32` (`cnt & 0xFFFFFFFFL`), while the AES-GCM 12-byte nonce uses the full 64-bit big-endian `counter` (`0x00000000` upper bytes for `counter < 2^32`).

### 5.3 Raw Deflate Compression (`"z": 1` on Channel 5)

- Triggered on Channel 5 **only when** ALL of:
  1. Compression flag is enabled (`compress == true` and peer sent `"z":1` in `ready`).
  2. Message `"t"` is one of `"contacts"`, `"calls"`, or `"smslog"`.
  3. UTF-8 JSON plaintext length `>= 200` bytes.
- Compression parameters: `Deflater(6, true)` (**level 6, `nowrap = true` — raw DEFLATE stream with NO zlib header and NO Adler-32 trailer**, matching RFC 1951).
- Size guard: if compressed length `>= original.length` (aborted early once buffer reaches `original.length`), discard compressed output, encrypt original plaintext, and omit `"z"`. Only if `compressed.length < original.length`, encrypt `compressed` and include `"z": 1` in the `"t":"xb"` envelope.

### 5.4 Anti-Replay State Machine (Strict & Sliding Bitmask)

**Pre-Decryption Check (before invoking AES-GCM):**
1. If `counter > maxSeen`: allow decryption attempt.
2. Else (`counter <= maxSeen`):
   - For Control/Bulk channels (`1`, `2`, `5`): **REJECT immediately**.
   - For Audio channels (`3`, `4`): compute `diff = maxSeen - counter`.
     - If `diff >= 64`: **REJECT immediately** (`0..63` window exceeded).
     - If `((mask >>> diff) & 1L) != 0L`: **REJECT immediately** (duplicate packet).
     - Otherwise: allow decryption attempt.

**AES-GCM Tag Verification:**
- Attempt `AES/GCM/NoPadding` decryption using `[ch, 0, 0, 0, counter(8B BE)]`.
- **CRITICAL INVARIANT:** If authentication tag verification fails, return `null`/error **WITHOUT modifying `maxSeen` or `mask`**. A forged/corrupted packet MUST NEVER poison the replay window.

**Post-Verification State Update (ONLY after GCM tag verification succeeds):**
- For Audio channels (`3`, `4`):
  - If `counter > maxSeen`:
    - `shift = counter - maxSeen`
    - `mask = (shift >= 64) ? 1L : ((mask << shift) | 1L)`
    - `maxSeen = counter`
  - Else (`counter <= maxSeen`):
    - `mask |= (1L << (maxSeen - counter))`
- For Control/Bulk channels (`1`, `2`, `5`):
  - `maxSeen = counter`

---

## 6. Audio Binary Plaintext, Codecs, Shell IPC & ADB Wireless

### 6.1 Audio Binary Plaintext Format (Inside Channel 3 & Channel 4)

```text
Offset  Size  Field     Encoding
0       2     seq       uint16 Little-Endian (wraps & 0xFFFF)
2       1     codec     uint8: 0x00 = G.711 u-law (8 kHz), 0x01 = Opus (16 kHz)
3       1     count     uint8: N encoded audio frames (0 = telemetry subframe)
4..     ...   frames    N concatenated entries of:
                          [ frameLen (2B uint16 LE) || frameBytes (frameLen B) ]
```

### 6.2 Channel 3 RX Telemetry Subframes (`count == 0`)

When decrypted Channel 3 plaintext satisfies `pt.length >= 14 && pt[3] == 0x00`:
- **Flow-Control Byte Ack (`pt[4] == 'r' (0x72) && pt[5] == 'x' (0x78)`):**
  - `pt[6..13]`: `int64` **little-endian** cumulative Control bytes acknowledged by iPhone (`y1`).
- **Voice Quality & Route Telemetry (`pt[4] == 'v' (0x76) && pt[5] == 'q' (0x71)`):**
  - `pt[6..9]`: `uint32` LE voice metric 0.
  - `pt[10..13]`: `uint32` LE voice metric 1.
  - `pt[14]` (optional, if `pt.length >= 15`): `uint8` iPhone audio route kind (`rk`).

### 6.3 Audio Codecs & Resampling

- **Opus (`codec = 0x01`, primary):**
  - Encoder: `"audio/opus"`, `16000` Hz, `1` channel (mono), `max-input-size = 2560`, 20 ms PCM frames (`640` bytes of 16-bit LE signed PCM).
  - Adaptive quality tiers `r = 0..3`: bitrates `{24000, 16000, 12000, 10000}` bps; frames batched per BLE packet `{1, 2, 3, 4}`. Skips `MediaCodec.BUFFER_FLAG_CODEC_CONFIG (2)`.
  - Decoder: `"audio/opus"`, `16000` Hz, `1` ch, configured with:
    - `csd-0` (19B `OpusHead`): `"OpusHead"` (8B) + version `1` (1B) + channels `1` (1B) + pre-skip `312` (2B LE) + sample rate `16000` (4B LE) + gain `0` (2B LE) + mapping family `0` (1B).
    - `csd-1`: `6,500,000L` ns (8B LE).
    - `csd-2`: `80,000,000L` ns (8B LE).
  - RX jitter buffer: `ArrayBlockingQueue(8)`; on overflow drops oldest (`poll()`) before inserting newest.
- **G.711 u-law (`codec = 0x00`, fallback when Opus `MediaCodec` unavailable):**
  - TX: reads 40 ms @ 16 kHz, averages adjacent sample pairs 2:1 to 8 kHz, encodes `320` u-law bytes, sends `count = 1`.
  - RX: decodes each u-law byte to 16-bit linear PCM and upsamples 1:2 to 16 kHz via linear midpoint `(prev + curr) / 2, curr`.

### 6.4 `ShellAudioBridge` / `IShellAudioBridge.aidl` IPC

- **Launch via ADB (`com.android.shell`, UID `2000`):**
  ```sh
  P=$(pm path com.blebridge.android | head -n 1 | cut -d: -f2)
  BLEBRIDGE_TOKEN=<token> BLEBRIDGE_VERSION=<ver> BLEBRIDGE_PACKAGE=com.blebridge.android \
    CLASSPATH=$P app_process /system/bin --nice-name=blebridge_shell \
    com.blebridge.android.shell.ShellMain </dev/null >/dev/null 2>&1 &
  ```
- **Binder Attachment:** `ShellMain` enforces `token.length >= 16`, spoofs attribution package `"com.android.shell"`, acquires `getContentProviderExternal("com.blebridge.android.shell")`, and invokes `call("attach", args={"token": token, "binder": stub})`. `ShellBinderProvider` verifies `Binder.getCallingUid() == 2000` and `token == expectedToken` (returning `{"stale": true}` on mismatch, or `{"client": clientCallbackBinder}` on match) and registers `linkToDeath`.
- **`IShellAudioBridge.aidl` Methods (Clean Offline Surface):**
  - `open(int sampleRate, String method, int dumpSec, ParcelFileDescriptor downWrite, ParcelFileDescriptor upRead, String token)`
  - `close()`, `exit()`, `version()`, `probe()`, `callState()`, `callEnd()`, `tryInCallMode(boolean enable)`, `recoverDownlink()`, `recapture()`, `grantSelf(String perm)`
  - Pipe format: signed 16-bit LE mono PCM at `sampleRate` (`16000` or `8000` Hz). `ShellVoicePlayer` outputs 20 ms frames via `AudioTrack` (`CHANNEL_OUT_MONO`, `ENCODING_PCM_16BIT`), dropping excess backlog `> 12` frames down to `6` frames to bound latency.

### 6.5 ADB Wireless TLS 1.3 + SPAKE2+ Pairing & `STLS` Connect

1. **Client Identity:** Self-signed RSA-2048 private key (`PKCS#8` in `noBackupFilesDir/adb/key.pk8`) and X.509 certificate (`adb/cert.der`, `SHA256withRSA`, CN `"BleBridge"`, validity `-1 day` to `+20 years`).
2. **mDNS Discovery & Port Scan Fallback:**
   - Pairing: `NsdManager` `_adb-tls-pairing._tcp` (10,000 ms timeout), falling back to probing local ports `30000..60999` (64 threads, max 6 candidates).
   - Connect: cached port check (`STLS`), else `_adb-tls-connect._tcp` (`4000`/`6000`/`8000` ms), else port scan.
3. **TLS 1.3 + SPAKE2+ Pairing Protocol:**
   - Connect TCP `127.0.0.1:port` (`connectTimeout=5000 ms`, `soTimeout=15000 ms`, `tcpNoDelay=true`), upgrade to `TLSv1.3` `SSLSocket`, `startHandshake()`.
   - Export 64 bytes: `ekm = SSLSockets.exportKeyingMaterial(socket, "adb-label\0", null, 64)`.
   - `password = code.trim().toByteArray(UTF_8) || ekm(64B)`.
   - Wire envelope (`1 <= length <= 16384`): `[version(1B=0x01) | type(1B: 0=SPAKE2_MSG, 1=PEER_INFO) | length(4B BE int32) | payload]`.
   - **Edwards25519 SPAKE2+ Parameters:**
     - `p = 2^255 - 19`
     - `q = 2^252 + 27742317777372353535851937790883648493`
     - `d = -121665 * 121666^-1 mod p`
     - `B = (N(y), 4 * 5^-1 mod p)`
     - `M` (client blind, 32B compressed): `5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e`
     - `N` (server unblind, 32B compressed): `10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778`
     - `idA = "adb pair client\0"` (16B), `idB = "adb pair server\0"` (16B).
     - `x = (random64LE mod q) << 3` (clears low 3 bits).
     - `passwordHash = SHA-512(password)`.
     - `w = passwordHash_LE mod q`, then clear bits `0, 1, 2` by conditionally adding `q`, `2q`, `4q`.
     - `myMsg = encodePoint(x*B + w*M)` (32B type `0` packet).
     - On `theirMsg` (`Y`): compute `Z = encodePoint(x * (Y - w*N))`.
     - `sharedKey = SHA-512(lenLE64(idA)||idA || lenLE64(idB)||idB || lenLE64(myMsg)||myMsg || lenLE64(theirMsg)||theirMsg || lenLE64(Z)||Z || lenLE64(passwordHash)||passwordHash)` (64B).
   - **HKDF & AES-128-GCM PeerInfo Exchange:**
     - `prk = HMAC-SHA256(key = byte[32] (zeros), data = sharedKey)`
     - `aesKey = HMAC-SHA256(prk, "adb pairing_auth aes-128-gcm key" || 0x01)[0..16)` (16B AES-128 key)
     - Cipher: `"AES/GCM/NoPadding"`, `nonce = 12 zero bytes`, 128-bit tag, NO AAD.
     - PeerInfo plaintext (`8192` bytes): `[0x00 (ADB_RSA_PUB_KEY) | ("<b64(adbRsaKey524B)> BleBridge@<MODEL>\0") | 0x00-padding]`, where `adbRsaKey524B` is `[64(4B LE) | n0inv(4B LE) | N(256B LE) | R^2 mod N(256B LE) | e(4B LE)]`.
     - Encrypted PeerInfo (`8208` bytes) exchanged in type `1` packets; GCM tag mismatch indicates wrong PIN.
4. **ADB `CNXN` / `AUTH` / `STLS` Connect:**
   - 24-byte LE header: `[cmd(4B) | arg0(4B) | arg1(4B) | dataLen(4B) | dataCrc(4B unsigned byte sum) | magic(~cmd)(4B)]`.
   - Sends `CNXN` (`0x4e584e43`, `0x01000001`, `1048576`, `"host::\0"`).
   - Handles `STLS` (`0x534c5453`) by replying `STLS` (`0x01000000`) and upgrading to TLSv1.3, or `AUTH` (`0x48545541`, `arg0=1`) by signing `DER_SHA1_PREFIX(15B) || token(20B)` with `"NONEwithRSA"` (`arg0=2`), then reading `CNXN`.
   - Executes shell commands via `OPEN` (`0x4e45504f`) `"shell:<cmd>\0"`, `WRTE`/`OKAY`, `CLSE`.

---

## 7. Control & Sync JSON Message Schemas

All messages below (except Pairing/Handshake/`frag`/`restart`) travel encrypted inside Channel 1/2 (`"t":"x"`) or Channel 5 (`"t":"xb"`).

### 7.1 Pairing, Handshake & Session Lifecycle

| Type (`"t"`) | Dir | Channel / Mode | Schema |
|---|---|---|---|
| `pair` | iOS -> And | Plaintext Ctrl | `{"t":"pair","pub":"<65B_b64url>","mac":"<32B_b64url>"}` |
| `pair_ok` | And -> iOS | Plaintext Ctrl | `{"t":"pair_ok"}` |
| `pair_err` | And -> iOS | Plaintext Ctrl | `{"t":"pair_err","err":"bad code"\|"pairing window closed"}` |
| `hello` | iOS -> And | Plaintext Ctrl | `{"t":"hello","e":"<65B_b64url>","nc":"<16B_b64url>"}` |
| `hello_ok` | And -> iOS | Plaintext Ctrl | `{"t":"hello_ok","e":"<65B_b64url>","nc":"<16B_b64url>","mac":"<32B_b64url>"}` |
| `hello_err` | And -> iOS | Plaintext Ctrl | `{"t":"hello_err","err":"not paired with this bridge"\|"bridge not paired"}` |
| `restart` | And -> iOS | Plaintext Ctrl | `{"t":"restart"}` |
| `frag` | Both | Plaintext Ctrl | `{"t":"frag","k":"<8char>","i":<int>,"n":<1..200>,"d":"<chunk>"}` |
| `ready` | iOS -> And | Ch 1 (`x`) | `{"t":"ready","fc":<0\|1>?,"z":<0\|1>?,"ha":<0\|1>?}` *(file-transfer flag omitted)* |
| `device` | iOS -> And | Ch 1 (`x`) | `{"t":"device","model":"...","name":"...","os":"...","hw":"...","app":"..."}` |
| `device` | And -> iOS | Ch 2 (`x`) | `{"t":"device","name":"...","model":"...","os":"Android <ver>","carrier":"...","battery":<int>,"charging":<bool>,"sims":[{"slot":<int>,"name":"...","num":"..."}],"cc":"<iso>","fc":1,"ks":1,"sd":1,"ans":1,"z":1,"off":[...]}` *(file-transfer flag omitted)* |
| `ping` / `pong` | Both | Ch 1 / Ch 2 | `{"t":"ping","ts":<long>}` <-> `{"t":"pong","ts":<long>}` |
| `unpaired` | Both | Ch 1 / Ch 2 | `{"t":"unpaired"}` |

### 7.2 Call Signaling & Audio Status

| Type (`"t"`) | Dir | Schema | Notes |
|---|---|---|---|
| `dial` | iOS -> And | `{"t":"dial","id":"<uuid>","to":"<num>","sim":<slotIdx>,"rk":<int>?}` | Emergency numbers blocked |
| `answer` | iOS -> And | `{"t":"answer","id":"<uuid>","rk":<int>?}` | Accepts ringing call via `InCallService` / `TelecomManager` |
| `hangup` | iOS -> And | `{"t":"hangup","id":"<uuid>"}` | Disconnects active/ringing call |
| `dtmf` | iOS -> And | `{"t":"dtmf","d":"<char>"}` | Tone char `0-9, *, #` |
| `ring` | And -> iOS | `{"t":"ring","id":"<uuid>","num":"<str>?","name":"<str>?"}` | Incoming call alert |
| `connected` | And -> iOS | `{"t":"connected","id":"<uuid>"}` | Call active |
| `answered` | And -> iOS | `{"t":"answered","id":"<uuid>"}` | Answer command acknowledged |
| `answer_unknown` | And -> iOS | `{"t":"answer_unknown","id":"<uuid>"}` | Call ID not found when answering |
| `call_state` | And -> iOS | `{"t":"call_state","id":"<uuid>","s":"ringing"}` | State sync |
| `end` | And -> iOS | `{"t":"end","id":"<uuid>","why":"<str>?","ask":1?}` | Call ended |
| `call_failed` | And -> iOS | `{"t":"call_failed","id":"<uuid>","err":"<str>"}` | Dial/telecom error |
| `audio_unavailable` | And -> iOS | `{"t":"audio_unavailable","id":"<uuid>","err":"<str>"}` | Voice bridge unavailable |
| `status` | And -> iOS | `{"t":"status","audio":<bool>,"err":"<str>"}` | Audio readiness status |

### 7.3 SMS Bridging & Offline Queue

| Type (`"t"`) | Dir | Schema | Notes |
|---|---|---|---|
| `send_sms` | iOS -> And | `{"t":"send_sms","id":"<uuid>","to":"<addr>","body":"<text>","sim":<slotIdx\|-1>}` | Deduplicated by `id`; multipart + dual-SIM |
| `ack` | iOS -> And | `{"t":"ack","id":"<uuid>"}` | Removes `id` from `pending-sms.json` |
| `sms` | And -> iOS | `{"t":"sms","id":"<uuid>","from":"<addr>","body":"<text>","ts":<ms>,"sim":<slotIdx>,"name":"<str>?"}` | Persisted in `pending-sms.json`; max `6` unacked in-flight |
| `sms_status` | And -> iOS | `{"t":"sms_status","id":"<uuid>","ok":<bool>,"err":"<str>?"}` | Persisted up to `100` recent results |

### 7.4 Sync (`contacts`, `calls`, `smslog`) & ContentObserver Events

- **`contacts_req` (iOS -> And, Ch 1):** `{"t":"contacts_req","v":"<16hex>"}`
  - Unchanged: `{"t":"contacts_same","v":"<16hex>"}` (Ch 2)
  - Changed (Ch 5 `"t":"xb"`, 20 contacts/page, Deflate `"z":1` eligible):
    ```json
    {
      "t": "contacts",
      "v": "<16hex>",
      "pg": 0,
      "pgs": 3,
      "list": [{"id": "<str>", "n": "<name>", "p": [["<number>", "<label>"]], "ph": "<16hex>?"}],
      "me": {"n": "<name>", "p": [["<number>", "<label>"]], "ph": "<16hex>?"}
    }
    ```
    *Note:* `"p"` tuple order is strictly `[number, label]`. `"me"` is included **only** when `pg == 0`.
  - Error: `{"t":"contacts_err","err":"no contacts permission on the bridge"}`
- **`add_contact` (iOS -> And, Ch 1):** `{"t":"add_contact","name":"<str>","to":"<num>"}` -> `{"t":"contacts_err","err":"cannot add contact (permission or empty)"}` on failure.
- **`calls_req` (iOS -> And, Ch 1):** `{"t":"calls_req","v":"<16hex>"}`
  - Unchanged: `{"t":"calls_same","v":"<16hex>"}` (Ch 2)
  - Changed (Ch 5 `"t":"xb"`, 40/page, Deflate `"z":1` eligible):
    `{"t":"calls","v":"<16hex>","pg":<i>,"pgs":<n>,"list":[{"id":"<str>","num":"<str>","type":<int>,"ts":<ms>,"dur":<sec>,"name":"<str>?"}]}`
  - Error: `{"t":"calls_err","err":"no call-log permission on the bridge"}`
- **`smslog_req` (iOS -> And, Ch 1):** `{"t":"smslog_req","v":"<maxId>:<count>(:<tier>)?"}`
  - Unchanged: `{"t":"smslog_same","v":"<v>"}`
  - Changed (Ch 5 `"t":"xb"`, max 30 items or 12,000 body chars/page, Deflate `"z":1` eligible):
    `{"t":"smslog","v":"<v>","pg":<i>,"pgs":<n>,"mode":"add"|"all","list":[{"id":"<str>","num":"<str>","body":"<str>","ts":<ms>,"sent":<ms>,"out":<bool>}]}`
  - Error: `{"t":"smslog_err","err":"no SMS permission on the bridge"}`
- **Change Notifications (And -> iOS, Ch 2):**
  - `{"t":"calls_changed"}` (`6000 ms` debounce)
  - `{"t":"contacts_changed"}` (`5000 ms` debounce)
  - `{"t":"smslog_changed"}` (`3000 ms` debounce)

---

## 8. Strictly Excluded Features (Offline Security Boundary)

The following categories of functionality are **strictly excluded** from `ble-bridge/` and MUST NOT be implemented, referenced, or permitted:

1. **Commercial Licensing, Cloud APIs & Geo/Trial Gating:** No HTTPS endpoints, no license-key validation, no geo-IP lookups, no trial counters, and no commercial entitlement refusals.
2. **App Integrity / KeyStore Attestation:** No remote integrity-challenge messages, no Play Integrity or KeyStore device attestation checks, and no attestation or licensing methods in `IShellAudioBridge.aidl`.
3. **Self-Updater / OTA:** No remote APK downloaders, no version-check endpoints, and no self-installation routines.
4. **Support Tickets & Diagnostics Uploads:** No remote ticket submission, no diagnostic audio uploaders, and no external logging endpoints.
5. **Wi-Fi Hotspot / Tethering / Proxy / Profile HTTP Server:** No local Wi-Fi SoftAP/tethering orchestration, no embedded `.mobileconfig` HTTP servers, and no local proxy or VPN relays.
6. **Wi-Fi Direct File Transfer & Media Gallery Sync:** No Wi-Fi Direct peer file-transfer channels, no photo or media gallery transfer requests, and no external file-sharing activities or media-storage permissions.
7. **Root Manager Queries & Public Internet Access:** No root-manager package `<queries>` in `AndroidManifest.xml`, `INTERNET` permission declared strictly for on-device `127.0.0.1` loopback ADB Wireless sockets, and no external/remote network calls.
