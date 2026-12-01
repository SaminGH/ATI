package com.blebridge.android.crypto

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.math.BigInteger
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPrivateKeySpec
import java.security.spec.ECPublicKeySpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class LinkKeyManager(
    private val linkDir: File,
    private val secureRandom: SecureRandom = SecureRandom(),
) {
    constructor(context: Context) : this(File(context.noBackupFilesDir, "link"))

    data class PairResult(
        val reply: JSONObject,
        val paired: Boolean,
        val replacedDifferentPeer: Boolean,
    )

    data class HelloResult(
        val reply: JSONObject,
        val session: AesGcmSession?,
        val macKey: ByteArray?,
        val isForgottenPeer: Boolean,
    )

    data class BridgeV1Keys(
        val ecdhStatic: ByteArray,
        val ecdhEph: ByteArray,
        val shared: ByteArray,
        val salt: ByteArray,
        val info: ByteArray,
        val prk: ByteArray,
        val iphoneToAndroidKey: ByteArray,
        val androidToIphoneKey: ByteArray,
        val macKey: ByteArray,
        val helloOkMac: ByteArray,
    )

    private val staticKeyFile = File(linkDir, "static.key")
    private val staticPubFile = File(linkDir, "static.pub")
    private val iphonePubFile = File(linkDir, "iphone.pub")
    private val forgottenFile = File(linkDir, "forgotten.pub")

    private lateinit var staticPrivKey: ECPrivateKey
    private lateinit var staticPubKey: ECPublicKey
    private lateinit var staticPubBytes: ByteArray

    private var iphonePubBytes: ByteArray? = null
    private var iphonePubKey: ECPublicKey? = null
    private var forgottenAtMs: Long? = null

    private var qrToken: ByteArray? = null
    private var qrExpiresAtMs: Long = 0L

    init {
        ensureDirectories()
        loadOrCreateStaticKeyPair()
        loadPairedPeer()
        if (forgottenFile.isFile) {
            forgottenAtMs = forgottenFile.lastModified()
        }
    }

    @Synchronized
    fun getStaticPublicKeyBytes(): ByteArray = staticPubBytes.copyOf()

    @Synchronized
    fun getStaticPublicKeyB64(): String = b64UrlEncode(staticPubBytes)

    @Synchronized
    fun getStaticPrivateKey(): ECPrivateKey = staticPrivKey

    @Synchronized
    fun isPaired(): Boolean = iphonePubBytes != null

    @Synchronized
    fun getPairedPublicKeyBytes(): ByteArray? = iphonePubBytes?.copyOf()

    @Synchronized
    fun getForgottenPublicKeyBytes(nowMs: Long = System.currentTimeMillis()): ByteArray? {
        if (!forgottenFile.isFile) {
            forgottenAtMs = null
            return null
        }
        val ts = forgottenAtMs ?: forgottenFile.lastModified().also { forgottenAtMs = it }
        val age = nowMs - ts
        if (age > FORGOTTEN_MAX_AGE_MS || age < 0L) {
            forgottenFile.delete()
            forgottenAtMs = null
            return null
        }
        return try {
            val bytes = forgottenFile.readBytes()
            decodePublicKey(bytes)
            bytes
        } catch (_: Exception) {
            forgottenFile.delete()
            forgottenAtMs = null
            null
        }
    }

    @Synchronized
    fun openQrPairing(
        nowMs: Long = System.currentTimeMillis(),
        tokenOverride: ByteArray? = null,
    ): String {
        val tok = if (tokenOverride != null) {
            require(tokenOverride.size == 16) { "QR token must be 16 bytes" }
            tokenOverride.copyOf()
        } else {
            ByteArray(16).also { secureRandom.nextBytes(it) }
        }
        qrToken = tok
        qrExpiresAtMs = nowMs + QR_TTL_MS
        return "$QR_PREFIX${b64UrlEncode(staticPubBytes)}:${b64UrlEncode(tok)}"
    }

    @Synchronized
    fun isPairingWindowOpen(nowMs: Long = System.currentTimeMillis()): Boolean {
        return qrToken != null && nowMs <= qrExpiresAtMs
    }

    @Synchronized
    fun getQrRemainingMs(nowMs: Long = System.currentTimeMillis()): Long {
        val tok = qrToken ?: return 0L
        return if (tok.isNotEmpty() && nowMs <= qrExpiresAtMs) {
            (qrExpiresAtMs - nowMs).coerceAtLeast(0L)
        } else {
            0L
        }
    }

    @Synchronized
    fun handlePair(
        msg: JSONObject,
        nowMs: Long = System.currentTimeMillis(),
    ): PairResult {
        val tok = qrToken
        if (tok == null || nowMs > qrExpiresAtMs) {
            return PairResult(
                reply = JSONObject().put("t", "pair_err").put("err", "pairing window closed"),
                paired = false,
                replacedDifferentPeer = false,
            )
        }
        val pubStr = msg.opt("pub") as? String
        val macStr = msg.opt("mac") as? String
        val pubBytes = if (pubStr != null) b64UrlDecode(pubStr) else null
        val macBytes = if (macStr != null) b64UrlDecode(macStr) else null
        if (pubBytes == null || macBytes == null || macBytes.size != 32) {
            return PairResult(
                reply = JSONObject().put("t", "pair_err").put("err", "bad code"),
                paired = false,
                replacedDifferentPeer = false,
            )
        }
        val peerPubKey = try {
            decodePublicKey(pubBytes)
        } catch (_: Exception) {
            return PairResult(
                reply = JSONObject().put("t", "pair_err").put("err", "bad code"),
                paired = false,
                replacedDifferentPeer = false,
            )
        }
        val expectedMac = computePairMac(tok, pubBytes, staticPubBytes)
        if (!MessageDigest.isEqual(macBytes, expectedMac)) {
            return PairResult(
                reply = JSONObject().put("t", "pair_err").put("err", "bad code"),
                paired = false,
                replacedDifferentPeer = false,
            )
        }
        val prev = iphonePubBytes
        val replacedDifferentPeer = prev != null && !prev.contentEquals(pubBytes)
        writeAtomic(iphonePubFile, pubBytes)
        iphonePubBytes = pubBytes.copyOf()
        iphonePubKey = peerPubKey
        qrToken = null
        qrExpiresAtMs = 0L
        forgottenFile.delete()
        forgottenAtMs = null
        return PairResult(
            reply = JSONObject().put("t", "pair_ok"),
            paired = true,
            replacedDifferentPeer = replacedDifferentPeer,
        )
    }

    @Synchronized
    fun forget(
        notifyPhone: Boolean,
        nowMs: Long = System.currentTimeMillis(),
    ) {
        val current = iphonePubBytes
        if (notifyPhone && current != null) {
            writeAtomic(forgottenFile, current)
            forgottenFile.setLastModified(nowMs)
            forgottenAtMs = nowMs
        } else {
            forgottenFile.delete()
            forgottenAtMs = null
        }
        iphonePubFile.delete()
        iphonePubBytes = null
        iphonePubKey = null
    }

    @Synchronized
    fun clearForgotten() {
        forgottenFile.delete()
        forgottenAtMs = null
    }

    @Synchronized
    fun reset() {
        qrToken = null
        qrExpiresAtMs = 0L
        iphonePubFile.delete()
        iphonePubBytes = null
        iphonePubKey = null
        forgottenFile.delete()
        forgottenAtMs = null
        staticKeyFile.delete()
        staticPubFile.delete()
        val kp = generateKeyPair(secureRandom)
        persistStaticKeyPair(kp)
    }

    @Synchronized
    fun handleHello(
        msg: JSONObject,
        nowMs: Long = System.currentTimeMillis(),
        ephKeyPairOverride: KeyPair? = null,
        nonceOverride: ByteArray? = null,
    ): HelloResult {
        val pairedKey = iphonePubKey
        val forgottenBytes = if (pairedKey == null) getForgottenPublicKeyBytes(nowMs) else null
        val peerStaticKey = pairedKey ?: forgottenBytes?.let {
            try {
                decodePublicKey(it)
            } catch (_: Exception) {
                null
            }
        }
        val isForgotten = pairedKey == null && peerStaticKey != null
        if (peerStaticKey == null) {
            return HelloResult(
                reply = JSONObject().put("t", "hello_err").put("err", "bridge not paired"),
                session = null,
                macKey = null,
                isForgottenPeer = false,
            )
        }

        val errMsg = if (pairedKey != null) "not paired with this bridge" else "bridge not paired"
        val eStr = msg.opt("e") as? String
        val ncStr = msg.opt("nc") as? String
        val eBytes = if (eStr != null) b64UrlDecode(eStr) else null
        val ncIphone = if (ncStr != null) b64UrlDecode(ncStr) else null
        if (eBytes == null || ncIphone == null || ncIphone.size != 16) {
            return HelloResult(
                reply = JSONObject().put("t", "hello_err").put("err", errMsg),
                session = null,
                macKey = null,
                isForgottenPeer = false,
            )
        }
        val iphoneEphPub = try {
            decodePublicKey(eBytes)
        } catch (_: Exception) {
            return HelloResult(
                reply = JSONObject().put("t", "hello_err").put("err", errMsg),
                session = null,
                macKey = null,
                isForgottenPeer = false,
            )
        }

        val ephKp = ephKeyPairOverride ?: generateKeyPair(secureRandom)
        val androidEphPriv = ephKp.private as ECPrivateKey
        val androidEphPubBytes = encodePublicKey(ephKp.public as ECPublicKey)
        val ncAndroid = if (nonceOverride != null) {
            require(nonceOverride.size == 16) { "Android nonce must be 16 bytes" }
            nonceOverride.copyOf()
        } else {
            ByteArray(16).also { secureRandom.nextBytes(it) }
        }

        val keys = deriveBridgeV1Keys(
            myStaticPriv = staticPrivKey,
            peerStaticPub = peerStaticKey,
            myEphPriv = androidEphPriv,
            peerEphPub = iphoneEphPub,
            ncIphone = ncIphone,
            ncAndroid = ncAndroid,
            iphoneEphPub65 = eBytes,
            androidEphPub65 = androidEphPubBytes,
        )

        val reply = JSONObject()
            .put("t", "hello_ok")
            .put("e", b64UrlEncode(androidEphPubBytes))
            .put("nc", b64UrlEncode(ncAndroid))
            .put("mac", b64UrlEncode(keys.helloOkMac))

        val session = AesGcmSession(
            txKey = keys.androidToIphoneKey,
            rxKey = keys.iphoneToAndroidKey,
            role = AesGcmSession.Role.ANDROID,
        )
        return HelloResult(
            reply = reply,
            session = session,
            macKey = keys.macKey,
            isForgottenPeer = isForgotten,
        )
    }

    @Synchronized
    fun buildRotatingAdvData(
        peerPub65: ByteArray? = getPairedPublicKeyBytes() ?: getForgottenPublicKeyBytes(),
        rand2Override: ByteArray? = null,
    ): ByteArray? {
        if (peerPub65 == null) return null
        val peerKey = decodePublicKey(peerPub65)
        val rand2 = if (rand2Override != null) {
            require(rand2Override.size == 2) { "Advertising rand must be 2 bytes" }
            rand2Override.copyOf()
        } else {
            ByteArray(2).also { secureRandom.nextBytes(it) }
        }
        val advKey = computeAdvKey(staticPrivKey, peerKey)
        val tag = hmacSha256(advKey, ADV_TAG_PREFIX + rand2).copyOfRange(0, 4)
        return rand2 + tag
    }

    private fun ensureDirectories() {
        if (!linkDir.exists()) {
            linkDir.mkdirs()
        }
    }

    private fun loadOrCreateStaticKeyPair() {
        if (staticKeyFile.isFile && staticPubFile.isFile) {
            try {
                val privBytes = staticKeyFile.readBytes()
                val pubBytes = staticPubFile.readBytes()
                val kf = KeyFactory.getInstance("EC")
                val priv = kf.generatePrivate(PKCS8EncodedKeySpec(privBytes)) as ECPrivateKey
                val order = ecParameterSpec.order
                require(priv.s > BigInteger.ZERO && priv.s < order) { "Invalid private scalar" }
                val pub = decodePublicKey(pubBytes)
                staticPrivKey = priv
                staticPubKey = pub
                staticPubBytes = pubBytes.copyOf()
                return
            } catch (_: Exception) {
                staticKeyFile.delete()
                staticPubFile.delete()
            }
        }
        val kp = generateKeyPair(secureRandom)
        persistStaticKeyPair(kp)
    }

    private fun persistStaticKeyPair(kp: KeyPair) {
        val priv = kp.private as ECPrivateKey
        val pub = kp.public as ECPublicKey
        val pubBytes = encodePublicKey(pub)
        writeAtomic(staticKeyFile, priv.encoded)
        writeAtomic(staticPubFile, pubBytes)
        staticPrivKey = priv
        staticPubKey = pub
        staticPubBytes = pubBytes
    }

    private fun loadPairedPeer() {
        if (!iphonePubFile.isFile) return
        try {
            val bytes = iphonePubFile.readBytes()
            val pub = decodePublicKey(bytes)
            iphonePubBytes = bytes
            iphonePubKey = pub
        } catch (_: Exception) {
            iphonePubFile.delete()
            iphonePubBytes = null
            iphonePubKey = null
        }
    }

    private fun writeAtomic(target: File, data: ByteArray) {
        ensureDirectories()
        val tmp = File(linkDir, "${target.name}.tmp.${secureRandom.nextInt() and 0x7fffffff}")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(data)
                fos.flush()
                fos.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } finally {
            if (tmp.exists()) {
                tmp.delete()
            }
        }
    }

    companion object {
        const val QR_PREFIX = "bridgepair:v1:"
        const val QR_TTL_MS = 300_000L
        const val FORGOTTEN_MAX_AGE_MS = 2_592_000_000L
        const val ADV_DOMAIN = "blebridge-adv-v1"
        const val KDF_INFO_PREFIX = "bridge-v1"
        const val HELLO_MAC_LABEL = "bridge"

        private val ADV_TAG_PREFIX = "adv".toByteArray(Charsets.UTF_8)
        private val ADV_DOMAIN_BYTES = ADV_DOMAIN.toByteArray(Charsets.UTF_8)
        private val KDF_INFO_BYTES = KDF_INFO_PREFIX.toByteArray(Charsets.UTF_8)
        private val HELLO_MAC_BYTES = HELLO_MAC_LABEL.toByteArray(Charsets.UTF_8)

        private val P256_P = BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16)
        private val P256_A = BigInteger("ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16)
        private val P256_B = BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16)
        private val TWO = BigInteger.valueOf(2L)
        private val THREE = BigInteger.valueOf(3L)

        val ecParameterSpec: ECParameterSpec by lazy {
            AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec("secp256r1"))
            }.getParameterSpec(ECParameterSpec::class.java)
        }

        fun generateKeyPair(random: SecureRandom = SecureRandom()): KeyPair {
            val gen = KeyPairGenerator.getInstance("EC")
            gen.initialize(ECGenParameterSpec("secp256r1"), random)
            return gen.generateKeyPair()
        }

        fun privateKeyFromScalar(d: BigInteger): ECPrivateKey {
            val order = ecParameterSpec.order
            require(d > BigInteger.ZERO && d < order) { "Private scalar out of range" }
            val kf = KeyFactory.getInstance("EC")
            return kf.generatePrivate(ECPrivateKeySpec(d, ecParameterSpec)) as ECPrivateKey
        }

        fun encodePublicKey(pub: ECPublicKey): ByteArray {
            val w = pub.w
            require(w != ECPoint.POINT_INFINITY) { "Cannot encode point at infinity" }
            val x = toUnsigned32(w.affineX)
            val y = toUnsigned32(w.affineY)
            return byteArrayOf(0x04) + x + y
        }

        fun decodePublicKey(bytes: ByteArray): ECPublicKey {
            require(bytes.size == 65 && bytes[0] == 0x04.toByte()) {
                "Expected 65-byte uncompressed X9.62 point"
            }
            val x = BigInteger(1, bytes.copyOfRange(1, 33))
            val y = BigInteger(1, bytes.copyOfRange(33, 65))
            require(!(x == BigInteger.ZERO && y == BigInteger.ZERO)) {
                "Point at infinity is invalid"
            }
            require(x >= BigInteger.ZERO && x < P256_P && y >= BigInteger.ZERO && y < P256_P) {
                "Point coordinates out of field range"
            }
            val lhs = y.modPow(TWO, P256_P)
            val rhs = x.modPow(THREE, P256_P)
                .add(P256_A.multiply(x))
                .add(P256_B)
                .mod(P256_P)
            require(lhs == rhs) { "Point is not on secp256r1 curve" }
            val kf = KeyFactory.getInstance("EC")
            return kf.generatePublic(ECPublicKeySpec(ECPoint(x, y), ecParameterSpec)) as ECPublicKey
        }

        fun ecdh(priv: ECPrivateKey, pub: ECPublicKey): ByteArray {
            val ka = KeyAgreement.getInstance("ECDH")
            ka.init(priv)
            ka.doPhase(pub, true)
            val secret = ka.generateSecret()
            return normalize32(secret)
        }

        fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }

        fun computePairMac(
            qrToken16: ByteArray,
            iphoneStaticPub65: ByteArray,
            androidStaticPub65: ByteArray,
        ): ByteArray {
            require(qrToken16.size == 16) { "qrToken must be 16 bytes" }
            require(iphoneStaticPub65.size == 65) { "iphoneStaticPub must be 65 bytes" }
            require(androidStaticPub65.size == 65) { "androidStaticPub must be 65 bytes" }
            return hmacSha256(qrToken16, iphoneStaticPub65 + androidStaticPub65)
        }

        fun computeAdvKey(myStaticPriv: ECPrivateKey, peerStaticPub: ECPublicKey): ByteArray {
            val ecdhStatic = ecdh(myStaticPriv, peerStaticPub)
            return hmacSha256(ecdhStatic, ADV_DOMAIN_BYTES)
        }

        fun deriveBridgeV1Keys(
            myStaticPriv: ECPrivateKey,
            peerStaticPub: ECPublicKey,
            myEphPriv: ECPrivateKey,
            peerEphPub: ECPublicKey,
            ncIphone: ByteArray,
            ncAndroid: ByteArray,
            iphoneEphPub65: ByteArray,
            androidEphPub65: ByteArray,
        ): BridgeV1Keys {
            require(ncIphone.size == 16) { "ncIphone must be 16 bytes" }
            require(ncAndroid.size == 16) { "ncAndroid must be 16 bytes" }
            require(iphoneEphPub65.size == 65) { "iphoneEphPub65 must be 65 bytes" }
            require(androidEphPub65.size == 65) { "androidEphPub65 must be 65 bytes" }

            val ecdhStatic = ecdh(myStaticPriv, peerStaticPub)
            val ecdhEph = ecdh(myEphPriv, peerEphPub)
            val shared = ecdhStatic + ecdhEph
            val salt = ncIphone + ncAndroid
            val info = KDF_INFO_BYTES + iphoneEphPub65 + androidEphPub65
            val prk = hmacSha256(salt, shared)
            val t1 = hmacSha256(prk, info + byteArrayOf(0x01))
            val t2 = hmacSha256(prk, t1 + info + byteArrayOf(0x02))
            val t3 = hmacSha256(prk, t2 + info + byteArrayOf(0x03))
            val helloOkMac = hmacSha256(t3, HELLO_MAC_BYTES)
            return BridgeV1Keys(
                ecdhStatic = ecdhStatic,
                ecdhEph = ecdhEph,
                shared = shared,
                salt = salt,
                info = info,
                prk = prk,
                iphoneToAndroidKey = t1,
                androidToIphoneKey = t2,
                macKey = t3,
                helloOkMac = helloOkMac,
            )
        }

        fun b64UrlEncode(data: ByteArray): String =
            Base64.getUrlEncoder().withoutPadding().encodeToString(data)

        fun b64UrlDecode(str: String): ByteArray? {
            for (ch in str) {
                val valid = (ch in 'A'..'Z') || (ch in 'a'..'z') || (ch in '0'..'9') || ch == '-' || ch == '_'
                if (!valid) return null
            }
            return try {
                Base64.getUrlDecoder().decode(str)
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private fun toUnsigned32(v: BigInteger): ByteArray {
            require(v.signum() >= 0 && v < P256_P) { "Coordinate out of P-256 field" }
            return normalize32(v.toByteArray())
        }

        private fun normalize32(raw: ByteArray): ByteArray {
            return when {
                raw.size == 32 -> raw
                raw.size > 32 -> {
                    for (i in 0 until raw.size - 32) {
                        require(raw[i] == 0.toByte()) { "Unexpected non-zero leading byte" }
                    }
                    raw.copyOfRange(raw.size - 32, raw.size)
                }
                else -> ByteArray(32 - raw.size) + raw
            }
        }
    }
}