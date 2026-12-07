package com.blebridge.android.shell

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.ssl.SSLSockets
import android.os.Build
import android.util.Base64
import com.blebridge.android.logging.BridgeLogStore
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.SocketTimeoutException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager

/**
 * Pure JVM implementation of Edwards25519 SPAKE2+, ADB HKDF/AES-128-GCM PeerInfo framing,
 * 524-byte ADB RSA public key encoding, and 6-digit pairing PIN normalization.
 */
object AdbSpake2Plus {

    const val SERVICE_PAIRING = "_adb-tls-pairing._tcp"
    const val SERVICE_CONNECT = "_adb-tls-connect._tcp"
    const val TLS_EXPORTER_LABEL = "adb-label\u0000"
    const val TLS_EXPORTER_LEN = 64
    const val SPAKE2_ID_CLIENT = "adb pair client\u0000"
    const val SPAKE2_ID_SERVER = "adb pair server\u0000"
    const val AES_KEY_INFO = "adb pairing_auth aes-128-gcm key"
    const val PEER_INFO_BYTES = 8192
    const val SO_TIMEOUT_MS = 15_000

    private const val PACKET_VERSION: Byte = 0x01
    private const val PACKET_SPAKE2_MSG: Byte = 0x00
    private const val PACKET_PEER_INFO: Byte = 0x01
    private const val MAX_PACKET_PAYLOAD = 16384

    data class EdPoint(val x: BigInteger, val y: BigInteger)

    val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19L))
    val Q: BigInteger = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    val D: BigInteger = BigInteger.valueOf(-121665L)
        .multiply(BigInteger.valueOf(121666L).modInverse(P))
        .mod(P)
    private val SQRT_MINUS_ONE: BigInteger = BigInteger.valueOf(2L)
        .modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)

    val B: EdPoint by lazy {
        val by = BigInteger.valueOf(4L).multiply(BigInteger.valueOf(5L).modInverse(P)).mod(P)
        val bx = recoverX(by, false) ?: error("Invalid base point")
        EdPoint(bx, by)
    }

    val M: EdPoint by lazy {
        decodePoint(hexToBytes("5ada7e4bf6ddd9adb6626d32131c6b5c51a1e347a3478f53cfcf441b88eed12e"))
            ?: error("Invalid M point")
    }

    val N: EdPoint by lazy {
        decodePoint(hexToBytes("10e3df0ae37d8e7a99b5fe74b44672103dbddcbd06af680d71329a11693bc778"))
            ?: error("Invalid N point")
    }

    val IDENTITY: EdPoint = EdPoint(BigInteger.ZERO, BigInteger.ONE)

    /** Normalizes and strictly validates a 6-digit Wireless Debugging pairing code. */
    fun normalizePairingCode(raw: String): String? {
        if (raw.isEmpty()) return null
        val digits = StringBuilder(6)
        for (ch in raw) {
            when {
                ch in '0'..'9' -> digits.append(ch)
                ch == ' ' || ch == '-' -> Unit
                else -> return null
            }
        }
        return if (digits.length == 6) digits.toString() else null
    }

    fun pointAdd(p1: EdPoint, p2: EdPoint): EdPoint {
        val x1x2 = p1.x.multiply(p2.x).mod(P)
        val y1y2 = p1.y.multiply(p2.y).mod(P)
        val dxy = D.multiply(x1x2).mod(P).multiply(y1y2).mod(P)
        val xNum = p1.x.multiply(p2.y).add(p1.y.multiply(p2.x)).mod(P)
        val xDen = BigInteger.ONE.add(dxy).mod(P)
        val yNum = y1y2.add(x1x2).mod(P) // a = -1 mod p => y1*y2 - a*x1*x2 = y1*y2 + x1*x2
        val yDen = BigInteger.ONE.subtract(dxy).mod(P)
        val x3 = xNum.multiply(xDen.modInverse(P)).mod(P)
        val y3 = yNum.multiply(yDen.modInverse(P)).mod(P)
        return EdPoint(x3, y3)
    }

    fun scalarMult(k: BigInteger, point: EdPoint): EdPoint {
        var result = IDENTITY
        var current = point
        var scalar = k.mod(Q)
        // Allow scalars slightly above Q (multiple <= 8*Q from bit-clearing) without wrapping cofactor behavior
        val rawK = if (k.signum() < 0) k.mod(Q) else k
        scalar = rawK
        for (bit in 0 until scalar.bitLength()) {
            if (scalar.testBit(bit)) {
                result = pointAdd(result, current)
            }
            current = pointAdd(current, current)
        }
        return result
    }

    fun negatePoint(point: EdPoint): EdPoint = EdPoint(P.subtract(point.x).mod(P), point.y)

    fun encodePoint(point: EdPoint): ByteArray {
        val yBytes = point.y.toByteArray()
        val out = ByteArray(32)
        // Store y in little-endian 255-bit form
        var temp = point.y
        for (i in 0 until 32) {
            out[i] = (temp.and(BigInteger.valueOf(0xFFL)).toInt()).toByte()
            temp = temp.shiftRight(8)
        }
        if (point.x.testBit(0)) {
            out[31] = (out[31].toInt() or 0x80).toByte()
        }
        return out
    }

    fun decodePoint(bytes: ByteArray): EdPoint? {
        if (bytes.size != 32) return null
        val xParity = (bytes[31].toInt() and 0x80) != 0
        var y = BigInteger.ZERO
        for (i in 31 downTo 0) {
            val b = if (i == 31) bytes[i].toInt() and 0x7F else bytes[i].toInt() and 0xFF
            y = y.shiftLeft(8).or(BigInteger.valueOf(b.toLong()))
        }
        if (y >= P) return null
        val x = recoverX(y, xParity) ?: return null
        return EdPoint(x, y)
    }

    private fun recoverX(y: BigInteger, parity: Boolean): BigInteger? {
        val y2 = y.multiply(y).mod(P)
        val u = y2.subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
        if (v.signum() == 0) return null
        val uv3 = u.multiply(v.pow(3)).mod(P)
        val uv7 = u.multiply(v.pow(7)).mod(P)
        var x = uv3.multiply(uv7.modPow(P.subtract(BigInteger.valueOf(5L)).shiftRight(3), P)).mod(P)
        val vx2 = v.multiply(x).mod(P).multiply(x).mod(P)
        if (vx2 != u) {
            x = x.multiply(SQRT_MINUS_ONE).mod(P)
            val vx2Alt = v.multiply(x).mod(P).multiply(x).mod(P)
            if (vx2Alt != u) return null
        }
        if (x.signum() == 0 && parity) return null
        if (x.testBit(0) != parity) {
            x = P.subtract(x).mod(P)
        }
        return x
    }

    fun leBytesToUnsignedBigInt(bytes: ByteArray): BigInteger {
        val be = ByteArray(bytes.size + 1)
        for (i in bytes.indices) {
            be[bytes.size - i] = bytes[i]
        }
        return BigInteger(1, be)
    }

    fun derivePasswordScalarAndHash(passwordBytes: ByteArray): Pair<BigInteger, ByteArray> {
        val hash = MessageDigest.getInstance("SHA-512").digest(passwordBytes)
        var w = leBytesToUnsignedBigInt(hash).mod(Q)
        if (w.testBit(0)) w = w.add(Q)
        if (w.testBit(1)) w = w.add(Q.shiftLeft(1))
        if (w.testBit(2)) w = w.add(Q.shiftLeft(2))
        return w to hash
    }

    class Spake2Party(
        val isClient: Boolean,
        private val passwordBytes: ByteArray,
        randomSeed64: ByteArray? = null,
    ) {
        private val scalarPriv: BigInteger
        private val w: BigInteger
        private val passwordHash: ByteArray
        lateinit var myMsg: ByteArray
            private set

        init {
            val rand = randomSeed64 ?: ByteArray(64).also { SecureRandom().nextBytes(it) }
            scalarPriv = leBytesToUnsignedBigInt(rand).mod(Q).shiftLeft(3)
            val derived = derivePasswordScalarAndHash(passwordBytes)
            w = derived.first
            passwordHash = derived.second
        }

        fun generatePublicMessage(): ByteArray {
            val basePart = scalarMult(scalarPriv, B)
            val blindBase = if (isClient) M else N
            val blindPart = scalarMult(w, blindBase)
            myMsg = encodePoint(pointAdd(basePart, blindPart))
            return myMsg.copyOf()
        }

        fun processPeerMessage(theirMsg: ByteArray): ByteArray? {
            val peerPoint = decodePoint(theirMsg) ?: return null
            val unblindBase = if (isClient) N else M
            val unblind = negatePoint(scalarMult(w, unblindBase))
            val zPoint = scalarMult(scalarPriv, pointAdd(peerPoint, unblind))
            val zBytes = encodePoint(zPoint)

            val md = MessageDigest.getInstance("SHA-512")
            val idClient = SPAKE2_ID_CLIENT.toByteArray(Charsets.US_ASCII)
            val idServer = SPAKE2_ID_SERVER.toByteArray(Charsets.US_ASCII)
            val clientMsg = if (isClient) myMsg else theirMsg
            val serverMsg = if (isClient) theirMsg else myMsg
            updateLePrefixed(md, idClient)
            updateLePrefixed(md, idServer)
            updateLePrefixed(md, clientMsg)
            updateLePrefixed(md, serverMsg)
            updateLePrefixed(md, zBytes)
            updateLePrefixed(md, passwordHash)
            return md.digest()
        }

        private fun updateLePrefixed(md: MessageDigest, data: ByteArray) {
            val lenBuf = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(data.size.toLong()).array()
            md.update(lenBuf)
            md.update(data)
        }
    }

    fun deriveAes128GcmKey(sharedSecret: ByteArray): ByteArray {
        val hmacExtract = Mac.getInstance("HmacSHA256")
        hmacExtract.init(SecretKeySpec(ByteArray(32), "HmacSHA256"))
        val prk = hmacExtract.doFinal(sharedSecret)

        val hmacExpand = Mac.getInstance("HmacSHA256")
        hmacExpand.init(SecretKeySpec(prk, "HmacSHA256"))
        hmacExpand.update(AES_KEY_INFO.toByteArray(Charsets.US_ASCII))
        hmacExpand.update(0x01.toByte())
        return hmacExpand.doFinal().copyOfRange(0, 16)
    }

    fun encryptPeerInfo(aes128Key: ByteArray, seqNum: Long, plaintext8192: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putLong(seqNum).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(aes128Key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(plaintext8192)
    }

    fun decryptPeerInfo(aes128Key: ByteArray, seqNum: Long, ciphertext: ByteArray): ByteArray {
        val nonce = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).putLong(seqNum).array()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(aes128Key, "AES"), GCMParameterSpec(128, nonce))
        return cipher.doFinal(ciphertext)
    }

    fun buildPeerInfo(
        pubKey: PublicKey,
        deviceLabel: String = "BleBridge@${(Build.MODEL ?: "Android").ifBlank { "Android" }}",
    ): ByteArray {
        val out = ByteArray(PEER_INFO_BYTES)
        out[0] = 0x00 // ADB_RSA_PUB_KEY
        val adbPub524 = encodeAdbRsaPublicKey(pubKey as RSAPublicKey)
        val b64 = java.util.Base64.getEncoder().encodeToString(adbPub524)
        val entry = "$b64 $deviceLabel\u0000".toByteArray(Charsets.UTF_8)
        System.arraycopy(entry, 0, out, 1, minOf(entry.size, PEER_INFO_BYTES - 1))
        return out
    }

    /** Encodes an RSA-2048 public key into Android ADB's 524-byte native struct (`numWords=64`). */
    fun encodeAdbRsaPublicKey(pub: RSAPublicKey): ByteArray {
        val numWords = 64
        val modulusBits = 2048
        val n = pub.modulus
        val r32 = BigInteger.ONE.shiftLeft(32)
        val n0inv = r32.subtract(n.mod(r32).modInverse(r32)).toLong() and 0xFFFFFFFFL
        val rr = BigInteger.ONE.shiftLeft(modulusBits).modPow(BigInteger.valueOf(2), n)

        val buf = ByteBuffer.allocate(4 + 4 + 256 + 256 + 4).order(ByteOrder.LITTLE_ENDIAN)
        buf.putInt(numWords)
        buf.putInt(n0inv.toInt())
        buf.put(bigIntToLe256(n))
        buf.put(bigIntToLe256(rr))
        buf.putInt(pub.publicExponent.toInt())
        return buf.array()
    }

    private fun bigIntToLe256(value: BigInteger): ByteArray {
        val out = ByteArray(256)
        val bytes = value.toByteArray()
        var idx = 0
        for (i in bytes.size - 1 downTo 0) {
            if (idx >= 256) break
            out[idx++] = bytes[i]
        }
        return out
    }

    fun writePairingPacket(out: DataOutputStream, type: Byte, payload: ByteArray) {
        require(payload.size in 1..MAX_PACKET_PAYLOAD) { "Invalid packet length ${payload.size}" }
        out.writeByte(PACKET_VERSION.toInt())
        out.writeByte(type.toInt())
        out.writeInt(payload.size)
        out.write(payload)
        out.flush()
    }

    fun readPairingPacket(input: DataInputStream, expectedType: Byte): ByteArray {
        val version = input.readByte()
        val type = input.readByte()
        val len = input.readInt()
        if (version != PACKET_VERSION || type != expectedType || len !in 1..MAX_PACKET_PAYLOAD) {
            throw IOException("Unexpected pairing header v=$version type=$type len=$len")
        }
        val payload = ByteArray(len)
        input.readFully(payload)
        return payload
    }

    private fun hexToBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { idx ->
        hex.substring(idx * 2, idx * 2 + 2).toInt(16).toByte()
    }
}

/**
 * Manages offline local ADB Wireless pairing (TLS 1.3 `exportKeyingMaterial` + SPAKE2+ PIN
 * verification) and localhost `CNXN`/`STLS`/`AUTH`/`OPEN` shell service bootstrap.
 */
class AdbWirelessManager(private val context: Context) {

    data class PairingResult(
        val success: Boolean,
        val message: String,
    )

    private val operationLock = Any()

    private val adbDir: File by lazy {
        File(context.noBackupFilesDir, "adb").apply { mkdirs() }
    }

    fun pairWithCode(rawCode: String, explicitPort: Int? = null): PairingResult {
        BridgeLogStore.i(TAG, "Starting ADB wireless pairing (explicitPort=${explicitPort ?: "nsd"})")
        synchronized(operationLock) {
            return executePairingPipeline(
                rawCode = rawCode,
                explicitPort = explicitPort,
                portResolver = { discoverNsdPort(AdbSpake2Plus.SERVICE_PAIRING, 10_000L) },
                identityLoader = { loadOrCreateClientIdentity() },
                tlsFactory = { kp, cert -> buildTls13ContextForIdentity(kp, cert) },
                transportPairing = { port, keyPair, sslContext, code ->
                    pairOverLoopbackTls(port, keyPair, sslContext, code)
                },
                onPairedSuccess = { persistPairedState(true) },
            )
        }
    }

    private fun pairOverLoopbackTls(
        port: Int,
        keyPair: KeyPair,
        sslContext: SSLContext,
        code: String,
    ): PairingResult {
        val loopback = InetAddress.getLoopbackAddress()
        Socket().use { rawSocket ->
            rawSocket.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
            rawSocket.tcpNoDelay = true
            rawSocket.connect(InetSocketAddress(loopback, port), 5_000)

            val sslSocket = sslContext.socketFactory.createSocket(
                rawSocket,
                "127.0.0.1",
                port,
                true,
            ) as SSLSocket
            return sslSocket.use { tls ->
                tls.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                tls.enabledProtocols = arrayOf("TLSv1.3")
                BridgeLogStore.d(TAG, "Starting TLSv1.3 pairing handshake on loopback port=$port")
                tls.startHandshake()
                BridgeLogStore.d(TAG, "TLSv1.3 pairing handshake completed on port=$port")

                if (!SSLSockets.isSupportedSocket(tls)) {
                    BridgeLogStore.e(TAG, "TLS socket does not support keying material export")
                    return@use PairingResult(false, "TLSv1.3 exporter unsupported on this device")
                }

                val ekm = SSLSockets.exportKeyingMaterial(
                    tls,
                    AdbSpake2Plus.TLS_EXPORTER_LABEL,
                    null,
                    AdbSpake2Plus.TLS_EXPORTER_LEN,
                ) ?: run {
                    BridgeLogStore.e(TAG, "TLSv1.3 exporter returned null on port=$port")
                    return@use PairingResult(false, "TLSv1.3 exporter unavailable")
                }

                val passwordBytes = code.toByteArray(Charsets.UTF_8) + ekm
                val spake = AdbSpake2Plus.Spake2Party(isClient = true, passwordBytes = passwordBytes)
                val clientMsg = spake.generatePublicMessage()

                val dataOut = DataOutputStream(tls.outputStream)
                val dataIn = DataInputStream(tls.inputStream)

                AdbSpake2Plus.writePairingPacket(dataOut, 0x00, clientMsg)
                val serverMsg = AdbSpake2Plus.readPairingPacket(dataIn, 0x00)
                val sharedSecret = spake.processPeerMessage(serverMsg) ?: run {
                    BridgeLogStore.w(TAG, "Invalid SPAKE2+ point from ADB daemon on port=$port")
                    return@use PairingResult(false, "Invalid SPAKE2+ point from ADB daemon")
                }

                val aesKey = AdbSpake2Plus.deriveAes128GcmKey(sharedSecret)
                val peerInfoPlain = AdbSpake2Plus.buildPeerInfo(keyPair.public)
                AdbSpake2Plus.writePairingPacket(
                    dataOut,
                    0x01,
                    AdbSpake2Plus.encryptPeerInfo(aesKey, 0L, peerInfoPlain),
                )
                val peerReplyEnc = AdbSpake2Plus.readPairingPacket(dataIn, 0x01)
                val peerReplyPlain = try {
                    AdbSpake2Plus.decryptPeerInfo(aesKey, 1L, peerReplyEnc)
                } catch (t: Throwable) {
                    BridgeLogStore.w(TAG, "Pairing PeerInfo decryption rejected (wrong pairing code or key mismatch)")
                    return@use PairingResult(false, "Wrong pairing code")
                }
                if (peerReplyPlain.size != AdbSpake2Plus.PEER_INFO_BYTES) {
                    BridgeLogStore.w(TAG, "Malformed ADB peer info length=${peerReplyPlain.size}")
                    return@use PairingResult(false, "Malformed ADB peer info")
                }
                PairingResult(true, "ADB wireless paired on port $port")
            }
        }
    }

    /** Connects to `_adb-tls-connect._tcp` on loopback and starts [ShellMain] via `app_process`. */
    fun launchShellService(explicitPort: Int? = null): Boolean {
        if (!validateExplicitPort(explicitPort)) {
            BridgeLogStore.w(TAG, "Rejected out-of-range shell port: $explicitPort")
            return false
        }
        synchronized(operationLock) {
            val port = explicitPort ?: discoverNsdPort(AdbSpake2Plus.SERVICE_CONNECT, 6_000L)
                ?: run {
                    BridgeLogStore.w(TAG, "ADB connect service not found on localhost")
                    return false
                }

            var tlsSocket: SSLSocket? = null
            return try {
                BridgeLogStore.i(TAG, "Launching ADB shell service on loopback port=$port")
                val token = ensureShellToken()
                val cmd = buildShellLaunchCommand(context.packageName, token)
                val (keyPair, cert) = loadOrCreateClientIdentity()
                val sslContext = buildTls13ContextForIdentity(keyPair, cert)

                Socket().use { tcp ->
                    tcp.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                    tcp.tcpNoDelay = true
                    tcp.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 5_000)

                    val out = DataOutputStream(tcp.getOutputStream())
                    val inp = DataInputStream(tcp.getInputStream())
                    executeAdbShellSession(
                        inp = inp,
                        out = out,
                        localId = 1,
                        cmd = cmd,
                        signToken = { payload -> signAdbToken(keyPair.private, payload) },
                        upgradeTls = {
                            val upgraded = sslContext.socketFactory.createSocket(
                                tcp,
                                "127.0.0.1",
                                port,
                                true,
                            ) as SSLSocket
                            tlsSocket = upgraded
                            upgraded.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                            upgraded.enabledProtocols = arrayOf("TLSv1.3")
                            BridgeLogStore.d(TAG, "Starting TLSv1.3 ADB connect handshake on loopback port=$port")
                            upgraded.startHandshake()
                            BridgeLogStore.d(TAG, "TLSv1.3 ADB connect handshake completed on port=$port")
                            DataInputStream(upgraded.inputStream) to DataOutputStream(upgraded.outputStream)
                        },
                    )
                }
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "launchShellService failed on port=$port: ${t.message ?: t.javaClass.simpleName}", t)
                false
            } finally {
                try {
                    tlsSocket?.close()
                } catch (_: Throwable) {
                }
            }
        }
    }

    fun isPaired(): Boolean {
        return context.getSharedPreferences(ShellBinderProvider.PREFS_SHELL, Context.MODE_PRIVATE)
            .getBoolean(KEY_ADB_PAIRED, false)
    }

    fun persistPairedState(paired: Boolean) {
        context.getSharedPreferences(ShellBinderProvider.PREFS_SHELL, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_ADB_PAIRED, paired)
            .apply()
        BridgeLogStore.i(TAG, "Persisted ADB paired state: paired=$paired")
    }

    fun ensureShellToken(): String {
        val existing = ShellBinderProvider.expectedShellToken(context)
        if (existing.length >= 16) return existing
        val raw = ByteArray(18)
        SecureRandom().nextBytes(raw)
        val token = Base64.encodeToString(raw, Base64.NO_WRAP or Base64.URL_SAFE or Base64.NO_PADDING)
        ShellBinderProvider.persistShellToken(context, token)
        return token
    }

    private fun discoverNsdPort(serviceType: String, timeoutMs: Long): Int? {
        synchronized(operationLock) {
            return discoverNsdPortLocked(serviceType, timeoutMs)
        }
    }

    private fun discoverNsdPortLocked(serviceType: String, timeoutMs: Long): Int? {
        val nsd = context.getSystemService(NsdManager::class.java) ?: run {
            BridgeLogStore.w(TAG, "NsdManager service unavailable")
            return null
        }
        val portHolder = AtomicInteger(-1)
        val latch = CountDownLatch(1)
        val queue = NsdResolveQueue<NsdServiceInfo>()
        val nsdLock = Any()

        fun resolveCandidate(initialCandidate: NsdServiceInfo?) {
            var next: NsdServiceInfo? = initialCandidate
            while (next != null) {
                val candidate = next
                next = null
                try {
                    @Suppress("DEPRECATION")
                    nsd.resolveService(
                        candidate,
                        object : NsdManager.ResolveListener {
                            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                                BridgeLogStore.w(
                                    TAG,
                                    "NSD resolve failed for ${serviceInfo.serviceName} ($serviceType) errorCode=$errorCode",
                                )
                                val following = synchronized(nsdLock) { queue.onResolveFailed() }
                                resolveCandidate(following)
                            }

                            override fun onServiceResolved(resolved: NsdServiceInfo) {
                                val addrs = extractResolvedAddresses(resolved)
                                val accepted = isAcceptableResolvedService(resolved.port, addrs)
                                if (accepted) {
                                    synchronized(nsdLock) { queue.onCandidateEvaluated(true) }
                                    portHolder.compareAndSet(-1, resolved.port)
                                    BridgeLogStore.i(
                                        TAG,
                                        "NSD resolved $serviceType on local port=${resolved.port}",
                                    )
                                    latch.countDown()
                                } else {
                                    BridgeLogStore.w(
                                        TAG,
                                        "Rejected NSD candidate $serviceType port=${resolved.port} hostCount=${addrs.size}",
                                    )
                                    val following = synchronized(nsdLock) { queue.onCandidateEvaluated(false) }
                                    resolveCandidate(following)
                                }
                            }
                        },
                    )
                } catch (t: Throwable) {
                    BridgeLogStore.w(
                        TAG,
                        "NSD resolveService threw for ${candidate.serviceName}: ${t.message ?: t.javaClass.simpleName}",
                    )
                    next = synchronized(nsdLock) { queue.onResolveFailed() }
                }
            }
        }

        val discoveryListener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {
                val keepActive = synchronized(nsdLock) { queue.markDiscoveryStarted() }
                if (!keepActive) {
                    BridgeLogStore.d(TAG, "NSD discovery started after exit for $regType; stopping immediately")
                    try {
                        nsd.stopServiceDiscovery(this)
                    } catch (t: Throwable) {
                        BridgeLogStore.w(TAG, "Post-timeout NSD stopServiceDiscovery failed: ${t.message ?: t.javaClass.simpleName}")
                    }
                    return
                }
                BridgeLogStore.d(TAG, "NSD discovery started for $regType")
            }

            override fun onDiscoveryStopped(stoppedType: String) {
                synchronized(nsdLock) { queue.markDiscoveryFailedOrStopped() }
                BridgeLogStore.d(TAG, "NSD discovery stopped for $stoppedType")
            }

            override fun onStartDiscoveryFailed(failedType: String, errorCode: Int) {
                synchronized(nsdLock) {
                    queue.markDiscoveryFailedOrStopped()
                    queue.markCompletedOrCancelled()
                }
                BridgeLogStore.w(TAG, "NSD startDiscovery failed for $failedType errorCode=$errorCode")
                latch.countDown()
            }

            override fun onStopDiscoveryFailed(failedType: String, errorCode: Int) {
                synchronized(nsdLock) { queue.markDiscoveryFailedOrStopped() }
                BridgeLogStore.w(TAG, "NSD stopDiscovery failed for $failedType errorCode=$errorCode")
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                BridgeLogStore.d(TAG, "NSD service found: ${serviceInfo.serviceName} ($serviceType)")
                val toResolve = synchronized(nsdLock) { queue.onCandidateFound(serviceInfo) }
                if (toResolve != null) {
                    resolveCandidate(toResolve)
                }
            }
        }

        return try {
            nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, discoveryListener)
            val completed = latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            if (!completed) {
                synchronized(nsdLock) { queue.markCompletedOrCancelled() }
                BridgeLogStore.w(TAG, "NSD discovery timed out after ${timeoutMs}ms for $serviceType")
            }
            portHolder.get().takeIf { it in 1..65535 }
        } catch (t: Throwable) {
            synchronized(nsdLock) { queue.markCompletedOrCancelled() }
            BridgeLogStore.w(TAG, "NSD discovery error for $serviceType: ${t.message ?: t.javaClass.simpleName}", t)
            null
        } finally {
            val shouldStop = synchronized(nsdLock) {
                queue.markCompletedOrCancelled()
                queue.consumeShouldStopDiscovery()
            }
            if (shouldStop) {
                try {
                    nsd.stopServiceDiscovery(discoveryListener)
                } catch (t: Throwable) {
                    BridgeLogStore.w(TAG, "NSD stopServiceDiscovery failed: ${t.message ?: t.javaClass.simpleName}")
                }
            }
        }
    }

    private fun extractResolvedAddresses(resolved: NsdServiceInfo): List<InetAddress> {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val addrs = resolved.hostAddresses
            if (addrs.isNotEmpty()) {
                return addrs
            }
        }
        @Suppress("DEPRECATION")
        return listOfNotNull(resolved.host)
    }

    private fun loadOrCreateClientIdentity(): Pair<KeyPair, X509Certificate> =
        loadOrCreateClientIdentityInDir(adbDir)

    private fun signAdbToken(privateKey: PrivateKey, token: ByteArray): ByteArray {
        val digestInfoPrefix = byteArrayOf(
            0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E,
            0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
        )
        return Signature.getInstance("NONEwithRSA").run {
            initSign(privateKey)
            update(digestInfoPrefix)
            update(token)
            sign()
        }
    }

    internal data class AdbPacket(val cmd: Int, val arg0: Int, val arg1: Int, val payload: ByteArray)

    internal class NsdResolveQueue<T> {
        private var discoveryStarted = false
        private var completed = false
        private var inFlight = false
        private val pending = ArrayDeque<T>()

        fun markDiscoveryStarted(): Boolean {
            if (completed) {
                discoveryStarted = false
                return false
            }
            discoveryStarted = true
            return true
        }

        fun markDiscoveryFailedOrStopped() {
            discoveryStarted = false
        }

        fun markCompletedOrCancelled() {
            completed = true
            inFlight = false
            pending.clear()
        }

        fun consumeShouldStopDiscovery(): Boolean {
            val shouldStop = discoveryStarted
            discoveryStarted = false
            return shouldStop
        }

        fun onCandidateFound(candidate: T): T? {
            if (completed) return null
            if (!inFlight) {
                inFlight = true
                return candidate
            }
            pending.addLast(candidate)
            return null
        }

        fun onResolveFailed(): T? {
            inFlight = false
            if (completed) return null
            val next = pending.pollFirst() ?: return null
            inFlight = true
            return next
        }

        fun onCandidateEvaluated(accepted: Boolean): T? {
            if (accepted) {
                completed = true
                inFlight = false
                pending.clear()
                return null
            }
            inFlight = false
            if (completed) return null
            val next = pending.pollFirst() ?: return null
            inFlight = true
            return next
        }

        fun isCompleted(): Boolean = completed
        fun isInFlight(): Boolean = inFlight
        fun pendingCount(): Int = pending.size
    }

    companion object {
        private const val TAG = "AdbWirelessManager"
        private const val KEY_ADB_PAIRED = "adb_paired"
        internal const val CMD_CNXN = 0x4E584E43
        internal const val CMD_AUTH = 0x48545541
        internal const val CMD_OPEN = 0x4E45504F
        internal const val CMD_OKAY = 0x59414B4F
        internal const val CMD_WRTE = 0x45545257
        internal const val CMD_CLSE = 0x45534C43
        internal const val CMD_STLS = 0x534C5453
        internal const val ADB_VERSION = 0x01000001
        internal const val MAX_ADB_PAYLOAD = 1024 * 1024

        internal fun validateExplicitPort(explicitPort: Int?): Boolean =
            explicitPort == null || explicitPort in 1..65535

        internal fun isLocalInterfaceAddress(addr: InetAddress): Boolean {
            if (addr.isLoopbackAddress) return true
            return try {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return false
                while (ifaces.hasMoreElements()) {
                    val iface = ifaces.nextElement()
                    val addrs = iface.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val ifaceAddr = addrs.nextElement()
                        if (ifaceAddr.address.contentEquals(addr.address)) {
                            return true
                        }
                    }
                }
                false
            } catch (_: Throwable) {
                false
            }
        }

        internal fun isAcceptableResolvedService(
            port: Int,
            addresses: List<InetAddress>,
            isLocalInterface: (InetAddress) -> Boolean = ::isLocalInterfaceAddress,
        ): Boolean {
            if (port !in 1..65535) return false
            if (addresses.isNotEmpty() && addresses.none { it.isLoopbackAddress || isLocalInterface(it) }) {
                return false
            }
            return true
        }

        internal fun executePairingPipeline(
            rawCode: String,
            explicitPort: Int?,
            portResolver: () -> Int?,
            identityLoader: () -> Pair<KeyPair, X509Certificate>,
            tlsFactory: (KeyPair, X509Certificate) -> SSLContext,
            transportPairing: (Int, KeyPair, SSLContext, String) -> PairingResult,
            onPairedSuccess: () -> Unit = {},
        ): PairingResult {
            val code = AdbSpake2Plus.normalizePairingCode(rawCode) ?: run {
                BridgeLogStore.w(TAG, "Rejected invalid 6-digit ADB pairing code format")
                return PairingResult(false, "Pairing code must be 6 digits")
            }
            if (!validateExplicitPort(explicitPort)) {
                BridgeLogStore.w(TAG, "Rejected out-of-range pairing port: $explicitPort")
                return PairingResult(false, "Invalid port: $explicitPort (must be 1..65535)")
            }
            var resolvedPort: Int? = explicitPort
            return try {
                val port = explicitPort ?: portResolver() ?: run {
                    BridgeLogStore.w(TAG, "Wireless debugging pairing service not found on localhost")
                    return PairingResult(false, "Wireless debugging pairing service not found on localhost")
                }
                resolvedPort = port
                val (keyPair, cert) = identityLoader()
                val sslContext = tlsFactory(keyPair, cert)
                val result = transportPairing(port, keyPair, sslContext, code)
                if (result.success) {
                    onPairedSuccess()
                    BridgeLogStore.i(TAG, "ADB wireless paired on loopback port $port")
                } else {
                    BridgeLogStore.w(TAG, "ADB wireless pairing did not succeed on port=$port: ${result.message}")
                }
                result
            } catch (t: Throwable) {
                val detail = t.message ?: t.javaClass.simpleName
                BridgeLogStore.e(TAG, "ADB pairing failed on port=${resolvedPort ?: "unresolved"}: $detail", t)
                PairingResult(false, detail)
            }
        }

        internal fun loadOrCreateClientIdentityInDir(dir: File): Pair<KeyPair, X509Certificate> {
            if (!dir.exists() && !dir.mkdirs()) {
                throw IOException("Unable to create ADB identity directory: ${dir.absolutePath}")
            }
            val keyFile = File(dir, "key.pk8")
            val certFile = File(dir, "cert.der")
            if (keyFile.isFile && certFile.isFile) {
                try {
                    val kf = KeyFactory.getInstance("RSA")
                    val priv = kf.generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
                    val cf = CertificateFactory.getInstance("X.509")
                    val cert = certFile.inputStream().use { cf.generateCertificate(it) } as X509Certificate
                    if (cert.publicKey is RSAPublicKey) {
                        val kp = KeyPair(cert.publicKey, priv)
                        BridgeLogStore.d(TAG, "Loaded persisted ADB client RSA identity")
                        return kp to cert
                    }
                    BridgeLogStore.w(TAG, "Persisted ADB certificate lacks RSA public key; regenerating identity")
                } catch (t: Throwable) {
                    BridgeLogStore.w(
                        TAG,
                        "Persisted ADB identity corrupt (${t.javaClass.simpleName}); regenerating identity",
                    )
                }
            }
            val gen = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
            val kp = gen.generateKeyPair()
            val certDer = generateSelfSignedCertDer(kp)
            val cert = certDer.inputStream().use {
                CertificateFactory.getInstance("X.509").generateCertificate(it)
            } as X509Certificate
            keyFile.writeBytes(kp.private.encoded)
            certFile.writeBytes(certDer)
            BridgeLogStore.i(TAG, "Generated new ADB client RSA-2048 identity")
            return kp to cert
        }

        internal fun buildTls13ContextForIdentity(kp: KeyPair, cert: X509Certificate): SSLContext {
            val km = object : X509ExtendedKeyManager() {
                override fun getClientAliases(keyType: String?, issuers: Array<out java.security.Principal>?): Array<String> =
                    arrayOf("adb")
                override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out java.security.Principal>?, socket: Socket?): String =
                    "adb"
                override fun chooseEngineClientAlias(keyType: Array<out String>?, issuers: Array<out java.security.Principal>?, engine: SSLEngine?): String =
                    "adb"
                override fun getServerAliases(keyType: String?, issuers: Array<out java.security.Principal>?): Array<String>? = null
                override fun chooseServerAlias(keyType: String?, issuers: Array<out java.security.Principal>?, socket: Socket?): String? = null
                override fun getCertificateChain(alias: String?): Array<X509Certificate> = arrayOf(cert)
                override fun getPrivateKey(alias: String?): PrivateKey = kp.private
            }
            val tm = object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
            return SSLContext.getInstance("TLSv1.3").apply {
                init(arrayOf<KeyManager>(km), arrayOf<TrustManager>(tm), SecureRandom())
            }
        }

        internal fun executeAdbShellSession(
            inp: DataInputStream,
            out: DataOutputStream,
            localId: Int,
            cmd: String,
            signToken: (ByteArray) -> ByteArray,
            upgradeTls: () -> Pair<DataInputStream, DataOutputStream>,
            maxWaitMs: Long = 10_000L,
        ): Boolean {
            return try {
                var curIn = inp
                var curOut = out
                var stlsUsed = false
                var authCount = 0
                var waitingForOpenAck = false
                var openSentAtMs = 0L

                sendAdbPacket(
                    curOut,
                    CMD_CNXN,
                    ADB_VERSION,
                    MAX_ADB_PAYLOAD,
                    "host::\u0000".toByteArray(Charsets.US_ASCII),
                )

                var packets = 0
                while (packets < 64) {
                    if (waitingForOpenAck && System.currentTimeMillis() - openSentAtMs > maxWaitMs) {
                        BridgeLogStore.w(TAG, "Timed out waiting for ADB CMD_OKAY after ${maxWaitMs}ms")
                        return false
                    }
                    val pkt = readAdbPacket(curIn)
                    packets++
                    when (pkt.cmd) {
                        CMD_STLS -> {
                            if (stlsUsed) {
                                BridgeLogStore.w(TAG, "Duplicate CMD_STLS rejected during ADB connect")
                                return false
                            }
                            stlsUsed = true
                            sendAdbPacket(curOut, CMD_STLS, 0x01000000, 0, ByteArray(0))
                            val upgraded = upgradeTls()
                            curIn = upgraded.first
                            curOut = upgraded.second
                        }
                        CMD_AUTH -> {
                            if (authCount >= 1 || pkt.arg0 != 1) {
                                BridgeLogStore.w(
                                    TAG,
                                    "Unexpected or repeated CMD_AUTH (count=$authCount, arg0=${pkt.arg0})",
                                )
                                return false
                            }
                            authCount++
                            val sig = signToken(pkt.payload)
                            sendAdbPacket(curOut, CMD_AUTH, 2, 0, sig)
                        }
                        CMD_CNXN -> {
                            if (waitingForOpenAck) {
                                BridgeLogStore.w(TAG, "Unexpected duplicate CMD_CNXN while waiting for CMD_OKAY")
                                return false
                            }
                            val openArg = "shell:$cmd\u0000".toByteArray(Charsets.UTF_8)
                            sendAdbPacket(curOut, CMD_OPEN, localId, 0, openArg)
                            waitingForOpenAck = true
                            openSentAtMs = System.currentTimeMillis()
                        }
                        CMD_OKAY -> {
                            if (waitingForOpenAck && (pkt.arg1 == localId || pkt.arg1 == 0)) {
                                BridgeLogStore.i(TAG, "ADB shell CMD_OPEN acknowledged (remoteId=${pkt.arg0})")
                                return true
                            }
                            BridgeLogStore.w(
                                TAG,
                                "Unexpected CMD_OKAY (waiting=$waitingForOpenAck arg1=${pkt.arg1})",
                            )
                            return false
                        }
                        CMD_WRTE -> {
                            if (!waitingForOpenAck) {
                                BridgeLogStore.w(TAG, "Unexpected CMD_WRTE before CMD_OPEN")
                                return false
                            }
                            if (pkt.arg0 != 0) {
                                sendAdbPacket(curOut, CMD_OKAY, localId, pkt.arg0, ByteArray(0))
                            }
                            BridgeLogStore.d(TAG, "ADB shell sent ${pkt.payload.size}B before CMD_OKAY")
                        }
                        CMD_CLSE -> {
                            BridgeLogStore.w(
                                TAG,
                                "ADB daemon closed channel before CMD_OKAY (waitingForOpenAck=$waitingForOpenAck)",
                            )
                            return false
                        }
                        else -> {
                            BridgeLogStore.w(TAG, "Unexpected ADB packet cmd=0x${pkt.cmd.toString(16)}")
                            return false
                        }
                    }
                }
                BridgeLogStore.w(TAG, "ADB shell session exceeded packet cap without CMD_OKAY")
                false
            } catch (t: SocketTimeoutException) {
                BridgeLogStore.w(TAG, "ADB shell session timed out: ${t.message ?: "SocketTimeoutException"}")
                false
            } catch (t: EOFException) {
                BridgeLogStore.w(TAG, "ADB shell session EOF before CMD_OKAY")
                false
            } catch (t: Throwable) {
                BridgeLogStore.w(TAG, "ADB shell session error: ${t.message ?: t.javaClass.simpleName}", t)
                false
            }
        }

        internal fun sendAdbPacket(out: DataOutputStream, cmd: Int, arg0: Int, arg1: Int, payload: ByteArray) {
            var crc = 0
            for (b in payload) {
                crc += (b.toInt() and 0xFF)
            }
            val hdr = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(cmd)
                .putInt(arg0)
                .putInt(arg1)
                .putInt(payload.size)
                .putInt(crc)
                .putInt(cmd.inv())
                .array()
            out.write(hdr)
            if (payload.isNotEmpty()) {
                out.write(payload)
            }
            out.flush()
        }

        internal fun readAdbPacket(inp: DataInputStream): AdbPacket {
            val hdrBytes = ByteArray(24)
            inp.readFully(hdrBytes)
            val hdr = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN)
            val cmd = hdr.int
            val arg0 = hdr.int
            val arg1 = hdr.int
            val dataLen = hdr.int
            hdr.int // crc
            val magic = hdr.int
            if (magic != cmd.inv()) {
                throw IOException("ADB packet magic mismatch: cmd=0x${cmd.toString(16)} magic=0x${magic.toString(16)}")
            }
            if (dataLen < 0 || dataLen > MAX_ADB_PAYLOAD) {
                throw IOException("Invalid ADB payload size: $dataLen")
            }
            val payload = ByteArray(dataLen)
            if (dataLen > 0) {
                inp.readFully(payload)
            }
            return AdbPacket(cmd, arg0, arg1, payload)
        }

        private fun generateSelfSignedCertDer(kp: KeyPair): ByteArray {
            val now = System.currentTimeMillis()
            val notBefore = now - TimeUnit.DAYS.toMillis(1)
            val notAfter = now + TimeUnit.DAYS.toMillis(365L * 20L)
            val serial = derInteger(BigInteger(64, SecureRandom()).abs().add(BigInteger.ONE).toByteArray())
            val sigAlg = derSequence(
                byteArrayOf(0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00),
            )
            val cnAttr = derTlv(
                0x31,
                derSequence(
                    derTlv(0x06, byteArrayOf(0x55, 0x04, 0x03)) +
                        derTlv(0x0C, "BleBridge".toByteArray(Charsets.UTF_8)),
                ),
            )
            val name = derSequence(cnAttr)
            val validity = derSequence(derUtcTime(notBefore) + derUtcTime(notAfter))
            val spki = kp.public.encoded
            val tbs = derSequence(
                derTlv(0xA0, derInteger(byteArrayOf(0x02))) +
                    serial +
                    sigAlg +
                    name +
                    validity +
                    name +
                    spki,
            )
            val sig = Signature.getInstance("SHA256withRSA").run {
                initSign(kp.private)
                update(tbs)
                sign()
            }
            val sigBitString = derTlv(0x03, byteArrayOf(0x00) + sig)
            return derSequence(tbs + sigAlg + sigBitString)
        }

        private fun derUtcTime(ms: Long): ByteArray {
            val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            return derTlv(0x17, fmt.format(Date(ms)).toByteArray(Charsets.US_ASCII))
        }

        private fun derInteger(positiveBytes: ByteArray): ByteArray {
            val padded = if ((positiveBytes[0].toInt() and 0x80) != 0) byteArrayOf(0x00) + positiveBytes else positiveBytes
            return derTlv(0x02, padded)
        }

        private fun derSequence(content: ByteArray): ByteArray = derTlv(0x30, content)

        private fun derTlv(tag: Int, content: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(tag)
            val len = content.size
            when {
                len < 128 -> out.write(len)
                len < 256 -> {
                    out.write(0x81)
                    out.write(len)
                }
                else -> {
                    out.write(0x82)
                    out.write(len shr 8)
                    out.write(len and 0xFF)
                }
            }
            out.write(content)
            return out.toByteArray()
        }

        fun buildShellLaunchCommand(packageName: String, token: String): String {
            return "P=\$(pm path $packageName | head -n 1 | cut -d: -f2); " +
                "BLEBRIDGE_TOKEN=$token BLEBRIDGE_VERSION=1 BLEBRIDGE_PACKAGE=$packageName " +
                "CLASSPATH=\$P app_process /system/bin --nice-name=blebridge_shell " +
                "com.blebridge.android.shell.ShellMain </dev/null >/dev/null 2>&1 &"
        }
    }
}
