package com.blebridge.android.shell

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.ssl.SSLSockets
import android.os.Build
import android.util.Base64
import android.util.Log
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.IOException
import java.math.BigInteger
import java.net.InetSocketAddress
import java.net.Socket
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
import java.net.InetAddress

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
        val digits = raw.filter { it.isDigit() }
        return if (digits.length == 6) digits else null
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

    fun buildPeerInfo(pubKey: PublicKey, deviceLabel: String = "BleBridge@${Build.MODEL}"): ByteArray {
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

    private val adbDir: File by lazy {
        File(context.noBackupFilesDir, "adb").apply { mkdirs() }
    }

    fun pairWithCode(rawCode: String, explicitPort: Int? = null): PairingResult {
        val code = AdbSpake2Plus.normalizePairingCode(rawCode)
            ?: return PairingResult(false, "Pairing code must be 6 digits")
        val port = explicitPort ?: discoverNsdPort(AdbSpake2Plus.SERVICE_PAIRING, 10_000L)
            ?: return PairingResult(false, "Wireless debugging pairing service not found on localhost")

        val keyPairAndCert = loadOrCreateClientIdentity()
        val sslContext = buildTls13Context(keyPairAndCert.first, keyPairAndCert.second)

        return try {
            Socket().use { rawSocket ->
                rawSocket.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                rawSocket.tcpNoDelay = true
                rawSocket.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 5_000)

                val sslSocket = sslContext.socketFactory.createSocket(
                    rawSocket,
                    "127.0.0.1",
                    port,
                    true,
                ) as SSLSocket
                sslSocket.use { tls ->
                    tls.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                    tls.enabledProtocols = arrayOf("TLSv1.3")
                    tls.startHandshake()

                    val ekm = SSLSockets.exportKeyingMaterial(
                        tls,
                        AdbSpake2Plus.TLS_EXPORTER_LABEL,
                        null,
                        AdbSpake2Plus.TLS_EXPORTER_LEN,
                    ) ?: return PairingResult(false, "TLSv1.3 exporter unavailable")

                    val passwordBytes = code.toByteArray(Charsets.UTF_8) + ekm
                    val spake = AdbSpake2Plus.Spake2Party(isClient = true, passwordBytes = passwordBytes)
                    val clientMsg = spake.generatePublicMessage()

                    val dataOut = DataOutputStream(tls.outputStream)
                    val dataIn = DataInputStream(tls.inputStream)

                    AdbSpake2Plus.writePairingPacket(dataOut, 0x00, clientMsg)
                    val serverMsg = AdbSpake2Plus.readPairingPacket(dataIn, 0x00)
                    val sharedSecret = spake.processPeerMessage(serverMsg)
                        ?: return PairingResult(false, "Invalid SPAKE2+ point from ADB daemon")

                    val aesKey = AdbSpake2Plus.deriveAes128GcmKey(sharedSecret)
                    val peerInfoPlain = AdbSpake2Plus.buildPeerInfo(keyPairAndCert.first.public)
                    AdbSpake2Plus.writePairingPacket(
                        dataOut,
                        0x01,
                        AdbSpake2Plus.encryptPeerInfo(aesKey, 0L, peerInfoPlain),
                    )
                    val peerReplyEnc = AdbSpake2Plus.readPairingPacket(dataIn, 0x01)
                    val peerReplyPlain = try {
                        AdbSpake2Plus.decryptPeerInfo(aesKey, 1L, peerReplyEnc)
                    } catch (_: Throwable) {
                        return PairingResult(false, "Wrong pairing code")
                    }
                    if (peerReplyPlain.size != AdbSpake2Plus.PEER_INFO_BYTES) {
                        return PairingResult(false, "Malformed ADB peer info")
                    }
                    persistPairedState(true)
                    PairingResult(true, "ADB wireless paired on port $port")
                }
            }
        } catch (t: Throwable) {
            PairingResult(false, t.message ?: t.javaClass.simpleName)
        }
    }

    /** Connects to `_adb-tls-connect._tcp` on loopback and starts [ShellMain] via `app_process`. */
    fun launchShellService(explicitPort: Int? = null): Boolean {
        val port = explicitPort
            ?: discoverNsdPort(AdbSpake2Plus.SERVICE_CONNECT, 6_000L)
            ?: return false

        val token = ensureShellToken()
        val cmd = buildShellLaunchCommand(context.packageName, token)
        val (keyPair, cert) = loadOrCreateClientIdentity()
        val sslContext = buildTls13Context(keyPair, cert)

        return try {
            Socket().use { tcp ->
                tcp.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                tcp.tcpNoDelay = true
                tcp.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), 5_000)

                val out = DataOutputStream(tcp.getOutputStream())
                val inp = DataInputStream(tcp.getInputStream())
                sendAdbPacket(out, CMD_CNXN, ADB_VERSION, MAX_ADB_PAYLOAD, "host::\u0000".toByteArray(Charsets.US_ASCII))

                var curOut = out
                var curIn = inp
                var localId = 1

                while (true) {
                    val pkt = readAdbPacket(curIn)
                    when (pkt.cmd) {
                        CMD_STLS -> {
                            sendAdbPacket(curOut, CMD_STLS, 0x01000000, 0, ByteArray(0))
                            val tlsSocket = sslContext.socketFactory.createSocket(
                                tcp,
                                "127.0.0.1",
                                port,
                                true,
                            ) as SSLSocket
                            tlsSocket.soTimeout = AdbSpake2Plus.SO_TIMEOUT_MS
                            tlsSocket.enabledProtocols = arrayOf("TLSv1.3")
                            tlsSocket.startHandshake()
                            curOut = DataOutputStream(tlsSocket.outputStream)
                            curIn = DataInputStream(tlsSocket.inputStream)
                        }
                        CMD_AUTH -> {
                            if (pkt.arg0 == 1) {
                                val sig = signAdbToken(keyPair.private, pkt.payload)
                                sendAdbPacket(curOut, CMD_AUTH, 2, 0, sig)
                            }
                        }
                        CMD_CNXN -> {
                            val openArg = "shell:$cmd\u0000".toByteArray(Charsets.UTF_8)
                            sendAdbPacket(curOut, CMD_OPEN, localId, 0, openArg)
                            return@use true
                        }
                        else -> return@use false
                    }
                }
                @Suppress("UNREACHABLE_CODE")
                false
            }
        } catch (t: Throwable) {
            Log.w(TAG, "launchShellService failed: ${t.message}")
            false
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

    @Suppress("DEPRECATION")
    private fun discoverNsdPort(serviceType: String, timeoutMs: Long): Int? {
        val nsd = context.getSystemService(NsdManager::class.java) ?: return null
        val portHolder = AtomicInteger(-1)
        val latch = CountDownLatch(1)
        val discoveryListener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                latch.countDown()
            }
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onServiceLost(serviceInfo: NsdServiceInfo) {}
            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                nsd.resolveService(
                    serviceInfo,
                    object : NsdManager.ResolveListener {
                        override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {}
                        override fun onServiceResolved(resolved: NsdServiceInfo) {
                            if (resolved.port > 0) {
                                portHolder.compareAndSet(-1, resolved.port)
                                latch.countDown()
                            }
                        }
                    },
                )
            }
        }
        return try {
            nsd.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, discoveryListener)
            latch.await(timeoutMs, TimeUnit.MILLISECONDS)
            portHolder.get().takeIf { it > 0 }
        } catch (_: Throwable) {
            null
        } finally {
            try {
                nsd.stopServiceDiscovery(discoveryListener)
            } catch (_: Throwable) {
            }
        }
    }

    private fun loadOrCreateClientIdentity(): Pair<KeyPair, X509Certificate> {
        val keyFile = File(adbDir, "key.pk8")
        val certFile = File(adbDir, "cert.der")
        if (keyFile.isFile && certFile.isFile) {
            try {
                val kf = KeyFactory.getInstance("RSA")
                val priv = kf.generatePrivate(PKCS8EncodedKeySpec(keyFile.readBytes()))
                val cf = CertificateFactory.getInstance("X.509")
                val cert = cf.generateCertificate(certFile.inputStream()) as X509Certificate
                val kp = KeyPair(cert.publicKey, priv)
                return kp to cert
            } catch (_: Throwable) {
            }
        }
        val gen = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
        val kp = gen.generateKeyPair()
        val certDer = generateSelfSignedCertDer(kp)
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(certDer.inputStream()) as X509Certificate
        keyFile.writeBytes(kp.private.encoded)
        certFile.writeBytes(certDer)
        return kp to cert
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

    private fun buildTls13Context(kp: KeyPair, cert: X509Certificate): SSLContext {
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

    private data class AdbPacket(val cmd: Int, val arg0: Int, val arg1: Int, val payload: ByteArray)

    private fun sendAdbPacket(out: DataOutputStream, cmd: Int, arg0: Int, arg1: Int, payload: ByteArray) {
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

    private fun readAdbPacket(inp: DataInputStream): AdbPacket {
        val hdrBytes = ByteArray(24)
        inp.readFully(hdrBytes)
        val hdr = ByteBuffer.wrap(hdrBytes).order(ByteOrder.LITTLE_ENDIAN)
        val cmd = hdr.int
        val arg0 = hdr.int
        val arg1 = hdr.int
        val dataLen = hdr.int
        hdr.int // crc
        hdr.int // magic
        if (dataLen < 0 || dataLen > MAX_ADB_PAYLOAD) {
            throw IOException("Invalid ADB payload size: $dataLen")
        }
        val payload = ByteArray(dataLen)
        if (dataLen > 0) {
            inp.readFully(payload)
        }
        return AdbPacket(cmd, arg0, arg1, payload)
    }

    companion object {
        private const val TAG = "AdbWirelessManager"
        private const val KEY_ADB_PAIRED = "adb_paired"
        private const val CMD_CNXN = 0x4E584E43
        private const val CMD_AUTH = 0x48545541
        private const val CMD_OPEN = 0x4E45504F
        private const val CMD_STLS = 0x534C5453
        private const val ADB_VERSION = 0x01000001
        private const val MAX_ADB_PAYLOAD = 1024 * 1024

        fun buildShellLaunchCommand(packageName: String, token: String): String {
            return "P=\$(pm path $packageName | head -n 1 | cut -d: -f2); " +
                "BLEBRIDGE_TOKEN=$token BLEBRIDGE_VERSION=1 BLEBRIDGE_PACKAGE=$packageName " +
                "CLASSPATH=\$P app_process /system/bin --nice-name=blebridge_shell " +
                "com.blebridge.android.shell.ShellMain </dev/null >/dev/null 2>&1 &"
        }
    }
}
