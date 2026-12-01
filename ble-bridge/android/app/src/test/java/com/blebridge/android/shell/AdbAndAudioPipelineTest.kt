package com.blebridge.android.shell

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import kotlin.math.abs

class AdbAndAudioPipelineTest {

    @Test
    fun spake2PlusClientAndServerConvergeAndRejectWrongPin() {
        val ekm = ByteArray(64) { (it * 3 + 7).toByte() }
        val client = AdbSpake2Plus.Spake2Party(
            isClient = true,
            passwordBytes = "123456".toByteArray(Charsets.UTF_8) + ekm,
            randomSeed64 = ByteArray(64) { 0x11 },
        )
        val server = AdbSpake2Plus.Spake2Party(
            isClient = false,
            passwordBytes = "123456".toByteArray(Charsets.UTF_8) + ekm,
            randomSeed64 = ByteArray(64) { 0x22 },
        )

        val msgA = client.generatePublicMessage()
        val msgB = server.generatePublicMessage()
        assertEquals(32, msgA.size)
        assertEquals(32, msgB.size)

        val sharedA = client.processPeerMessage(msgB)
        val sharedB = server.processPeerMessage(msgA)
        assertNotNull(sharedA)
        assertNotNull(sharedB)
        assertArrayEquals(sharedA, sharedB)

        val aesA = AdbSpake2Plus.deriveAes128GcmKey(sharedA!!)
        val aesB = AdbSpake2Plus.deriveAes128GcmKey(sharedB!!)
        assertEquals(16, aesA.size)
        assertArrayEquals(aesA, aesB)

        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val peerInfo = AdbSpake2Plus.buildPeerInfo(kp.public as RSAPublicKey, "BleBridge@UnitTest")
        assertEquals(8192, peerInfo.size)
        val ct = AdbSpake2Plus.encryptPeerInfo(aesA, 0L, peerInfo)
        val pt = AdbSpake2Plus.decryptPeerInfo(aesB, 0L, ct)
        assertArrayEquals(peerInfo, pt)

        // Wrong PIN derives different AES key and GCM tag verification fails
        val wrongServer = AdbSpake2Plus.Spake2Party(
            isClient = false,
            passwordBytes = "654321".toByteArray(Charsets.UTF_8) + ekm,
            randomSeed64 = ByteArray(64) { 0x22 },
        )
        val msgWrongB = wrongServer.generatePublicMessage()
        val wrongShared = client.processPeerMessage(msgWrongB)!!
        val aesWrong = AdbSpake2Plus.deriveAes128GcmKey(wrongShared)
        assertFalse(aesWrong.contentEquals(aesA))
        var rejected = false
        try {
            AdbSpake2Plus.decryptPeerInfo(aesWrong, 0L, ct)
        } catch (_: Throwable) {
            rejected = true
        }
        assertTrue("Expected wrong-PIN PeerInfo decryption to fail GCM tag check", rejected)
    }

    @Test
    fun pairingCodeValidationAndRsa524StructEncoding() {
        assertEquals("048291", AdbSpake2Plus.normalizePairingCode("048-291"))
        assertEquals("123456", AdbSpake2Plus.normalizePairingCode(" 123 456 "))
        assertNull(AdbSpake2Plus.normalizePairingCode("12345"))
        assertNull(AdbSpake2Plus.normalizePairingCode("1234567"))
        assertNull(AdbSpake2Plus.normalizePairingCode("12ab56"))

        val kp = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val adbKey = AdbSpake2Plus.encodeAdbRsaPublicKey(kp.public as RSAPublicKey)
        assertEquals(524, adbKey.size)
        // First 4 bytes = 64 in little-endian
        assertEquals(64, adbKey[0].toInt() and 0xFF)
    }

    @Test
    fun audioFramingTelemetryAndUlawRoundtripAreExactAndBoundsSafe() {
        // Pack and unpack Opus frames
        val frame1 = byteArrayOf(0x01, 0x02, 0x03, 0x04)
        val frame2 = byteArrayOf(0x0A, 0x0B, 0x0C)
        val pkt = AudioCodecPipeline.packAudioFrames(seq = 0x1234, codec = AudioCodecPipeline.CODEC_OPUS, frames = listOf(frame1, frame2))
        val unpacked = AudioCodecPipeline.unpackAudioFrames(pkt)
        assertNotNull(unpacked)
        assertEquals(0x1234, unpacked!!.seq)
        assertEquals(AudioCodecPipeline.CODEC_OPUS, unpacked.codec)
        assertEquals(2, unpacked.count)
        assertArrayEquals(frame1, unpacked.frames[0])
        assertArrayEquals(frame2, unpacked.frames[1])

        // Telemetry rx & vq roundtrip
        val rxPkt = AudioCodecPipeline.packRxTelemetry(seq = 99, ackedBytes = 9876543210L)
        val rxDec = AudioCodecPipeline.unpackTelemetry(rxPkt)
        assertNotNull(rxDec)
        assertEquals("rx", rxDec!!.kind)
        assertEquals(9876543210L, rxDec.ackedBytes)

        val vqPkt = AudioCodecPipeline.packVqTelemetry(seq = 100, metric0 = 500L, metric1 = 480L, routeKind = 2)
        val vqDec = AudioCodecPipeline.unpackTelemetry(vqPkt)
        assertNotNull(vqDec)
        assertEquals("vq", vqDec!!.kind)
        assertEquals(500L, vqDec.metric0)
        assertEquals(480L, vqDec.metric1)
        assertEquals(2, vqDec.routeKind)

        // Bounds-safe handling on truncated / oversized length claims
        assertNull(AudioCodecPipeline.unpackAudioFrames(byteArrayOf(0x01, 0x02)))
        assertNull(AudioCodecPipeline.unpackAudioFrames(byteArrayOf(0x01, 0x00, 0x01, 0x01, 0x7F, 0x00, 0x05)))
        assertNull(AudioCodecPipeline.unpackTelemetry(byteArrayOf(0x01, 0x00, 0x00, 0x00, 'v'.code.toByte(), 'q'.code.toByte())))

        // 16 kHz -> 8 kHz u-law -> 16 kHz PCM linear roundtrip check (1280 bytes = 40ms @ 16kHz)
        val pcm16k = ByteArray(AudioCodecPipeline.FRAME_BYTES_40MS_16K)
        for (i in 0 until pcm16k.size / 2) {
            val sample = (12000 * kotlin.math.sin(2.0 * Math.PI * i / 32.0)).toInt()
            pcm16k[i * 2] = (sample and 0xFF).toByte()
            pcm16k[i * 2 + 1] = (sample ushr 8).toByte()
        }
        val ulaw8k = AudioCodecPipeline.encodePcm16kToUlaw8k(pcm16k)
        assertEquals(320, ulaw8k.size)
        val restored = AudioCodecPipeline.decodeUlaw8kToPcm16k(ulaw8k)
        assertEquals(1280, restored.size)
        val peakErr = abs(AudioCodecPipeline.computeRmsAmplitude(pcm16k) - AudioCodecPipeline.computeRmsAmplitude(restored))
        assertTrue("Expected u-law RMS fidelity within tolerance, err=$peakErr", peakErr < 1500)
        assertNotEquals(0, AudioCodecPipeline.computeRmsAmplitude(restored))
    }
}
