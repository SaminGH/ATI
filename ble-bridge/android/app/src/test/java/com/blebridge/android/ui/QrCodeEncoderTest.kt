package com.blebridge.android.ui

import com.blebridge.android.crypto.LinkKeyManager
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class QrCodeEncoderTest {

    @Test
    fun encodesBleBridgePairUriIntoValidDeterministicMatrix() {
        val pub65 = ByteArray(65) { i -> if (i == 0) 0x04 else (i * 3).toByte() }
        val token = ByteArray(16) { i -> (i + 0x20).toByte() }
        val payload = "${LinkKeyManager.QR_PREFIX}${LinkKeyManager.b64UrlEncode(pub65)}:${LinkKeyManager.b64UrlEncode(token)}"
        assertEquals(124, payload.length)

        val m1 = QrCodeEncoder.encodeMatrix(payload)
        val m2 = QrCodeEncoder.encodeMatrix(payload)
        assertArrayEquals(m1.modules, m2.modules)

        // Version 6 (17 + 6*4 = 41x41) fits up to 134 bytes at Level L
        assertEquals(41, m1.size)

        // Check all three 7x7 finder corners (top-left, top-right, bottom-left)
        val finderOrigins = listOf(0 to 0, (m1.size - 7) to 0, 0 to (m1.size - 7))
        for ((ox, oy) in finderOrigins) {
            for (y in 0..6) {
                assertTrue(m1[ox + y, oy])
                assertTrue(m1[ox, oy + y])
                assertTrue(m1[ox + y, oy + 6])
                assertTrue(m1[ox + 6, oy + y])
            }
            for (dy in 2..4) {
                for (dx in 2..4) {
                    assertTrue(m1[ox + dx, oy + dy])
                }
            }
        }
        // Dark module at (8, size - 8)
        assertTrue(m1[8, m1.size - 8])
        // Timing pattern alternating at row 6
        assertTrue(m1[8, 6])
        assertFalse(m1[9, 6])
    }

    @Test
    fun rejectsEmptyAndOversizedPayloads() {
        try {
            QrCodeEncoder.encodeMatrix("")
            fail("Expected empty payload rejection")
        } catch (_: IllegalArgumentException) {
        }
        try {
            QrCodeEncoder.encodeMatrix("A".repeat(400))
            fail("Expected oversized payload rejection")
        } catch (_: IllegalArgumentException) {
        }
    }
}
