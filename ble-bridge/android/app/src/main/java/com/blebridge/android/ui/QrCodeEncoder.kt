package com.blebridge.android.ui

import android.graphics.Bitmap
import android.graphics.Color

/**
 * Pure Kotlin offline ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1..10).
 * Designed specifically to encode offline pairing URIs such as `blebridge://pair:<pub>:<token>`
 * with zero third-party or network dependencies.
 */
object QrCodeEncoder {

    data class QrMatrix(val size: Int, val modules: BooleanArray) {
        operator fun get(x: Int, y: Int): Boolean {
            require(x in 0 until size && y in 0 until size)
            return modules[y * size + x]
        }

        internal operator fun set(x: Int, y: Int, dark: Boolean) {
            modules[y * size + x] = dark
        }
    }

    private data class VersionSpec(
        val version: Int,
        val totalCodewords: Int,
        val ecCodewordsPerBlock: Int,
        val numBlocksGroup1: Int,
        val dataCodewordsPerBlock1: Int,
        val numBlocksGroup2: Int,
        val dataCodewordsPerBlock2: Int,
        val alignmentCenters: IntArray,
    ) {
        val totalDataCodewords: Int
            get() = numBlocksGroup1 * dataCodewordsPerBlock1 + numBlocksGroup2 * dataCodewordsPerBlock2
        val byteCapacity: Int
            get() = totalDataCodewords - 2 // 4-bit mode + 8-bit/16-bit length header
    }

    // ECC Level L parameters from ISO/IEC 18004 Table 9 for Versions 1..10
    private val VERSION_SPECS = listOf(
        VersionSpec(1, 26, 7, 1, 19, 0, 0, intArrayOf()),
        VersionSpec(2, 44, 10, 1, 34, 0, 0, intArrayOf(6, 18)),
        VersionSpec(3, 70, 15, 1, 55, 0, 0, intArrayOf(6, 22)),
        VersionSpec(4, 100, 20, 1, 80, 0, 0, intArrayOf(6, 26)),
        VersionSpec(5, 134, 26, 1, 108, 0, 0, intArrayOf(6, 30)),
        VersionSpec(6, 172, 18, 2, 68, 0, 0, intArrayOf(6, 34)),
        VersionSpec(7, 196, 20, 2, 78, 0, 0, intArrayOf(6, 22, 38)),
        VersionSpec(8, 242, 24, 2, 97, 0, 0, intArrayOf(6, 24, 42)),
        VersionSpec(9, 292, 30, 2, 116, 0, 0, intArrayOf(6, 26, 46)),
        VersionSpec(10, 346, 18, 2, 68, 2, 69, intArrayOf(6, 28, 50)),
    )

    private val GF_EXP = IntArray(512)
    private val GF_LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            GF_EXP[i] = x
            GF_LOG[x] = i
            x = x shl 1
            if (x and 0x100 != 0) {
                x = x xor 0x11D
            }
        }
        for (i in 255 until 512) {
            GF_EXP[i] = GF_EXP[i - 255]
        }
    }

    /** Encodes [payload] into a boolean [QrMatrix]. */
    fun encodeMatrix(payload: String): QrMatrix {
        val dataBytes = payload.toByteArray(Charsets.UTF_8)
        require(dataBytes.isNotEmpty()) { "QR payload must not be empty" }
        val spec = VERSION_SPECS.firstOrNull { dataBytes.size <= it.byteCapacity }
            ?: throw IllegalArgumentException("Payload too large for v10 Level L (${dataBytes.size} bytes)")

        val size = 17 + spec.version * 4
        val dataCodewords = encodeDataCodewords(dataBytes, spec)
        val interleaved = interleaveWithEcc(dataCodewords, spec)
        val allBits = buildBitStream(interleaved)

        // Evaluate masks 0..7 and choose lowest penalty score
        var bestMatrix: QrMatrix? = null
        var bestPenalty = Int.MAX_VALUE
        for (mask in 0..7) {
            val matrix = QrMatrix(size, BooleanArray(size * size))
            val isFunction = BooleanArray(size * size)
            drawFunctionPatterns(matrix, isFunction, spec)
            placeDataBits(matrix, isFunction, allBits)
            applyMask(matrix, isFunction, mask)
            drawFormatBits(matrix, mask)
            if (spec.version >= 7) {
                drawVersionBits(matrix, spec.version)
            }
            val penalty = computePenaltyScore(matrix)
            if (penalty < bestPenalty) {
                bestPenalty = penalty
                bestMatrix = matrix
            }
        }
        return bestMatrix!!
    }

    /** Renders [payload] into an ARGB_8888 [Bitmap] with a 4-module white quiet zone. */
    fun encode(payload: String, sizePx: Int = 512): Bitmap {
        val matrix = encodeMatrix(payload)
        val quiet = 4
        val totalModules = matrix.size + quiet * 2
        val targetPx = sizePx.coerceAtLeast(totalModules * 2)
        val bmp = Bitmap.createBitmap(targetPx, targetPx, Bitmap.Config.ARGB_8888)
        val pixels = IntArray(targetPx * targetPx) { Color.WHITE }

        for (py in 0 until targetPx) {
            val my = (py * totalModules) / targetPx - quiet
            if (my !in 0 until matrix.size) continue
            val rowOffset = py * targetPx
            for (px in 0 until targetPx) {
                val mx = (px * totalModules) / targetPx - quiet
                if (mx in 0 until matrix.size && matrix[mx, my]) {
                    pixels[rowOffset + px] = Color.BLACK
                }
            }
        }
        bmp.setPixels(pixels, 0, targetPx, 0, 0, targetPx, targetPx)
        return bmp
    }

    private fun encodeDataCodewords(data: ByteArray, spec: VersionSpec): IntArray {
        val bits = ArrayList<Int>(spec.totalDataCodewords * 8)
        fun appendBits(value: Int, width: Int) {
            for (b in width - 1 downTo 0) {
                bits.add((value ushr b) and 1)
            }
        }
        // Byte mode indicator = 0100
        appendBits(0b0100, 4)
        // Character count indicator: 8 bits for versions 1..9, 16 bits for 10+
        val countBits = if (spec.version <= 9) 8 else 16
        appendBits(data.size, countBits)
        for (byte in data) {
            appendBits(byte.toInt() and 0xFF, 8)
        }
        val capBits = spec.totalDataCodewords * 8
        val termBits = minOf(4, capBits - bits.size)
        repeat(termBits) { bits.add(0) }
        while (bits.size % 8 != 0) bits.add(0)

        val codewords = IntArray(spec.totalDataCodewords)
        val dataWords = bits.size / 8
        for (i in 0 until dataWords) {
            var w = 0
            for (bit in 0 until 8) {
                w = (w shl 1) or bits[i * 8 + bit]
            }
            codewords[i] = w
        }
        var padIdx = dataWords
        var toggle = 0
        while (padIdx < codewords.size) {
            codewords[padIdx++] = if (toggle % 2 == 0) 0xEC else 0x11
            toggle++
        }
        return codewords
    }

    private fun interleaveWithEcc(dataCodewords: IntArray, spec: VersionSpec): IntArray {
        val genPoly = rsGeneratorPoly(spec.ecCodewordsPerBlock)
        val totalBlocks = spec.numBlocksGroup1 + spec.numBlocksGroup2
        val dataBlocks = ArrayList<IntArray>(totalBlocks)
        val eccBlocks = ArrayList<IntArray>(totalBlocks)

        var offset = 0
        repeat(spec.numBlocksGroup1) {
            val block = dataCodewords.copyOfRange(offset, offset + spec.dataCodewordsPerBlock1)
            offset += spec.dataCodewordsPerBlock1
            dataBlocks.add(block)
            eccBlocks.add(rsComputeRemainder(block, genPoly))
        }
        repeat(spec.numBlocksGroup2) {
            val block = dataCodewords.copyOfRange(offset, offset + spec.dataCodewordsPerBlock2)
            offset += spec.dataCodewordsPerBlock2
            dataBlocks.add(block)
            eccBlocks.add(rsComputeRemainder(block, genPoly))
        }

        val out = IntArray(spec.totalCodewords)
        var outIdx = 0
        val maxDataLen = maxOf(spec.dataCodewordsPerBlock1, spec.dataCodewordsPerBlock2)
        for (col in 0 until maxDataLen) {
            for (blk in dataBlocks) {
                if (col < blk.size) out[outIdx++] = blk[col]
            }
        }
        for (col in 0 until spec.ecCodewordsPerBlock) {
            for (ecc in eccBlocks) {
                out[outIdx++] = ecc[col]
            }
        }
        return out
    }

    private fun buildBitStream(codewords: IntArray): BooleanArray {
        val bits = BooleanArray(codewords.size * 8)
        for (i in codewords.indices) {
            val w = codewords[i]
            for (b in 0 until 8) {
                bits[i * 8 + b] = ((w ushr (7 - b)) and 1) != 0
            }
        }
        return bits
    }

    private fun gfMul(a: Int, b: Int): Int {
        if (a == 0 || b == 0) return 0
        return GF_EXP[GF_LOG[a] + GF_LOG[b]]
    }

    private fun rsGeneratorPoly(degree: Int): IntArray {
        var poly = intArrayOf(1)
        for (i in 0 until degree) {
            val next = IntArray(poly.size + 1)
            val factor = GF_EXP[i]
            for (j in poly.indices) {
                next[j] = next[j] xor poly[j]
                next[j + 1] = next[j + 1] xor gfMul(poly[j], factor)
            }
            poly = next
        }
        return poly
    }

    private fun rsComputeRemainder(data: IntArray, genPoly: IntArray): IntArray {
        val eccLen = genPoly.size - 1
        val rem = IntArray(eccLen)
        for (d in data) {
            val factor = d xor rem[0]
            System.arraycopy(rem, 1, rem, 0, eccLen - 1)
            rem[eccLen - 1] = 0
            for (j in 0 until eccLen) {
                rem[j] = rem[j] xor gfMul(genPoly[j + 1], factor)
            }
        }
        return rem
    }

    private fun drawFunctionPatterns(matrix: QrMatrix, isFunction: BooleanArray, spec: VersionSpec) {
        val size = matrix.size
        fun setFn(x: Int, y: Int, dark: Boolean) {
            if (x in 0 until size && y in 0 until size) {
                matrix[x, y] = dark
                isFunction[y * size + x] = true
            }
        }

        // Timing patterns
        for (i in 0 until size) {
            setFn(i, 6, i % 2 == 0)
            setFn(6, i, i % 2 == 0)
        }

        // Three 7x7 finder patterns + 1-module white separator border
        val origins = listOf(0 to 0, (size - 7) to 0, 0 to (size - 7))
        for ((ox, oy) in origins) {
            for (dy in -1..7) {
                for (dx in -1..7) {
                    val xx = ox + dx
                    val yy = oy + dy
                    if (xx !in 0 until size || yy !in 0 until size) continue
                    val inFinder = dx in 0..6 && dy in 0..6
                    val dark = inFinder && (
                        dx == 0 || dx == 6 || dy == 0 || dy == 6 ||
                            (dx in 2..4 && dy in 2..4)
                        )
                    setFn(xx, yy, dark)
                }
            }
        }

        // Alignment patterns (5x5)
        val centers = spec.alignmentCenters
        for (cy in centers) {
            for (cx in centers) {
                val overlapsFinder =
                    (cx <= 8 && cy <= 8) ||
                        (cx >= size - 9 && cy <= 8) ||
                        (cx <= 8 && cy >= size - 9)
                if (overlapsFinder) continue
                for (dy in -2..2) {
                    for (dx in -2..2) {
                        val dist = maxOf(kotlin.math.abs(dx), kotlin.math.abs(dy))
                        setFn(cx + dx, cy + dy, dist != 1)
                    }
                }
            }
        }

        // Reserve format info cells around finders + dark module
        for (i in 0..8) {
            if (i != 6) {
                setFn(8, i, false)
                setFn(i, 8, false)
            }
        }
        for (i in 0..7) {
            setFn(size - 1 - i, 8, false)
        }
        for (i in 0..6) {
            setFn(8, size - 1 - i, false)
        }
        setFn(8, size - 8, true) // Mandatory dark module

        // Reserve 6x3 version info areas for Version >= 7
        if (spec.version >= 7) {
            for (i in 0 until 6) {
                for (j in 0 until 3) {
                    setFn(size - 11 + j, i, false)
                    setFn(i, size - 11 + j, false)
                }
            }
        }
    }

    private fun placeDataBits(matrix: QrMatrix, isFunction: BooleanArray, bits: BooleanArray) {
        val size = matrix.size
        var bitIdx = 0
        var rightCol = size - 1
        while (rightCol >= 1) {
            if (rightCol == 6) rightCol--
            for (vert in 0 until size) {
                for (dx in 0..1) {
                    val x = rightCol - dx
                    val upward = ((rightCol + 1) and 2) == 0
                    val y = if (upward) size - 1 - vert else vert
                    if (!isFunction[y * size + x]) {
                        val bit = if (bitIdx < bits.size) bits[bitIdx++] else false
                        matrix[x, y] = bit
                    }
                }
            }
            rightCol -= 2
        }
    }

    private fun applyMask(matrix: QrMatrix, isFunction: BooleanArray, mask: Int) {
        val size = matrix.size
        for (y in 0 until size) {
            for (x in 0 until size) {
                if (isFunction[y * size + x]) continue
                val invert = when (mask) {
                    0 -> (x + y) % 2 == 0
                    1 -> y % 2 == 0
                    2 -> x % 3 == 0
                    3 -> (x + y) % 3 == 0
                    4 -> ((y / 2) + (x / 3)) % 2 == 0
                    5 -> (x * y) % 2 + (x * y) % 3 == 0
                    6 -> (((x * y) % 2) + ((x * y) % 3)) % 2 == 0
                    7 -> (((x + y) % 2) + ((x * y) % 3)) % 2 == 0
                    else -> false
                }
                if (invert) {
                    matrix[x, y] = !matrix[x, y]
                }
            }
        }
    }

    private fun drawFormatBits(matrix: QrMatrix, mask: Int) {
        val size = matrix.size
        // ECC Level L = 01
        val data = (0b01 shl 3) or (mask and 0x07)
        var rem = data shl 10
        val poly = 0b10100110111
        for (bit in 14 downTo 10) {
            if (((rem ushr bit) and 1) != 0) {
                rem = rem xor (poly shl (bit - 10))
            }
        }
        val bits = ((data shl 10) or rem) xor 0b101010000010010

        for (i in 0..5) {
            matrix[8, i] = ((bits ushr i) and 1) != 0
        }
        matrix[8, 7] = ((bits ushr 6) and 1) != 0
        matrix[8, 8] = ((bits ushr 7) and 1) != 0
        matrix[7, 8] = ((bits ushr 8) and 1) != 0
        for (i in 9..14) {
            matrix[14 - i, 8] = ((bits ushr i) and 1) != 0
        }
        for (i in 0..7) {
            matrix[size - 1 - i, 8] = ((bits ushr i) and 1) != 0
        }
        for (i in 8..14) {
            matrix[8, size - 15 + i] = ((bits ushr i) and 1) != 0
        }
    }

    private fun drawVersionBits(matrix: QrMatrix, version: Int) {
        val size = matrix.size
        var rem = version shl 12
        val poly = 0b1111100100101
        for (bit in 17 downTo 12) {
            if (((rem ushr bit) and 1) != 0) {
                rem = rem xor (poly shl (bit - 12))
            }
        }
        val bits = (version shl 12) or rem
        for (i in 0 until 18) {
            val dark = ((bits ushr i) and 1) != 0
            val a = size - 11 + (i % 3)
            val b = i / 3
            matrix[a, b] = dark
            matrix[b, a] = dark
        }
    }

    private fun computePenaltyScore(matrix: QrMatrix): Int {
        val n = matrix.size
        var score = 0
        // N1: adjacent same-color modules in rows and columns
        for (y in 0 until n) {
            var runColor = matrix[0, y]
            var runLen = 1
            for (x in 1 until n) {
                if (matrix[x, y] == runColor) {
                    runLen++
                } else {
                    if (runLen >= 5) score += 3 + (runLen - 5)
                    runColor = matrix[x, y]
                    runLen = 1
                }
            }
            if (runLen >= 5) score += 3 + (runLen - 5)
        }
        for (x in 0 until n) {
            var runColor = matrix[x, 0]
            var runLen = 1
            for (y in 1 until n) {
                if (matrix[x, y] == runColor) {
                    runLen++
                } else {
                    if (runLen >= 5) score += 3 + (runLen - 5)
                    runColor = matrix[x, y]
                    runLen = 1
                }
            }
            if (runLen >= 5) score += 3 + (runLen - 5)
        }
        // N2: 2x2 uniform blocks
        for (y in 0 until n - 1) {
            for (x in 0 until n - 1) {
                val c = matrix[x, y]
                if (matrix[x + 1, y] == c && matrix[x, y + 1] == c && matrix[x + 1, y + 1] == c) {
                    score += 3
                }
            }
        }
        return score
    }
}
