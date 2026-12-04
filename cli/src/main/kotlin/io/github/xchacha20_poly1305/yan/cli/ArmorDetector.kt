package io.github.xchacha20_poly1305.yan.cli

import io.github.xchacha20_poly1305.yan.Armor
import java.io.BufferedInputStream
import java.io.InputStream

object ArmorDetector {
    private const val MAX_LEADING_WHITESPACE = 1024
    private const val MARK_LIMIT = 2048
    private val BEGIN_BYTES = Armor.BEGIN_LINE.toByteArray(Charsets.US_ASCII)

    data class DetectResult(val inputStream: InputStream, val isArmored: Boolean)

    /**
     * Peeks into [input] and detects whether it begins with optional ASCII whitespace followed by
     * [Armor.BEGIN_LINE], resetting the stream back to its initial position.
     */
    fun detect(input: InputStream): DetectResult {
        val buffered = input as? BufferedInputStream ?: BufferedInputStream(input, MARK_LIMIT)
        buffered.mark(MARK_LIMIT)

        var whitespaceCount = 0
        var nextByte = buffered.read()
        while (nextByte >= 0 && isAsciiWhitespace(nextByte)) {
            whitespaceCount++
            if (whitespaceCount > MAX_LEADING_WHITESPACE) {
                buffered.reset()
                return DetectResult(buffered, false)
            }
            nextByte = buffered.read()
        }

        if (nextByte < 0) {
            buffered.reset()
            return DetectResult(buffered, false)
        }

        if (nextByte != (BEGIN_BYTES[0].toInt() and 0xFF)) {
            buffered.reset()
            return DetectResult(buffered, false)
        }

        for (i in 1 until BEGIN_BYTES.size) {
            val byte = buffered.read()
            if (byte != (BEGIN_BYTES[i].toInt() and 0xFF)) {
                buffered.reset()
                return DetectResult(buffered, false)
            }
        }

        val afterBegin = buffered.read()
        val isArmored = afterBegin == '\n'.code || afterBegin == '\r'.code
        buffered.reset()
        return DetectResult(buffered, isArmored)
    }

    private fun isAsciiWhitespace(byte: Int): Boolean {
        return byte == ' '.code || byte == '\t'.code || byte == '\n'.code || byte == '\r'.code || byte == 0x0B || byte == 0x0C
    }
}
