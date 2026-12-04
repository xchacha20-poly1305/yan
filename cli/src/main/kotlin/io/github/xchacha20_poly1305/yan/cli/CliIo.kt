package io.github.xchacha20_poly1305.yan.cli

import java.io.FilterOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.io.PrintStream
import java.util.Arrays

internal interface CliIo {
    val stdin: InputStream
    val stdout: OutputStream
    val stderr: PrintStream
    fun getEnv(name: String): String?
    fun readPassword(prompt: String): CharArray?
}

internal object SystemCliIo : CliIo {
    override val stdin: InputStream
        get() = System.`in`

    override val stdout: OutputStream
        get() = System.out

    override val stderr: PrintStream
        get() = System.err

    override fun getEnv(name: String): String? = System.getenv(name)

    override fun readPassword(prompt: String): CharArray? =
        System.console()?.readPassword("%s", prompt)
}

internal class NonClosingOutputStream(out: OutputStream) : FilterOutputStream(out) {
    override fun write(b: ByteArray, off: Int, len: Int) {
        out.write(b, off, len)
    }

    override fun close() {
        out.flush()
    }
}

internal fun readPassphrase(io: CliIo, confirm: Boolean): CharArray {
    val env = io.getEnv("YAN_PASSPHRASE")
    if (env != null) {
        val chars = env.toCharArray()
        if (confirm && chars.isEmpty()) {
            Arrays.fill(chars, '\u0000')
            throw CliError("passphrase cannot be empty")
        }
        return chars
    }

    val first = io.readPassword("Enter passphrase: ")
        ?: throw CliError("cannot read passphrase without a terminal (set YAN_PASSPHRASE for non-interactive use)")

    if (!confirm) {
        return first
    }

    if (first.isEmpty()) {
        Arrays.fill(first, '\u0000')
        throw CliError("passphrase cannot be empty")
    }

    val second = io.readPassword("Confirm passphrase: ")
    if (second == null) {
        Arrays.fill(first, '\u0000')
        throw CliError("cannot read passphrase confirmation without a terminal")
    }

    val matched = first.contentEquals(second)
    Arrays.fill(second, '\u0000')
    if (!matched) {
        Arrays.fill(first, '\u0000')
        throw CliError("passphrases do not match")
    }
    return first
}
