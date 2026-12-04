package io.github.xchacha20_poly1305.yan.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.UsageError
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.arguments.optional
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.option
import io.github.xchacha20_poly1305.yan.Age
import io.github.xchacha20_poly1305.yan.HybridIdentity
import io.github.xchacha20_poly1305.yan.Identity
import io.github.xchacha20_poly1305.yan.X25519Identity
import java.io.Closeable
import java.io.InputStreamReader
import java.io.OutputStream
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import java.time.Instant
import java.time.temporal.ChronoUnit

internal class KeygenCommand(
    private val io: CliIo,
) : CliktCommand(name = "keygen") {
    private val output by option("-o", "--output", metavar = "PATH", help = "Write the result to PATH instead of stdout")
    private val x25519 by option("--x25519", help = "Generate a legacy X25519 key instead of post-quantum hybrid").flag()
    private val convert by option("-y", help = "Convert an identity file to public recipient(s)").flag()
    private val input by argument(name = "INPUT", help = "Identity file path when -y is set").optional()

    override fun run() {
        if (convert && x25519) {
            throw UsageError("--x25519 cannot be used with -y")
        }
        if (!convert && input != null) {
            throw UsageError("unexpected input argument without -y: $input")
        }

        if (convert) {
            convertIdentities()
        } else {
            generateKey()
        }
    }

    private fun convertIdentities() {
        val identities = loadIdentities()
        try {
            val lines = identities.map { identity ->
                recipientString(identity)
            }
            val content = lines.joinToString(separator = "\n", postfix = "\n").toByteArray(Charsets.UTF_8)
            writeOutput(content, restrictPermissions = false)
        } finally {
            closeAll(identities)
        }
    }

    private fun generateKey() {
        val outputPath = output?.takeIf { it != "-" }?.let { Paths.get(it) }
        if (outputPath != null && Files.exists(outputPath)) {
            throw CliError("output file already exists: $outputPath")
        }

        val [publicKey, secretKey] = if (x25519) {
            io.stderr.println("yan: warning: generating legacy X25519 key; post-quantum hybrid keys (default) are recommended")
            X25519Identity.generate().use { id ->
                id.recipient.encode() to id.encode()
            }
        } else {
            HybridIdentity.generate().use { id ->
                id.recipient.encode() to id.encode()
            }
        }

        val timestamp = Instant.now().truncatedTo(ChronoUnit.SECONDS).toString()
        val keyFileText = "# created: $timestamp\n# public key: $publicKey\n$secretKey\n"
        writeOutput(keyFileText.toByteArray(Charsets.UTF_8), restrictPermissions = true)

        if (outputPath != null) {
            io.stderr.println("Public key: $publicKey")
        }
    }

    private fun loadIdentities(): List<Identity> {
        val path = input
        return if (path == null || path == "-") {
            Age.parseIdentities(InputStreamReader(io.stdin, Charsets.UTF_8))
        } else {
            Files.newBufferedReader(Paths.get(path), Charsets.UTF_8).use { reader ->
                Age.parseIdentities(reader)
            }
        }
    }

    private fun writeOutput(bytes: ByteArray, restrictPermissions: Boolean) {
        val outPath = output
        if (outPath == null || outPath == "-") {
            io.stdout.write(bytes)
            io.stdout.flush()
            return
        }

        val target = Paths.get(outPath)
        target.parent?.let { Files.createDirectories(it) }
        val stream: OutputStream = if (restrictPermissions) {
            createSecretFileStream(target)
        } else {
            Files.newOutputStream(target)
        }
        stream.use { it.write(bytes) }
    }

    private fun createSecretFileStream(target: Path): OutputStream {
        try {
            val attrs = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
            val channel = Files.newByteChannel(
                target,
                setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                attrs,
            )
            return java.nio.channels.Channels.newOutputStream(channel)
        } catch (_: UnsupportedOperationException) {
            // Non-POSIX filesystems (e.g., Windows) fall back to standard CREATE_NEW.
            return try {
                Files.newOutputStream(target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            } catch (e: FileAlreadyExistsException) {
                throw CliError("output file already exists: $target", e)
            }
        } catch (e: FileAlreadyExistsException) {
            throw CliError("output file already exists: $target", e)
        }
    }
}

internal fun recipientString(identity: Identity): String = when (identity) {
    is HybridIdentity -> identity.recipient.encode()
    is X25519Identity -> identity.recipient.encode()
    else -> throw CliError("unsupported identity type: ${identity.javaClass.name}")
}

internal fun closeAll(items: Iterable<Any>) {
    for (item in items) {
        if (item is Closeable) {
            try {
                item.close()
            } catch (_: Throwable) {
                // Best-effort cleanup of sensitive key material.
            }
        }
    }
}
