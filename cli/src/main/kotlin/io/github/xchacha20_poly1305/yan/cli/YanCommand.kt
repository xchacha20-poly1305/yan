package io.github.xchacha20_poly1305.yan.cli

import com.github.ajalt.clikt.core.CliktCommand
import com.github.ajalt.clikt.core.UsageError
import com.github.ajalt.clikt.parameters.arguments.argument
import com.github.ajalt.clikt.parameters.arguments.optional
import com.github.ajalt.clikt.parameters.options.flag
import com.github.ajalt.clikt.parameters.options.multiple
import com.github.ajalt.clikt.parameters.options.option
import com.github.ajalt.clikt.parameters.options.versionOption
import com.github.ajalt.clikt.parameters.types.int
import io.github.xchacha20_poly1305.yan.Age
import io.github.xchacha20_poly1305.yan.HybridIdentity
import io.github.xchacha20_poly1305.yan.HybridRecipient
import io.github.xchacha20_poly1305.yan.Identity
import io.github.xchacha20_poly1305.yan.Recipient
import io.github.xchacha20_poly1305.yan.ScryptIdentity
import io.github.xchacha20_poly1305.yan.ScryptRecipient
import io.github.xchacha20_poly1305.yan.X25519Identity
import io.github.xchacha20_poly1305.yan.X25519Recipient
import java.io.Closeable
import java.io.InputStream
import java.io.InputStreamReader
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.Paths
import java.util.*

internal class YanCommand(
    private val io: CliIo,
) : CliktCommand(name = "yan") {
    override val invokeWithoutSubcommand: Boolean = true

    private val encrypt by option(
        "-e", "--encrypt",
        help = "Encrypt the input to the output (default)",
    ).flag()
    private val decrypt by option(
        "-d", "--decrypt",
        help = "Decrypt the input to the output",
    ).flag()
    private val recipients by option(
        "-r", "--recipient",
        metavar = "RECIPIENT",
        help = "Encrypt to the specified RECIPIENT",
    ).multiple()
    private val recipientsFiles by option(
        "-R",
        "--recipients-file",
        metavar = "PATH",
        help = "Encrypt to recipients listed at PATH",
    ).multiple()
    private val identityFiles by option(
        "-i",
        "--identity",
        metavar = "PATH",
        help = "Use the identity file at PATH",
    ).multiple()
    private val passphrase by option(
        "-p",
        "--passphrase",
        help = "Encrypt with a passphrase",
    ).flag()
    private val armor by option(
        "-a",
        "--armor",
        help = "Encrypt to a PEM encoded format",
    ).flag()
    private val output by option(
        "-o",
        "--output",
        metavar = "PATH",
        help = "Write the result to the file at PATH",
    )
    private val workFactor by option(
        "--work-factor",
        metavar = "N",
        help = "scrypt work factor for -p encryption (1..30)",
    ).int()
    private val maxWorkFactor by option(
        "--max-work-factor",
        metavar = "N",
        help = "Maximum accepted scrypt work factor for decryption (1..30)",
    ).int()
    private val input by argument(
        name = "INPUT",
        help = "Input file path (defaults to stdin)",
    ).optional()

    init {
        versionOption(readCliVersion(), names = setOf("-V", "--version"))
    }

    override fun run() {
        if (currentContext.invokedSubcommand != null) {
            return
        }
        if (encrypt && decrypt) {
            throw UsageError("-e/--encrypt and -d/--decrypt cannot be used together")
        }

        if (decrypt) {
            runDecrypt()
        } else {
            runEncrypt()
        }
    }

    private fun runEncrypt() {
        if (maxWorkFactor != null) {
            throw UsageError("--max-work-factor can only be used with -d/--decrypt")
        }
        if (workFactor != null) {
            if (!passphrase) {
                throw UsageError("--work-factor can only be used with -p/--passphrase")
            }
            validateWorkFactorRange(workFactor!!, "--work-factor")
        }
        if (passphrase && (recipients.isNotEmpty() || recipientsFiles.isNotEmpty() || identityFiles.isNotEmpty())) {
            throw UsageError("-p/--passphrase cannot be combined with -r, -R, or -i")
        }
        if (!passphrase && recipients.isEmpty() && recipientsFiles.isEmpty() && identityFiles.isEmpty()) {
            throw UsageError("missing recipients: specify -r, -R, -i, or -p")
        }
        validateSingleStdinUse()

        val closeables = ArrayList<Closeable>()
        try {
            val resolvedRecipients: List<Recipient> = if (passphrase) {
                val pass = readPassphrase(io, confirm = true)
                try {
                    val recipient = ScryptRecipient(pass, workFactor ?: ScryptRecipient.DEFAULT_WORK_FACTOR)
                    closeables.add(recipient)
                    listOf(recipient)
                } finally {
                    Arrays.fill(pass, '\u0000')
                }
            } else {
                loadEncryptRecipients(closeables)
            }

            warnIfLegacyX25519(resolvedRecipients)

            val inputFromStdin = input == null || input == "-"
            val sourceStream = openInput(input)
            try {
                val outputToStdout = output == null || output == "-"
                val targetStream = openOutput(output)
                try {
                    val ageOut = Age.encrypt(
                        output = if (outputToStdout) NonClosingOutputStream(targetStream) else targetStream,
                        recipients = resolvedRecipients,
                        armor = armor,
                    )
                    ageOut.use { out ->
                        copyStream(sourceStream, out)
                    }
                } finally {
                    if (!outputToStdout) {
                        targetStream.close()
                    }
                }
            } finally {
                if (!inputFromStdin) {
                    sourceStream.close()
                }
            }
        } finally {
            closeAll(closeables)
        }
    }

    private fun runDecrypt() {
        if (armor) {
            throw UsageError("-a/--armor cannot be used with -d/--decrypt")
        }
        if (passphrase) {
            throw UsageError("-p/--passphrase cannot be used with -d/--decrypt")
        }
        if (workFactor != null) {
            throw UsageError("--work-factor cannot be used with -d/--decrypt")
        }
        if (recipients.isNotEmpty() || recipientsFiles.isNotEmpty()) {
            throw UsageError("-r/--recipient and -R/--recipients-file cannot be used with -d/--decrypt")
        }
        if (maxWorkFactor != null) {
            validateWorkFactorRange(maxWorkFactor!!, "--max-work-factor")
        }
        validateSingleStdinUse()

        val closeables = ArrayList<Closeable>()
        try {
            val resolvedIdentities: List<Identity> = if (identityFiles.isNotEmpty()) {
                loadIdentities(identityFiles, closeables)
            } else {
                val pass = readPassphrase(io, confirm = false)
                try {
                    val id = ScryptIdentity(pass, maxWorkFactor ?: ScryptIdentity.DEFAULT_MAX_WORK_FACTOR)
                    closeables.add(id)
                    listOf(id)
                } finally {
                    Arrays.fill(pass, '\u0000')
                }
            }

            val inputFromStdin = input == null || input == "-"
            val rawInput = openInput(input)
            try {
                (val bufferedInput = inputStream, val isArmored) = ArmorDetector.detect(rawInput)
                // Open Age.decrypt before opening/truncating the output file so header or key
                // failures do not leave behind a partial or empty output file.
                Age.decrypt(bufferedInput, resolvedIdentities, armor = isArmored).use { plainStream ->
                    val outputToStdout = output == null || output == "-"
                    val targetStream = openOutput(output)
                    try {
                        copyStream(plainStream, targetStream)
                        targetStream.flush()
                    } finally {
                        if (!outputToStdout) {
                            targetStream.close()
                        }
                    }
                }
            } finally {
                if (!inputFromStdin) {
                    rawInput.close()
                }
            }
        } finally {
            closeAll(closeables)
        }
    }

    private fun loadEncryptRecipients(closeables: MutableList<Closeable>): List<Recipient> {
        val result = ArrayList<Recipient>()
        for (raw in recipients) {
            result.add(Age.parseRecipient(raw))
        }
        for (path in recipientsFiles) {
            val parsed = if (path == "-") {
                Age.parseRecipients(InputStreamReader(io.stdin, Charsets.UTF_8))
            } else {
                Files.newBufferedReader(Paths.get(path), Charsets.UTF_8).use { reader ->
                    Age.parseRecipients(reader)
                }
            }
            result.addAll(parsed)
        }
        if (identityFiles.isNotEmpty()) {
            val loaded = loadIdentities(identityFiles, closeables)
            for (id in loaded) {
                result.add(identityToRecipient(id))
            }
        }
        return result
    }

    private fun loadIdentities(paths: List<String>, closeables: MutableList<Closeable>): List<Identity> {
        val result = ArrayList<Identity>()
        for (path in paths) {
            val parsed = if (path == "-") {
                Age.parseIdentities(InputStreamReader(io.stdin, Charsets.UTF_8))
            } else {
                Files.newBufferedReader(Paths.get(path), Charsets.UTF_8).use { reader ->
                    Age.parseIdentities(reader)
                }
            }
            for (id in parsed) {
                if (id is Closeable) {
                    closeables.add(id)
                }
            }
            result.addAll(parsed)
        }
        return result
    }

    private fun identityToRecipient(identity: Identity): Recipient = when (identity) {
        is HybridIdentity -> identity.recipient
        is X25519Identity -> identity.recipient
        else -> throw CliError("unsupported identity type: ${identity.javaClass.name}")
    }

    private fun warnIfLegacyX25519(recipients: List<Recipient>) {
        val hasPq = recipients.any { it is HybridRecipient }
        val hasX25519 = recipients.any { it is X25519Recipient }
        if (hasPq && hasX25519) {
            io.stderr.println("yan: warning: mixing post-quantum and classical X25519 recipients weakens post-quantum security")
        } else if (hasX25519) {
            io.stderr.println("yan: warning: encrypting to legacy X25519 recipient(s); post-quantum hybrid recipients (age1pq1...) are recommended")
        }
    }

    private fun validateSingleStdinUse() {
        var stdinCount = 0
        if (input == null || input == "-") {
            stdinCount++
        }
        stdinCount += recipientsFiles.count { it == "-" }
        stdinCount += identityFiles.count { it == "-" }
        if (stdinCount > 1) {
            throw UsageError("standard input cannot be used for more than one source")
        }
    }

    private fun validateWorkFactorRange(value: Int, flagName: String) {
        if (value !in ScryptRecipient.MIN_WORK_FACTOR..ScryptRecipient.MAX_WORK_FACTOR) {
            throw UsageError(
                "$flagName must be between ${ScryptRecipient.MIN_WORK_FACTOR} and ${ScryptRecipient.MAX_WORK_FACTOR}, got $value",
            )
        }
    }

    private fun openInput(path: String?): InputStream {
        return if (path == null || path == "-") {
            io.stdin
        } else {
            Files.newInputStream(Paths.get(path))
        }
    }

    private fun openOutput(path: String?): OutputStream {
        return if (path == null || path == "-") {
            io.stdout
        } else {
            val target = Paths.get(path)
            target.parent?.let { Files.createDirectories(it) }
            Files.newOutputStream(target)
        }
    }

    private fun copyStream(input: InputStream, output: OutputStream) {
        val buffer = ByteArray(65536)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            output.write(buffer, 0, read)
        }
    }
}

internal fun readCliVersion(): String {
    val stream = YanCommand::class.java.classLoader.getResourceAsStream("yan-cli-version.properties")
        ?: return "dev"
    return stream.use {
        val props = Properties()
        props.load(it)
        props.getProperty("version", "dev")
    }
}
