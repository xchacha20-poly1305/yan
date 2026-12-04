@file:OptIn(ExperimentalStdlibApi::class)

package io.github.xchacha20_poly1305.yan.cli

import io.github.xchacha20_poly1305.yan.Armor
import io.github.xchacha20_poly1305.yan.HybridIdentity
import io.github.xchacha20_poly1305.yan.X25519Identity
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class YanCliTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    private data class CliResult(
        val exitCode: Int,
        val stdout: ByteArray,
        val stderr: String,
    ) {
        val stdoutText: String
            get() = String(stdout, Charsets.UTF_8)

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (javaClass != other?.javaClass) return false

            other as CliResult

            if (exitCode != other.exitCode) return false
            if (!stdout.contentEquals(other.stdout)) return false
            if (stderr != other.stderr) return false
            if (stdoutText != other.stdoutText) return false

            return true
        }

        override fun hashCode(): Int {
            var result = exitCode
            result = 31 * result + stdout.contentHashCode()
            result = 31 * result + stderr.hashCode()
            result = 31 * result + stdoutText.hashCode()
            return result
        }
    }

    private class TestIo(
        stdinBytes: ByteArray = ByteArray(0),
        private val env: Map<String, String> = emptyMap(),
        private val passwords: ArrayDeque<CharArray> = ArrayDeque(),
    ) : CliIo {
        override val stdin: InputStream = ByteArrayInputStream(stdinBytes)
        val stdoutBuffer = ByteArrayOutputStream()
        override val stdout: ByteArrayOutputStream = stdoutBuffer
        val stderrBuffer = ByteArrayOutputStream()
        override val stderr: PrintStream = PrintStream(stderrBuffer, true, Charsets.UTF_8.name())

        override fun getEnv(name: String): String? = env[name]

        override fun readPassword(prompt: String): CharArray? {
            return ifOrNull(passwords.isNotEmpty()) {
                passwords.removeFirst()
            }
        }
    }

    private fun invoke(
        vararg args: String,
        stdin: ByteArray = ByteArray(0),
        env: Map<String, String> = emptyMap(),
        passwords: List<String> = emptyList(),
    ): CliResult {
        val queue = ArrayDeque<CharArray>()
        for (p in passwords) {
            queue.addLast(p.toCharArray())
        }
        val io = TestIo(stdinBytes = stdin, env = env, passwords = queue)
        val code = runCli(arrayOf(*args), io)
        return CliResult(code, io.stdoutBuffer.toByteArray(), io.stderrBuffer.toString(Charsets.UTF_8.name()))
    }

    @Test
    fun keygenDefaultsToPostQuantumAndWritesFile() {
        val keyFile = tempFolder.newFolder().toPath().resolve("pq.key")
        val res = invoke("keygen", "-o", keyFile.toString())
        assertEquals(0, res.exitCode, res.stderr)
        assertTrue(res.stderr.contains("Public key: age1pq1"), res.stderr)
        assertFalse(res.stderr.contains("warning"), res.stderr)

        val content = Files.readAllBytes(keyFile).toString(Charsets.UTF_8)
        assertTrue(content.contains("# created: "), content)
        assertTrue(content.contains("# public key: age1pq1"), content)
        assertTrue(content.contains("AGE-SECRET-KEY-PQ-1"), content)

        try {
            val perms = Files.getPosixFilePermissions(keyFile)
            assertEquals(setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE), perms)
        } catch (_: UnsupportedOperationException) {
            // Non-POSIX filesystem.
        }

        // Refuse to overwrite existing key file.
        val overwrite = invoke("keygen", "-o", keyFile.toString())
        assertNotEquals(0, overwrite.exitCode)
        assertTrue(overwrite.stderr.contains("already exists"), overwrite.stderr)
    }

    @Test
    fun keygenX25519EmitsWarning() {
        val res = invoke("keygen", "--x25519")
        assertEquals(0, res.exitCode, res.stderr)
        assertTrue(res.stdoutText.contains("# public key: age1"), res.stdoutText)
        assertFalse(res.stdoutText.contains("age1pq1"), res.stdoutText)
        assertTrue(res.stdoutText.contains("AGE-SECRET-KEY-1"), res.stdoutText)
        assertTrue(res.stderr.contains("warning"), res.stderr)
    }

    @Test
    fun keygenConvertToRecipients() {
        val pqId = HybridIdentity.generate()
        val xId = X25519Identity.generate()
        val idFile = tempFolder.newFile("ids.txt").toPath()
        try {
            Files.write(
                idFile,
                "# comment\n${pqId.encode()}\n${xId.encode()}\n".toByteArray(Charsets.UTF_8),
            )

            val res = invoke("keygen", "-y", idFile.toString())
            assertEquals(0, res.exitCode, res.stderr)
            val lines = res.stdoutText.trim().lines()
            assertEquals(listOf(pqId.recipient.encode(), xId.recipient.encode()), lines)

            val fromStdin = invoke("keygen", "-y", stdin = "${pqId.encode()}\n".toByteArray(Charsets.UTF_8))
            assertEquals(0, fromStdin.exitCode, fromStdin.stderr)
            assertEquals(pqId.recipient.encode(), fromStdin.stdoutText.trim())
        } finally {
            pqId.close()
            xId.close()
        }
    }

    @Test
    fun encryptAndDecryptRoundTripWithPqRecipientAndArmorAutoDetection() {
        val dir = tempFolder.newFolder().toPath()
        val keyFile = dir.resolve("key.txt")
        assertEquals(0, invoke("keygen", "-o", keyFile.toString()).exitCode)
        val recipientRes = invoke("keygen", "-y", keyFile.toString())
        assertEquals(0, recipientRes.exitCode)
        val recipient = recipientRes.stdoutText.trim()
        assertTrue(recipient.startsWith("age1pq1"))

        val plainFile = dir.resolve("plain.bin")
        val armoredFile = dir.resolve("cipher.age")
        val binaryFile = dir.resolve("cipher.bin.age")
        val decryptedFromArmor = dir.resolve("dec1.bin")
        val decryptedFromBinary = dir.resolve("dec2.bin")
        val payload = "hello post-quantum age\nline2\u0000\u00FF".toByteArray(Charsets.ISO_8859_1)
        Files.write(plainFile, payload)

        // Armored encryption with explicit -e
        val encArmor = invoke("-e", "-a", "-r", recipient, "-o", armoredFile.toString(), plainFile.toString())
        assertEquals(0, encArmor.exitCode, encArmor.stderr)
        assertTrue(encArmor.stderr.isEmpty(), encArmor.stderr)
        val armoredText = Files.readAllBytes(armoredFile).toString(Charsets.UTF_8)
        assertTrue(armoredText.startsWith(Armor.BEGIN_LINE), armoredText)

        // Prepend leading whitespace lines to verify ArmorDetector skips whitespace cleanly.
        val paddedArmorFile = dir.resolve("padded.age")
        Files.write(paddedArmorFile, ("\n  \t\n$armoredText").toByteArray(Charsets.UTF_8))

        val decArmor = invoke("-d", "-i", keyFile.toString(), "-o", decryptedFromArmor.toString(), paddedArmorFile.toString())
        assertEquals(0, decArmor.exitCode, decArmor.stderr)
        assertTrue(payload.contentEquals(Files.readAllBytes(decryptedFromArmor)))

        // Binary encryption with implicit mode (no -e)
        val encBin = invoke("-r", recipient, "-o", binaryFile.toString(), plainFile.toString())
        assertEquals(0, encBin.exitCode, encBin.stderr)
        val decBin = invoke("-d", "-i", keyFile.toString(), "-o", decryptedFromBinary.toString(), binaryFile.toString())
        assertEquals(0, decBin.exitCode, decBin.stderr)
        assertTrue(payload.contentEquals(Files.readAllBytes(decryptedFromBinary)))
    }

    @Test
    fun encryptWithRecipientsFileAndIdentityFile() {
        val dir = tempFolder.newFolder().toPath()
        val id1 = HybridIdentity.generate()
        val id2 = HybridIdentity.generate()
        try {
            val recipientsFile = dir.resolve("recipients.txt")
            val id1File = dir.resolve("id1.txt")
            val id2File = dir.resolve("id2.txt")
            Files.write(recipientsFile, "${id1.recipient.encode()}\n".toByteArray(Charsets.UTF_8))
            Files.write(id1File, "${id1.encode()}\n".toByteArray(Charsets.UTF_8))
            Files.write(id2File, "${id2.encode()}\n".toByteArray(Charsets.UTF_8))

            val message = "multi-recipient secret".toByteArray(Charsets.UTF_8)
            val enc = invoke("-e", "-R", recipientsFile.toString(), "-i", id2File.toString(), stdin = message)
            assertEquals(0, enc.exitCode, enc.stderr)

            val dec1 = invoke("-d", "-i", id1File.toString(), stdin = enc.stdout)
            assertEquals(0, dec1.exitCode, dec1.stderr)
            assertTrue(message.contentEquals(dec1.stdout))

            val dec2 = invoke("-d", "-i", id2File.toString(), stdin = enc.stdout)
            assertEquals(0, dec2.exitCode, dec2.stderr)
            assertTrue(message.contentEquals(dec2.stdout))
        } finally {
            id1.close()
            id2.close()
        }
    }

    @Test
    fun legacyX25519AndMixedRecipientsWarnOnStderr() {
        val pqId = HybridIdentity.generate()
        val xId = X25519Identity.generate()
        try {
            val msg = "warn test".toByteArray(Charsets.UTF_8)

            val xOnly = invoke("-r", xId.recipient.encode(), stdin = msg)
            assertEquals(0, xOnly.exitCode, xOnly.stderr)
            assertTrue(xOnly.stderr.contains("legacy X25519"), xOnly.stderr)

            val mixed = invoke("-r", pqId.recipient.encode(), "-r", xId.recipient.encode(), stdin = msg)
            assertEquals(0, mixed.exitCode, mixed.stderr)
            assertTrue(mixed.stderr.contains("mixing post-quantum and classical X25519"), mixed.stderr)

            val dir = tempFolder.newFolder().toPath()
            val pqKey = dir.resolve("pq.key")
            val xKey = dir.resolve("x.key")
            Files.write(pqKey, "${pqId.encode()}\n".toByteArray(Charsets.UTF_8))
            Files.write(xKey, "${xId.encode()}\n".toByteArray(Charsets.UTF_8))

            val decPq = invoke("-d", "-i", pqKey.toString(), stdin = mixed.stdout)
            assertEquals(0, decPq.exitCode, decPq.stderr)
            assertTrue(msg.contentEquals(decPq.stdout))

            val decX = invoke("-d", "-i", xKey.toString(), stdin = mixed.stdout)
            assertEquals(0, decX.exitCode, decX.stderr)
            assertTrue(msg.contentEquals(decX.stdout))
        } finally {
            pqId.close()
            xId.close()
        }
    }

    @Test
    fun passphraseModeSupportsEnvConsoleAndWorkFactorLimits() {
        val msg = "passphrase secret".toByteArray(Charsets.UTF_8)
        val encEnv = invoke(
            "-p",
            "--work-factor",
            "10",
            "-a",
            stdin = msg,
            env = mapOf("YAN_PASSPHRASE" to "correct horse battery staple"),
        )
        assertEquals(0, encEnv.exitCode, encEnv.stderr)

        val decEnv = invoke(
            "-d",
            "--max-work-factor",
            "10",
            stdin = encEnv.stdout,
            env = mapOf("YAN_PASSPHRASE" to "correct horse battery staple"),
        )
        assertEquals(0, decEnv.exitCode, decEnv.stderr)
        assertTrue(msg.contentEquals(decEnv.stdout))

        // Work factor exceeded.
        val decTooLow = invoke(
            "-d",
            "--max-work-factor",
            "9",
            stdin = encEnv.stdout,
            env = mapOf("YAN_PASSPHRASE" to "correct horse battery staple"),
        )
        assertNotEquals(0, decTooLow.exitCode)
        assertTrue(decTooLow.stderr.contains("work factor"), decTooLow.stderr)

        // Interactive console password confirmation.
        val encConsole = invoke("-p", "--work-factor", "8", stdin = msg, passwords = listOf("pw1", "pw1"))
        assertEquals(0, encConsole.exitCode, encConsole.stderr)
        val decConsole = invoke("-d", "--max-work-factor", "8", stdin = encConsole.stdout, passwords = listOf("pw1"))
        assertEquals(0, decConsole.exitCode, decConsole.stderr)
        assertTrue(msg.contentEquals(decConsole.stdout))

        // Mismatched confirmation fails.
        val mismatch = invoke("-p", "--work-factor", "8", stdin = msg, passwords = listOf("pw1", "pw2"))
        assertNotEquals(0, mismatch.exitCode)
        assertTrue(mismatch.stderr.contains("do not match"), mismatch.stderr)

        // Missing console and env var fails cleanly.
        val noTty = invoke("-p", stdin = msg)
        assertNotEquals(0, noTty.exitCode)
        assertTrue(noTty.stderr.contains("YAN_PASSPHRASE"), noTty.stderr)
    }

    @Test
    fun validationErrorsAndOutputNotCreatedOnDecryptFailure() {
        val id1 = HybridIdentity.generate()
        val id2 = HybridIdentity.generate()
        try {
            assertNotEquals(0, invoke("-e", "-d", "-r", id1.recipient.encode()).exitCode)
            assertNotEquals(0, invoke("-p", "-r", id1.recipient.encode()).exitCode)
            assertNotEquals(0, invoke("-d", "-a", "-i", "-").exitCode)
            assertNotEquals(0, invoke("-e").exitCode)
            assertNotEquals(0, invoke("-e", "-i", "-", "-").exitCode)

            val dir = tempFolder.newFolder().toPath()
            val wrongKey = dir.resolve("wrong.key")
            Files.write(wrongKey, "${id2.encode()}\n".toByteArray(Charsets.UTF_8))

            val encrypted = invoke("-r", id1.recipient.encode(), stdin = "secret".toByteArray(Charsets.UTF_8))
            assertEquals(0, encrypted.exitCode)

            val outPath = dir.resolve("should-not-exist.txt")
            val dec = invoke("-d", "-i", wrongKey.toString(), "-o", outPath.toString(), stdin = encrypted.stdout)
            assertNotEquals(0, dec.exitCode)
            assertFalse(Files.exists(outPath))
        } finally {
            id1.close()
            id2.close()
        }
    }

    @Test
    fun versionFlagPrintsVersion() {
        val res = invoke("--version")
        assertEquals(0, res.exitCode, res.stderr)
        assertTrue(res.stdoutText.contains("yan version "), res.stdoutText)
    }

    @Test
    fun fatJarEndToEndSmokeTest() {
        val jarPath = System.getProperty("yan.cli.fatJar") ?: return
        val dir = tempFolder.newFolder().toPath()
        val keyFile = dir.resolve("id.key")
        val plainFile = dir.resolve("hello.txt")
        val cipherFile = dir.resolve("hello.age")
        val outFile = dir.resolve("hello.out.txt")
        val content = "fat jar post-quantum roundtrip"
        Files.write(plainFile, content.toByteArray(Charsets.UTF_8))

        val javaBin = java.nio.file.Paths.get(System.getProperty("java.home"), "bin", "java").toString()

        fun runJar(vararg args: String): Pair<Int, String> {
            val proc = ProcessBuilder(listOf(javaBin, "-jar", jarPath) + args)
                .redirectErrorStream(true)
                .start()
            val output = proc.inputStream.readBytes().toString(Charsets.UTF_8)
            return proc.waitFor() to output
        }

        val [vCode, vOut] = runJar("--version")
        assertEquals(0, vCode, vOut)
        assertTrue(vOut.contains("yan version "), vOut)

        val [kCode, kOut] = runJar("keygen", "-o", keyFile.toString())
        assertEquals(0, kCode, kOut)
        assertTrue(kOut.contains("Public key: age1pq1"), kOut)

        val [yCode, yOut] = runJar("keygen", "-y", keyFile.toString())
        assertEquals(0, yCode, yOut)
        val recipient = yOut.trim()
        assertTrue(recipient.startsWith("age1pq1"), yOut)

        val [eCode, eOut] = runJar("-e", "-a", "-r", recipient, "-o", cipherFile.toString(), plainFile.toString())
        assertEquals(0, eCode, eOut)

        val [dCode, dOut] = runJar("-d", "-i", keyFile.toString(), "-o", outFile.toString(), cipherFile.toString())
        assertEquals(0, dCode, dOut)
        assertEquals(content, Files.readAllBytes(outFile).toString(Charsets.UTF_8))
    }
}
