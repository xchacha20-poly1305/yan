package io.github.xchacha20_poly1305.yan.internal

import io.github.xchacha20_poly1305.yan.ScryptResourceLimitException
import org.bouncycastle.crypto.generators.SCrypt

internal object ScryptKdf {
    // A shared lock prevents otherwise affordable requests from multiplying the workspace.
    @Synchronized
    fun derive(passphraseUtf8: ByteArray, salt: ByteArray, workFactor: Int): ByteArray {
        require(workFactor in 1..30) { "Unsupported scrypt work factor: $workFactor" }
        // RFC 7914 workspace: 128 * r * N. Leave room for BC's arrays and fixed buffers,
        // and reserve at least half of the maximum JVM heap for the rest of the application.
        // Use Long before shifting: even a malicious cost of 30 must not overflow this check.
        val workspaceBytes = 1024L shl workFactor
        val estimatedBytes = workspaceBytes + workspaceBytes / 16 + (1L shl 20)
        val budgetBytes = Runtime.getRuntime().maxMemory() / 2
        if (estimatedBytes > budgetBytes) {
            throw ScryptResourceLimitException(
                "scrypt work factor $workFactor needs approximately $estimatedBytes bytes, " +
                    "exceeding the memory budget ($budgetBytes bytes)",
            )
        }
        return SCrypt.generate(passphraseUtf8, salt, 1 shl workFactor, 8, 1, 32)
    }
}
