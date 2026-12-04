# Module yan

A young and naive Kotlin implementation of the [C2SP age](https://c2sp.org/age) (`age-encryption.org/v1`) encryption specification for JVM 8+ and Android API 21+, backed by Bouncy Castle.

## Supported Features

- **Post-quantum hybrid (`mlkem768x25519` / X-Wing)**: `HybridIdentity` / `HybridRecipient` (`AGE-SECRET-KEY-PQ-1...` / `age1pq1...`) via Bouncy Castle X-Wing HPKE.
- **Passphrase (`scrypt`)**: `ScryptIdentity` / `ScryptRecipient`, using the RFC 7914 scrypt implementation in Bouncy Castle.
- **Streaming encryption & decryption**: 64 KiB ChaCha20-Poly1305 STREAM chunks via `java.io.InputStream` / `OutputStream` and `ByteArray` convenience APIs.
- **Strict ASCII armor**: RFC 7468 PEM encoding/decoding (`AGE ENCRYPTED FILE`) via `Armor` or `armor = true`.
- **Extensible recipient/identity interfaces**: Open `Recipient`, `Identity`, and `Stanza` types (external `age-plugin` subprocess protocol is not included).

Legacy X25519 keys (`X25519Identity` / `X25519Recipient`, `AGE-SECRET-KEY-1...` / `age1...`) remain available for compatibility with existing files and workflows, but are not recommended for new encryption; prefer post-quantum hybrid keys (`HybridIdentity` / `HybridRecipient`) instead (see [age and post-quantum cryptography](https://age-encryption.org/pq-warning)).

## Gradle Setup

The same artifact works on JVM and Android. It brings in the Bouncy Castle lightweight implementation as a runtime dependency.

Use `mavenCentral()` in your Gradle repositories and choose either dependency declaration below.

### Version catalog

Add these entries to `gradle/libs.versions.toml`.

```toml
[versions]
yan = "0.1.1"

[libraries]
yan = { module = "io.github.xchacha20-poly1305:yan", version.ref = "yan" }
```

Then add the library in your module's `build.gradle.kts`.

```kotlin
dependencies {
    implementation(libs.yan)
}
```

### Direct dependency

In your module's `build.gradle.kts`, specify the version with the dependency.

```kotlin
dependencies {
    implementation("io.github.xchacha20-poly1305:yan:0.1.1")
}
```

## Quick Example

```kotlin
import io.github.xchacha20_poly1305.yan.Age
import io.github.xchacha20_poly1305.yan.HybridIdentity
import io.github.xchacha20_poly1305.yan.ScryptIdentity
import io.github.xchacha20_poly1305.yan.ScryptRecipient

HybridIdentity.generate().use { identity ->
    val ciphertext = Age.encryptToArmoredString(
        plaintext = "hello post-quantum age".toByteArray(),
        recipients = listOf(identity.recipient),
    )
    val plaintext = Age.decryptArmoredString(ciphertext, listOf(identity))
}

ScryptRecipient("correct horse battery staple").use { recipient ->
    val encrypted = Age.encryptBytes("secret".toByteArray(), listOf(recipient))
    ScryptIdentity("correct horse battery staple").use { id ->
        val decrypted = Age.decryptBytes(encrypted, listOf(id))
    }
}
```

Passphrase decryption accepts work factors up to `18` by default, matching the default encryption
cost of roughly 256 MiB. To decrypt existing files with a higher cost, explicitly set
`ScryptIdentity(passphrase, maxWorkFactor = ...)`.

Both encryption and decryption check the estimated scrypt workspace, including overhead, against
half the maximum JVM heap. Requests over that budget throw `ScryptResourceLimitException` before
key derivation, even with an explicitly configured work factor. Small heaps can therefore reject
the default encryption cost. Derivations run one at a time within the library to bound concurrent
workspace use; the configured cost is never automatically reduced.

## Example CLI

The `:cli` module builds an `age`-compatible example CLI (`yan-cli-<version>.jar`) that uses
post-quantum hybrid keys (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`) by default. Prebuilt fat JARs
are attached to [GitHub Releases](https://github.com/xchacha20-poly1305/yan/releases), or you can
build one locally:

```shell
./gradlew :cli:fatJar
```

```shell
# Generate a post-quantum hybrid identity (use --x25519 for legacy keys)
java -jar cli/build/libs/yan-cli-*.jar keygen -o key.txt

# Encrypt (ASCII-armored) and decrypt
java -jar cli/build/libs/yan-cli-*.jar -e -a -r age1pq1... -o secret.age plain.txt
java -jar cli/build/libs/yan-cli-*.jar -d -i key.txt -o plain.txt secret.age

# Passphrase encryption (-p) and decryption (reads YAN_PASSPHRASE if no TTY is attached)
java -jar cli/build/libs/yan-cli-*.jar -p -o secret.age plain.txt
java -jar cli/build/libs/yan-cli-*.jar -d -o plain.txt secret.age
```
