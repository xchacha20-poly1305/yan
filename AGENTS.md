# Project Overview

`yan` is a Kotlin implementation of the [C2SP age](https://c2sp.org/age) (`age-encryption.org/v1`) encryption specification for **JVM 8+** and **Android API 21+**, backed by Bouncy Castle (`org.bouncycastle:bcprov-jdk18on`).

Supported features:
- Post-quantum hybrid (`mlkem768x25519` / X-Wing): `HybridIdentity` / `HybridRecipient` (`AGE-SECRET-KEY-PQ-1...` / `age1pq1...`)
- Passphrase (`scrypt`): `ScryptIdentity` / `ScryptRecipient`
- Legacy X25519: `X25519Identity` / `X25519Recipient` (`AGE-SECRET-KEY-1...` / `age1...`)
- Streaming 64 KiB ChaCha20-Poly1305 STREAM payloads (`InputStream` / `OutputStream` and `ByteArray` APIs)
- Strict RFC 7468 ASCII armor (`AGE ENCRYPTED FILE`)
- Open `Recipient`, `Identity`, and `Stanza` extension points

Default branch: `dev`.

# Repository Structure

- **Root module (`:`)** — Core library (`io.github.xchacha20-poly1305:yan`)
  - `src/main/kotlin/io/github/xchacha20_poly1305/yan/` — Public API (`Age`, `Armor`, `Hybrid`, `X25519`, `Scrypt`, `Recipient`, `Identity`, `Stanza`, `AgeException` hierarchy)
  - `src/main/kotlin/io/github/xchacha20_poly1305/yan/internal/` — Internal implementation (`Base64Strict`, `Bech32`, `CryptoPrimitives`, `HeaderFormat`, `ScryptKdf`, `StreamCipher`)
  - `src/test/kotlin/` & `src/test/java/` — Unit tests, Java interop tests (`JavaInteropTest.java`, `ScryptResourceLimitsTest.java`), and 147 official CCTV test vectors (`CctvTestVectorsTest.kt`, `src/test/resources/cctv/`)
- **`:cli`** — Example `age`-compatible CLI (`cli/src/main/kotlin/io/github/xchacha20_poly1305/yan/cli/`) built with Clikt; packages an executable fat JAR (`yan-cli-<version>.jar`)
- **`:android-test`** — Android library module (`minSdk = 21`, `compileSdk = 37`) running instrumented Kotlin/Java tests against the shared CCTV vectors
- **`benchmarks/`** — Standalone microbenchmarks run via `benchmarks/benchmark.gradle` (not part of the normal Gradle build)
- **`gradle/libs.versions.toml`** — Centralized dependency and plugin versions

# Common Commands

```shell
# Run core library and CLI JVM tests (also builds :cli:fatJar)
./gradlew :test :cli:test

# Run a specific test class
./gradlew :test --tests "io.github.xchacha20_poly1305.yan.AgeApiTest"

# Build core library and CLI fat JAR
./gradlew :assemble :cli:fatJar

# Generate Dokka HTML documentation (outputs to build/dokka/html/index.html)
./gradlew :dokkaGeneratePublicationHtml

# Run Android instrumented tests (requires a connected device or emulator)
./gradlew :android-test:connectedDebugAndroidTest

# Run a microbenchmark (e.g. ArmorBenchmark, Bech32Benchmark, HeaderRecipientBenchmark, KeyFileBenchmark, PayloadBenchmark)
./benchmarks/run PayloadBenchmark
```

# Coding & Compatibility Conventions

- **JVM 8 / Android API 21 target**: Both `:` and `:cli` compile with `jvmTarget = JVM_1_8` and `-Xjdk-release=8`. Do not use JDK 9+ APIs (e.g., `InputStream.readAllBytes()`); use existing compat helpers such as `CryptoPrimitives.readAllCompat`.
- **Kotlin Explicit API mode**: The root module enables `kotlin { explicitApi() }`. Every public declaration and return type in `src/main/kotlin` must have explicit visibility and types.
- **Java interoperability**: Public APIs are designed for clean Java consumption (`@JvmStatic`, `@JvmOverloads`, `@Throws`). Update and verify `JavaInteropTest.java` (and `AndroidJavaInteropTest.java` when relevant) for public API changes.
- **Minimal runtime dependencies**: The core library depends only on `bcprov` at runtime; avoid adding new runtime dependencies to `:`.
- **Exceptions**: Protocol errors extend `AgeException` (which extends `IOException`) so streaming `InputStream`/`OutputStream` methods preserve specific failure types.
- **Reproducible builds**: Archive tasks disable timestamps and enforce reproducible file ordering; `LICENSE` is bundled under `META-INF`.

# Security & Protocol Invariants

- **Strict spec conformance**: Follow `age-encryption.org/v1` and RFC 7468 armor rules strictly (canonical unpadded Base64 in headers, exact line wrapping, strict whitespace/CRLF validation). All 147 CCTV vectors in `src/test/resources/cctv/` must pass.
- **Post-quantum default**: Prefer `HybridIdentity` / `HybridRecipient` (`age1pq1...`) over legacy X25519 in defaults, documentation, and CLI behavior.
- **Key zeroization**: Types holding secret material implement `Closeable` and zero buffers via `CryptoPrimitives.zero(...)` in `close()` and `finally` blocks.
- **Resource & OOM limits**: Preserve defensive bounds against malicious inputs (`HeaderFormat.MAX_HEADER_BYTES`, `MAX_STANZAS`, `MAX_STANZA_ARGS`, `Age.KEY_FILE_LIMIT_BYTES`).
- **Scrypt safety**: Decryption defaults to `maxWorkFactor = 18`. Both encryption and decryption check estimated workspace against half the maximum JVM heap, throw `ScryptResourceLimitException` before allocating, and serialize derivations. Never silently reduce the configured work factor.
- **Recipient mixing**: `ScryptRecipient` must never be mixed with other recipients or stanzas.

# CI & Release Workflow

- **CI (`.github/workflows/build.yml`)**: Runs `:test :cli:test` on Ubuntu, macOS, and Windows (Temurin JDK 17) and `:android-test:connectedDebugAndroidTest` on Android API 21 and 37.2 emulators.
- **Docs (`.github/workflows/docs.yml`)**: Builds Dokka HTML from `dev` and publishes to `gh-pages`.
- **Versioning**: Controlled by `VERSION_NAME` in `gradle.properties`. Pushing a `v*` tag overrides `VERSION_NAME`, publishes to Maven Central, and creates a GitHub Release with `yan-cli-<version>.jar`.
