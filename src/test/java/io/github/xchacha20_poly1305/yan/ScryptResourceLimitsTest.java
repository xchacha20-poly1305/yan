package io.github.xchacha20_poly1305.yan;

import kotlin.Unit;
import org.bouncycastle.crypto.generators.SCrypt;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class ScryptResourceLimitsTest {
    // Exercise the public API in a real, constrained JVM. Failure cases: an unauthenticated
    // cost exhausts the heap; an explicit cost bypasses the budget; concurrent derivations
    // multiply memory use; a rejection prevents subsequent valid encryption/decryption.
    @Test
    public void rejectsExpensiveFilesAndSurvivesConcurrentDecryption() throws Exception {
        Path artifacts = Paths.get("build", "test-results", "scrypt-resource-limits").toAbsolutePath();
        Files.createDirectories(artifacts);
        Path log = artifacts.resolve("128m.log");
        List<String> classpath = new ArrayList<>();
        for (Class<?> type : Arrays.asList(Probe.class, Age.class, Unit.class, SCrypt.class)) {
            classpath.add(Paths.get(type.getProtectionDomain().getCodeSource().getLocation().toURI()).toString());
        }
        String executable = System.getProperty("os.name").startsWith("Windows") ? "java.exe" : "java";
        Process child = new ProcessBuilder(
                Paths.get(System.getProperty("java.home"), "bin", executable).toString(),
                "-Xmx128m", "-cp", String.join(File.pathSeparator, classpath),
                Probe.class.getName(), artifacts.toString())
                .redirectErrorStream(true).redirectOutput(log.toFile()).start();
        boolean finished = child.waitFor(60, TimeUnit.SECONDS);
        if (!finished) {
            child.destroyForcibly().waitFor();
        }
        String output = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
        assertTrue("Resource-limit probe timed out: " + log + "\n" + output, finished);
        assertEquals("Resource-limit probe failed: " + log + "\n" + output, 0, child.exitValue());
        System.out.println("Scrypt resource-limit artifacts: " + artifacts);
        System.out.print(output);
    }

    public static class Probe {
        private static final String PASSWORD = "synthetic resource-limit test password";

        public static void main(String[] args) throws Exception {
            Path artifacts = Paths.get(args[0]);
            System.out.println("Maximum heap bytes: " + Runtime.getRuntime().maxMemory());
            byte[] attack = forgedFile(22);
            Files.write(artifacts.resolve("untrusted-scrypt-22.age"), attack);
            reject(attack, 18, "HeaderFormatException");
            try (ScryptIdentity identity = new ScryptIdentity(PASSWORD)) {
                expectFailure(() -> Age.decryptBytes(attack, Collections.singletonList(identity)),
                        "HeaderFormatException");
            }
            // Include the normal encryption cost: even 2^18 cannot fit in this heap.
            for (int cost : new int[]{18, 22, 30}) {
                reject(forgedFile(cost), 30, "ScryptResourceLimitException");
                try (ScryptRecipient recipient = new ScryptRecipient(PASSWORD, cost)) {
                    expectFailure(() -> Age.encryptBytes(new byte[0], Collections.singletonList(recipient)),
                            "ScryptResourceLimitException");
                }
            }
            System.out.println("PASS excessive default and explicit costs rejected before allocation");

            byte[] plaintext = new byte[131073];
            for (int i = 0; i < plaintext.length; i++) plaintext[i] = (byte) (i * 31 ^ i >>> 8);
            byte[] ciphertext;
            try (ScryptRecipient recipient = new ScryptRecipient(PASSWORD, 15)) {
                ciphertext = Age.encryptBytes(plaintext, Collections.singletonList(recipient), true);
            }
            Files.write(artifacts.resolve("allowed-scrypt-15.age.asc"), ciphertext);
            try (ScryptIdentity identity = new ScryptIdentity(PASSWORD, 14)) {
                expectFailure(() -> Age.decryptBytes(ciphertext, Collections.singletonList(identity), true),
                        "HeaderFormatException");
            }
            try (ScryptIdentity identity = new ScryptIdentity("wrong password")) {
                expectFailure(() -> Age.decryptBytes(ciphertext, Collections.singletonList(identity), true),
                        "NoMatchingIdentityException");
            }

            // Four simultaneous 32 MiB workspaces would exhaust the 128 MiB heap.
            ExecutorService executor = Executors.newFixedThreadPool(4);
            CountDownLatch start = new CountDownLatch(1);
            List<Future<byte[]>> results = new ArrayList<>();
            try {
                for (int i = 0; i < 4; i++) {
                    results.add(executor.submit(() -> {
                        start.await();
                        byte[] recovered = null;
                        for (int attempt = 0; attempt < 2; attempt++) {
                            try (ScryptIdentity identity = new ScryptIdentity(PASSWORD)) {
                                recovered = Age.decryptBytes(ciphertext, Collections.singletonList(identity), true);
                            }
                            if (!Arrays.equals(plaintext, recovered)) throw new AssertionError("Plaintext mismatch");
                        }
                        return recovered;
                    }));
                }
                start.countDown();
                for (int i = 0; i < results.size(); i++) {
                    Files.write(artifacts.resolve("decrypted-" + i + ".bin"), results.get(i).get());
                }
            } finally {
                executor.shutdownNow();
            }
            String hash = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(plaintext));
            System.out.println("PASS eight decryptions from four threads after rejected requests; SHA-256 (base64): " + hash);
        }

        private static byte[] forgedFile(int cost) {
            Base64.Encoder raw = Base64.getEncoder().withoutPadding();
            String header = "age-encryption.org/v1\n-> scrypt " + raw.encodeToString(new byte[16]) + " " + cost
                    + "\n" + raw.encodeToString(new byte[32]) + "\n--- " + raw.encodeToString(new byte[32]) + "\n";
            return Arrays.copyOf(header.getBytes(StandardCharsets.US_ASCII), header.length() + 32);
        }

        private static void reject(byte[] file, int maxCost, String exception) throws Exception {
            try (ScryptIdentity identity = new ScryptIdentity(PASSWORD, maxCost)) {
                expectFailure(() -> Age.decryptBytes(file, Collections.singletonList(identity)), exception);
            }
        }

        private static void expectFailure(Operation operation, String exception) throws Exception {
            try {
                operation.run();
                throw new AssertionError("Expected " + exception);
            } catch (AgeException error) {
                if (!error.getClass().getSimpleName().equals(exception)) throw error;
                System.out.println("Rejected: " + error.getMessage());
            }
        }

        private interface Operation {
            void run() throws Exception;
        }
    }
}
