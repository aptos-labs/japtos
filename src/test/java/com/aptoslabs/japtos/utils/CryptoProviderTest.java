package com.aptoslabs.japtos.utils;

import com.aptoslabs.japtos.account.Ed25519Account;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.Provider;
import java.security.Security;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** The SDK must not change the JVM-wide provider list. Runs in its own JVM, where nothing else has. */
class CryptoProviderTest {

    private static final String SHA3_OF_EMPTY = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";

    @Test
    @DisplayName("Using the SDK leaves the security providers alone and works without a SHA3 provider")
    void providersUnchanged() throws Exception {
        Process process = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), Child.class.getName())
                .redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
    }

    public static final class Child {
        private static List<String> providers() {
            return Stream.of(Security.getProviders()).map(Provider::getName).toList();
        }

        @SuppressWarnings("deprecation")
        public static void main(String[] args) {
            List<String> before = providers();
            CryptoUtils.ensureCryptoProvider();
            String address = Ed25519Account.fromPrivateKeyHex("01".repeat(32)).getAccountAddress().toString();
            check(before.equals(providers()), before + " became " + providers());

            // As on older Android versions: no installed provider has SHA3-256.
            for (Provider provider : Security.getProviders("MessageDigest.SHA3-256")) {
                Security.removeProvider(provider.getName());
            }
            check(Security.getProviders("MessageDigest.SHA3-256") == null, "SHA3-256 is still installed");
            check(SHA3_OF_EMPTY.equals(HexUtils.bytesToHex(CryptoUtils.sha3_256(new byte[0]))), "fallback digest");
            check(address.equals(Ed25519Account.fromPrivateKeyHex("01".repeat(32)).getAccountAddress().toString()),
                    "fallback address");
        }

        private static void check(boolean condition, String message) {
            if (!condition) {
                throw new AssertionError(message);
            }
        }
    }
}
