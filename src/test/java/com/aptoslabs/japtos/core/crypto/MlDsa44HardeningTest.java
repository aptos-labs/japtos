package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.account.MlDsa44Account;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.security.auth.Destroyable;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Negative-path, encoding, and secret-hygiene tests for FIPS 204 ML-DSA-44.
 */
class MlDsa44HardeningTest {
    private static final String SEED_32 =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    /** sha3_256("APTOS::RawTransaction"), the single-sender transaction signing salt. */
    private static final String RAW_TXN_SALT =
            "b5e97db07fa0bd0e5598aa3643a9bc6f6693bddc1a9fec9e674a461eaa00b193";
    private static final byte[] MESSAGE = "hello aptos".getBytes(StandardCharsets.UTF_8);

    private static MlDsa44PrivateKey key;
    private static MlDsa44Signature signature;
    private static String expectedPubHex;

    @BeforeAll
    static void init() {
        key = MlDsa44PrivateKey.fromHex(SEED_32);
        signature = key.sign(MESSAGE);
        expectedPubHex = key.publicKey().toHexString();
    }

    private static RawTransaction sampleRawTransaction(AccountAddress sender) {
        EntryFunctionPayload payload = new EntryFunctionPayload(
                new ModuleId(
                        AccountAddress.fromHex("0x0000000000000000000000000000000000000000000000000000000000000001"),
                        new Identifier("coin")),
                new Identifier("transfer"),
                List.of(),
                List.of(new TransactionArgument.U64(1L)));
        return new RawTransaction(sender, 0L, payload, 100000L, 100L, 1700000000L, 4L);
    }

    @Test
    @DisplayName("Transaction signature is over sha3_256(\"APTOS::RawTransaction\") || BCS(txn) (golden salt bytes)")
    void transactionSigningMessageGolden() throws Exception {
        MlDsa44Account account = MlDsa44Account.fromPrivateKey(key);
        RawTransaction raw = sampleRawTransaction(account.getAccountAddress());
        byte[] txnBytes = raw.bcsToBytes();
        byte[] salt = HexUtils.hexToBytes(RAW_TXN_SALT);
        byte[] expectedMessage = new byte[salt.length + txnBytes.length];
        System.arraycopy(salt, 0, expectedMessage, 0, salt.length);
        System.arraycopy(txnBytes, 0, expectedMessage, salt.length, txnBytes.length);

        MlDsa44Signature txnSig = account.signTransaction(raw);
        assertTrue(account.getPublicKey().verifySignature(expectedMessage, txnSig));
        assertFalse(account.getPublicKey().verifySignature(txnBytes, txnSig));
    }

    @Test
    @DisplayName("Bit-flipped signature, modified message, and wrong valid-length public key fail verification")
    void tamperedInputsFailVerification() {
        MlDsa44PublicKey pk = key.publicKey();
        assertTrue(pk.verifySignature(MESSAGE, signature));

        for (int index : new int[]{0, 500, 1200, MlDsa44Signature.LENGTH - 1}) {
            byte[] flipped = signature.toBytes();
            flipped[index] ^= 0x01;
            assertFalse(pk.verifySignature(MESSAGE, MlDsa44Signature.fromBytes(flipped)),
                    "bit flip at " + index + " must fail");
        }

        byte[] otherMessage = Arrays.copyOf(MESSAGE, MESSAGE.length);
        otherMessage[0] ^= 0x01;
        assertFalse(pk.verifySignature(otherMessage, signature));

        byte[] wrongPk = pk.toBytes();
        wrongPk[MlDsa44PublicKey.LENGTH - 1] ^= 0x01;
        assertFalse(MlDsa44PublicKey.fromBytes(wrongPk).verifySignature(MESSAGE, signature));
        assertFalse(MlDsa44PrivateKey.generate().publicKey().verifySignature(MESSAGE, signature));

        // A non-ML-DSA signature type is rejected without throwing.
        assertFalse(pk.verifySignature(MESSAGE, Signature.fromBytes(new byte[Signature.LENGTH])));
    }

    @Test
    @DisplayName("Overlong and short hex inputs are rejected for keys and signatures")
    void overlongHexRejected() {
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromHex(SEED_32 + "00"));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex("ml-dsa-44-priv-0x" + SEED_32 + "00", true));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromHex(SEED_32 + "0"));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromHex(expectedPubHex + "00"));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PublicKey.fromHex("ml-dsa-44-pub-0x" + expectedPubHex + "00", true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(signature.toHexString() + "00"));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(signature.toAIP80String() + "00", true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(signature.toHexString().substring(2)));
    }

    @Test
    @DisplayName("AIP-80 public key and signature strings round-trip with strict/lenient parsing")
    void aip80PublicKeyAndSignature() {
        MlDsa44PublicKey pk = key.publicKey();
        String pkAip80 = pk.toAIP80String();
        assertEquals("ml-dsa-44-pub-0x" + expectedPubHex, pkAip80);
        assertEquals(pk, MlDsa44PublicKey.fromHex(pkAip80));
        assertEquals(pk, MlDsa44PublicKey.fromHex(pkAip80, true));
        assertEquals(pk, MlDsa44PublicKey.fromHex(expectedPubHex));
        assertEquals(pk, MlDsa44PublicKey.fromHex("0x" + expectedPubHex));
        assertEquals(pk, MlDsa44PublicKey.fromHex("ml-dsa-44-pub-" + expectedPubHex));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromHex(expectedPubHex, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PublicKey.fromHex("ml-dsa-44-pub-" + expectedPubHex, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PublicKey.fromHex("ml-dsa-44-priv-0x" + expectedPubHex, true));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromHex(null, true));

        String sigAip80 = signature.toAIP80String();
        assertTrue(sigAip80.startsWith("ml-dsa-44-sig-0x"));
        assertEquals("ml-dsa-44-sig-0x".length() + 2 * MlDsa44Signature.LENGTH, sigAip80.length());
        assertEquals(signature, MlDsa44Signature.fromHex(sigAip80));
        assertEquals(signature, MlDsa44Signature.fromHex(sigAip80, true));
        assertEquals(signature, MlDsa44Signature.fromHex(signature.toHexString()));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(signature.toHexString(), true));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44Signature.fromHex(null, true));
    }

    @Test
    @DisplayName("destroy() zeroes the seed material and expanded BC key and disables secret operations")
    void destroyZeroesKey() throws Exception {
        MlDsa44PrivateKey priv = MlDsa44PrivateKey.fromHex(SEED_32);
        assertInstanceOf(Destroyable.class, priv);
        MlDsa44PublicKey pk = priv.publicKey();
        assertFalse(priv.isDestroyed());

        java.lang.reflect.Field seedField = MlDsa44PrivateKey.class.getDeclaredField("seed");
        seedField.setAccessible(true);
        byte[] storedSeed = (byte[]) seedField.get(priv);

        priv.destroy();
        assertTrue(priv.isDestroyed());
        assertArrayEquals(new byte[MlDsa44PrivateKey.LENGTH], storedSeed);
        assertTrue(priv.bcPrivateKeyForTesting().isDestroyed());
        assertThrows(IllegalStateException.class, () -> priv.sign(MESSAGE));
        assertThrows(IllegalStateException.class, () -> priv.signDeterministic(MESSAGE));
        assertThrows(IllegalStateException.class, priv::toBytes);
        assertThrows(IllegalStateException.class, priv::toHexString);
        assertThrows(IllegalStateException.class, priv::toAIP80String);
        assertThrows(IllegalStateException.class, () -> priv.serialize(new Serializer()));
        assertEquals(pk, priv.publicKey());
        assertEquals("MlDsa44PrivateKey{<redacted>}", priv.toString());
        priv.destroy(); // idempotent

        // Destroying one instance does not affect another built from the same seed.
        assertTrue(key.publicKey().verifySignature(MESSAGE, signature));
        assertEquals(SEED_32, MlDsa44PrivateKey.fromHex(SEED_32).toHexString());

        // Derived keys also support destroy() without affecting subsequent derivations.
        String mnemonic = "shoot island position soft burden budget tooth cruel issue economy destroy above";
        String path = "m/44'/637'/0'/0'/0'";
        MlDsa44PrivateKey derived = MlDsa44PrivateKey.fromDerivationPath(path, mnemonic);
        MlDsa44PublicKey derivedPk = derived.publicKey();
        derived.destroy();
        assertTrue(derived.isDestroyed());
        assertThrows(IllegalStateException.class, derived::toBytes);
        assertEquals(derivedPk, derived.publicKey());
        assertEquals(derivedPk, MlDsa44PrivateKey.fromDerivationPath(path, mnemonic).publicKey());
    }

    @Test
    @DisplayName("hashCode is derived from the public key, not the secret seed")
    void hashCodeFromPublicKey() {
        MlDsa44PrivateKey priv = MlDsa44PrivateKey.fromHex(SEED_32);
        assertEquals(priv.publicKey().hashCode(), priv.hashCode());
        assertEquals(key, priv);
        assertNotEquals(key, MlDsa44PrivateKey.generate());
    }

    @Test
    @DisplayName("strict AIP-80 parsing rejects uppercase 0X, missing 0x, and surrounding whitespace")
    void strictAip80RejectsUpperCaseHexPrefixAndWhitespace() {
        MlDsa44PublicKey pub = key.publicKey();
        String pubHex = HexUtils.bytesToHex(pub.toBytes());
        String sigHex = signature.toHexString();

        // Lenient mode still accepts uppercase 0X and surrounding whitespace.
        assertEquals(key, MlDsa44PrivateKey.fromHex(MlDsa44PrivateKey.AIP80_PREFIX + "0X" + SEED_32));
        assertEquals(key, MlDsa44PrivateKey.fromHex("  " + key.toAIP80String() + "  "));
        assertEquals(pub, MlDsa44PublicKey.fromHex(MlDsa44PublicKey.AIP80_PREFIX + "0X" + pubHex));
        assertEquals(pub, MlDsa44PublicKey.fromHex("  " + pub.toAIP80String() + "  "));
        assertEquals(signature, MlDsa44Signature.fromHex(MlDsa44Signature.AIP80_PREFIX + "0X" + sigHex));
        assertEquals(signature, MlDsa44Signature.fromHex("  " + signature.toAIP80String() + "  "));

        // Strict mode requires literal lowercase 0x and no leading/trailing whitespace.
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex(MlDsa44PrivateKey.AIP80_PREFIX + "0X" + SEED_32, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex(MlDsa44PrivateKey.AIP80_PREFIX + SEED_32, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex(" " + key.toAIP80String(), true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex(key.toAIP80String() + " ", true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PublicKey.fromHex(MlDsa44PublicKey.AIP80_PREFIX + "0X" + pubHex, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PublicKey.fromHex(" " + pub.toAIP80String(), true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PublicKey.fromHex(pub.toAIP80String() + " ", true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(MlDsa44Signature.AIP80_PREFIX + "0X" + sigHex, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(" " + signature.toAIP80String(), true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Signature.fromHex(signature.toAIP80String() + " ", true));
    }

    @Test
    @DisplayName("private key equals rejects null and other types")
    void privateKeyEqualsOtherTypes() {
        assertEquals(key, key);
        assertNotEquals(key, null);
        assertNotEquals(key, (Object) key.publicKey());
        assertNotEquals(key, (Object) SEED_32);

        MlDsa44PrivateKey destroyedCopy = MlDsa44PrivateKey.fromHex(SEED_32);
        destroyedCopy.destroy();
        assertNotEquals(key, destroyedCopy);
        assertNotEquals(destroyedCopy, key);

        MlDsa44PrivateKey secondDestroyedCopy = MlDsa44PrivateKey.fromHex(SEED_32);
        secondDestroyedCopy.destroy();
        assertEquals(destroyedCopy, secondDestroyedCopy);

        // An active all-zero seed key must not equal a destroyed all-zero seed key.
        MlDsa44PrivateKey allZeroActive = MlDsa44PrivateKey.fromBytes(new byte[MlDsa44PrivateKey.LENGTH]);
        MlDsa44PrivateKey allZeroDestroyed = MlDsa44PrivateKey.fromBytes(new byte[MlDsa44PrivateKey.LENGTH]);
        allZeroDestroyed.destroy();
        assertNotEquals(allZeroActive, allZeroDestroyed);
        assertNotEquals(allZeroDestroyed, allZeroActive);
    }

    @Test
    @DisplayName("concurrent destroy() never leaks zeroed or torn secrets to reading methods or deadlocks equals()")
    void concurrentDestroyAndSecretReaders() throws Exception {
        byte[] expectedSeed = HexUtils.hexToBytes(SEED_32);
        String expectedAip80 = MlDsa44PrivateKey.AIP80_PREFIX + "0x" + SEED_32;
        Serializer expectedSerializer = new Serializer();
        key.serialize(expectedSerializer);
        byte[] expectedSerialized = expectedSerializer.toByteArray();

        MlDsa44PrivateKey activeReference = MlDsa44PrivateKey.fromHex(SEED_32);
        MlDsa44PrivateKey destroyedReference = MlDsa44PrivateKey.fromHex(SEED_32);
        destroyedReference.destroy();

        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            int rounds = 40;
            for (int round = 0; round < rounds; round++) {
                MlDsa44PrivateKey target = MlDsa44PrivateKey.fromHex(SEED_32);
                MlDsa44PrivateKey peer = MlDsa44PrivateKey.fromHex(SEED_32);
                CountDownLatch ready = new CountDownLatch(6);
                CountDownLatch go = new CountDownLatch(1);
                AtomicReference<Throwable> failure = new AtomicReference<>();

                List<Future<?>> futures = new ArrayList<>();
                futures.add(pool.submit(() -> {
                    ready.countDown();
                    awaitQuietly(go);
                    try {
                        while (!target.isDestroyed()) {
                            byte[] bytes = target.toBytes();
                            if (!Arrays.equals(expectedSeed, bytes)) {
                                failure.compareAndSet(null,
                                        new AssertionError("toBytes() observed torn/zeroed seed"));
                                return;
                            }
                            String hex = target.toHexString();
                            if (!SEED_32.equals(hex)) {
                                failure.compareAndSet(null,
                                        new AssertionError("toHexString() observed torn/zeroed seed: " + hex));
                                return;
                            }
                        }
                    } catch (IllegalStateException expected) {
                        // Expected once destroy() sets destroyed = true.
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));

                futures.add(pool.submit(() -> {
                    ready.countDown();
                    awaitQuietly(go);
                    try {
                        while (!target.isDestroyed()) {
                            String aip80 = target.toAIP80String();
                            if (!expectedAip80.equals(aip80)) {
                                failure.compareAndSet(null,
                                        new AssertionError("toAIP80String() observed torn/zeroed seed: " + aip80));
                                return;
                            }
                            Serializer serializer = new Serializer();
                            target.serialize(serializer);
                            if (!Arrays.equals(expectedSerialized, serializer.toByteArray())) {
                                failure.compareAndSet(null,
                                        new AssertionError("serialize() observed torn/zeroed seed"));
                                return;
                            }
                        }
                    } catch (IllegalStateException expected) {
                        // Expected once destroy() sets destroyed = true.
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));

                futures.add(pool.submit(() -> {
                    ready.countDown();
                    awaitQuietly(go);
                    try {
                        while (!target.isDestroyed()) {
                            MlDsa44Signature sig = target.sign(MESSAGE);
                            if (!target.publicKey().verifySignature(MESSAGE, sig)) {
                                failure.compareAndSet(null,
                                        new AssertionError("sign() produced unverifiable signature"));
                                return;
                            }
                        }
                    } catch (IllegalStateException expected) {
                        // Expected once destroy() sets destroyed = true.
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));

                futures.add(pool.submit(() -> {
                    ready.countDown();
                    awaitQuietly(go);
                    try {
                        for (int i = 0; i < 100; i++) {
                            // Cross-compare in both directions while both keys are being destroyed.
                            target.equals(peer);
                            // destroy() is monotonic: once equal to destroyedReference, it must
                            // never subsequently equal activeReference.
                            boolean eqDestroyed = target.equals(destroyedReference);
                            if (eqDestroyed && target.equals(activeReference)) {
                                failure.compareAndSet(null,
                                        new AssertionError("Destroyed key subsequently equaled active reference"));
                                return;
                            }
                        }
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));

                futures.add(pool.submit(() -> {
                    ready.countDown();
                    awaitQuietly(go);
                    try {
                        for (int i = 0; i < 100; i++) {
                            if (i == 50) {
                                peer.destroy();
                            }
                            peer.equals(target);
                        }
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));

                futures.add(pool.submit(() -> {
                    ready.countDown();
                    awaitQuietly(go);
                    try {
                        Thread.yield();
                        target.destroy();
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }));

                assertTrue(ready.await(5, TimeUnit.SECONDS), "worker threads failed to start");
                go.countDown();
                for (Future<?> f : futures) {
                    f.get(10, TimeUnit.SECONDS);
                }
                if (failure.get() != null) {
                    fail("Concurrent destroy() race failure on round " + round, failure.get());
                }
                assertTrue(target.isDestroyed());
                assertThrows(IllegalStateException.class, target::toBytes);
                assertThrows(IllegalStateException.class, target::toHexString);
                assertThrows(IllegalStateException.class, target::toAIP80String);
                assertThrows(IllegalStateException.class, () -> target.serialize(new Serializer()));
                assertEquals(destroyedReference, target);
                assertNotEquals(activeReference, target);
            }
        } finally {
            pool.shutdownNow();
            assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS));
        }
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
