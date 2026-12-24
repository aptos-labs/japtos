package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.account.SlhDsaSha2128sAccount;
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
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Negative-path, encoding, and secret-hygiene tests for SLH-DSA-SHA2-128s (AIP-137).
 */
class SlhDsaSha2128sHardeningTest {
    private static final String SEED_48 =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    private static final String EXPECTED_PUB =
            "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c";
    /** sha3_256("APTOS::RawTransaction"), the single-sender transaction signing salt. */
    private static final String RAW_TXN_SALT =
            "b5e97db07fa0bd0e5598aa3643a9bc6f6693bddc1a9fec9e674a461eaa00b193";
    private static final byte[] MESSAGE = "hello aptos".getBytes(StandardCharsets.UTF_8);

    private static SlhDsaSha2128sPrivateKey key;
    private static SlhDsaSha2128sSignature signature;

    @BeforeAll
    static void signOnce() {
        // SLH-DSA-SHA2-128s signing is slow; share one signature across tests.
        key = SlhDsaSha2128sPrivateKey.fromHex(SEED_48);
        signature = key.sign(MESSAGE);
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
        SlhDsaSha2128sAccount account = SlhDsaSha2128sAccount.fromPrivateKey(key);
        RawTransaction raw = sampleRawTransaction(account.getAccountAddress());
        byte[] txnBytes = raw.bcsToBytes();
        byte[] salt = HexUtils.hexToBytes(RAW_TXN_SALT);
        byte[] expectedMessage = new byte[salt.length + txnBytes.length];
        System.arraycopy(salt, 0, expectedMessage, 0, salt.length);
        System.arraycopy(txnBytes, 0, expectedMessage, salt.length, txnBytes.length);

        SlhDsaSha2128sSignature txnSig = account.signTransaction(raw);
        // Deterministic signing: the account must sign exactly the golden signing message.
        assertEquals(key.sign(expectedMessage), txnSig);
        assertTrue(account.getPublicKey().verifySignature(expectedMessage, txnSig));
        assertFalse(account.getPublicKey().verifySignature(txnBytes, txnSig));
    }

    @Test
    @DisplayName("Bit-flipped signature, modified message, and wrong valid-length public key fail verification")
    void tamperedInputsFailVerification() {
        SlhDsaSha2128sPublicKey pk = key.publicKey();
        assertTrue(pk.verifySignature(MESSAGE, signature));

        for (int index : new int[]{0, 1000, SlhDsaSha2128sSignature.LENGTH - 1}) {
            byte[] flipped = signature.toBytes();
            flipped[index] ^= 0x01;
            assertFalse(pk.verifySignature(MESSAGE, SlhDsaSha2128sSignature.fromBytes(flipped)),
                    "bit flip at " + index + " must fail");
        }

        byte[] otherMessage = Arrays.copyOf(MESSAGE, MESSAGE.length);
        otherMessage[0] ^= 0x01;
        assertFalse(pk.verifySignature(otherMessage, signature));

        byte[] wrongPk = pk.toBytes();
        wrongPk[SlhDsaSha2128sPublicKey.LENGTH - 1] ^= 0x01; // flip a PK.root bit
        assertFalse(SlhDsaSha2128sPublicKey.fromBytes(wrongPk).verifySignature(MESSAGE, signature));
        assertFalse(SlhDsaSha2128sPrivateKey.generate().publicKey().verifySignature(MESSAGE, signature));

        // A non-SLH signature type is rejected without throwing.
        assertFalse(pk.verifySignature(MESSAGE, Signature.fromBytes(new byte[Signature.LENGTH])));
    }

    @Test
    @DisplayName("Overlong and short hex inputs are rejected for keys and signatures")
    void overlongHexRejected() {
        assertThrows(IllegalArgumentException.class, () -> SlhDsaSha2128sPrivateKey.fromHex(SEED_48 + "00"));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPrivateKey.fromHex("slh-dsa-sha2-128s-priv-0x" + SEED_48 + "00", true));
        assertThrows(IllegalArgumentException.class, () -> SlhDsaSha2128sPrivateKey.fromHex(SEED_48 + "0"));
        assertThrows(IllegalArgumentException.class, () -> SlhDsaSha2128sPublicKey.fromHex(EXPECTED_PUB + "00"));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPublicKey.fromHex("slh-dsa-sha2-128s-pub-0x" + EXPECTED_PUB + "00", true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sSignature.fromHex(signature.toHexString() + "00"));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sSignature.fromHex(signature.toAIP80String() + "00", true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sSignature.fromHex(signature.toHexString().substring(2)));
    }

    @Test
    @DisplayName("AIP-80 public key and signature strings round-trip with strict/lenient parsing")
    void aip80PublicKeyAndSignature() {
        SlhDsaSha2128sPublicKey pk = key.publicKey();
        String pkAip80 = pk.toAIP80String();
        assertEquals("slh-dsa-sha2-128s-pub-0x" + EXPECTED_PUB, pkAip80);
        assertEquals(pk, SlhDsaSha2128sPublicKey.fromHex(pkAip80));
        assertEquals(pk, SlhDsaSha2128sPublicKey.fromHex(pkAip80, true));
        assertEquals(pk, SlhDsaSha2128sPublicKey.fromHex(EXPECTED_PUB));
        assertEquals(pk, SlhDsaSha2128sPublicKey.fromHex("0x" + EXPECTED_PUB));
        assertEquals(pk, SlhDsaSha2128sPublicKey.fromHex("slh-dsa-sha2-128s-pub-" + EXPECTED_PUB));
        assertThrows(IllegalArgumentException.class, () -> SlhDsaSha2128sPublicKey.fromHex(EXPECTED_PUB, true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPublicKey.fromHex("slh-dsa-sha2-128s-pub-" + EXPECTED_PUB, true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPublicKey.fromHex("slh-dsa-sha2-128s-priv-0x" + EXPECTED_PUB, true));
        assertThrows(IllegalArgumentException.class, () -> SlhDsaSha2128sPublicKey.fromHex(null, true));

        String sigAip80 = signature.toAIP80String();
        assertTrue(sigAip80.startsWith("slh-dsa-sha2-128s-sig-0x"));
        assertEquals("slh-dsa-sha2-128s-sig-0x".length() + 2 * SlhDsaSha2128sSignature.LENGTH, sigAip80.length());
        assertEquals(signature, SlhDsaSha2128sSignature.fromHex(sigAip80));
        assertEquals(signature, SlhDsaSha2128sSignature.fromHex(sigAip80, true));
        assertEquals(signature, SlhDsaSha2128sSignature.fromHex(signature.toHexString()));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sSignature.fromHex(signature.toHexString(), true));
        assertThrows(IllegalArgumentException.class, () -> SlhDsaSha2128sSignature.fromHex(null, true));
    }

    @Test
    @DisplayName("destroy() zeroes the seed material and disables secret operations")
    void destroyZeroesKey() throws Exception {
        SlhDsaSha2128sPrivateKey priv = SlhDsaSha2128sPrivateKey.fromHex(SEED_48);
        assertInstanceOf(Destroyable.class, priv);
        SlhDsaSha2128sPublicKey pk = priv.publicKey();
        assertFalse(priv.isDestroyed());

        java.lang.reflect.Field seeds = SlhDsaSha2128sPrivateKey.class.getDeclaredField("threeSeeds");
        seeds.setAccessible(true);
        byte[] stored = (byte[]) seeds.get(priv);

        priv.destroy();
        assertTrue(priv.isDestroyed());
        assertArrayEquals(new byte[SlhDsaSha2128sPrivateKey.LENGTH], stored);
        assertThrows(IllegalStateException.class, () -> priv.sign(MESSAGE));
        assertThrows(IllegalStateException.class, priv::toBytes);
        assertThrows(IllegalStateException.class, priv::toHexString);
        assertThrows(IllegalStateException.class, priv::toAIP80String);
        assertThrows(IllegalStateException.class, () -> priv.serialize(new Serializer()));
        assertEquals(pk, priv.publicKey());
        assertEquals("SlhDsaSha2128sPrivateKey{<redacted>}", priv.toString());
        priv.destroy(); // idempotent

        // Destroying one instance does not affect another built from the same seeds.
        assertTrue(key.publicKey().verifySignature(MESSAGE, signature));
        assertEquals(SEED_48, SlhDsaSha2128sPrivateKey.fromHex(SEED_48).toHexString());

        // Derived keys also support destroy() without affecting subsequent derivations.
        String mnemonic = "shoot island position soft burden budget tooth cruel issue economy destroy above";
        String path = "m/44'/637'/0'/0'/0'";
        SlhDsaSha2128sPrivateKey derived = SlhDsaSha2128sPrivateKey.fromDerivationPath(path, mnemonic);
        SlhDsaSha2128sPublicKey derivedPk = derived.publicKey();
        derived.destroy();
        assertTrue(derived.isDestroyed());
        assertThrows(IllegalStateException.class, derived::toBytes);
        assertEquals(derivedPk, derived.publicKey());
        assertEquals(derivedPk, SlhDsaSha2128sPrivateKey.fromDerivationPath(path, mnemonic).publicKey());
    }

    @Test
    @DisplayName("hashCode is derived from the public key, not the secret seeds")
    void hashCodeFromPublicKey() {
        SlhDsaSha2128sPrivateKey priv = SlhDsaSha2128sPrivateKey.fromHex(SEED_48);
        assertEquals(priv.publicKey().hashCode(), priv.hashCode());
        assertEquals(key, priv);
        assertNotEquals(key, SlhDsaSha2128sPrivateKey.generate());
    }

    @Test
    @DisplayName("strict AIP-80 parsing rejects uppercase 0X, missing 0x, and surrounding whitespace")
    void strictAip80RejectsUpperCaseHexPrefixAndWhitespace() {
        SlhDsaSha2128sPublicKey pub = key.publicKey();
        String pubHex = HexUtils.bytesToHex(pub.toBytes());

        // Lenient mode still accepts uppercase 0X and surrounding whitespace.
        assertEquals(key, SlhDsaSha2128sPrivateKey.fromHex(SlhDsaSha2128sPrivateKey.AIP80_PREFIX + "0X" + SEED_48));
        assertEquals(key, SlhDsaSha2128sPrivateKey.fromHex("  " + key.toAIP80String() + "  "));
        assertEquals(pub, SlhDsaSha2128sPublicKey.fromHex(SlhDsaSha2128sPublicKey.AIP80_PREFIX + "0X" + pubHex));

        // Strict mode requires literal lowercase 0x and no leading/trailing whitespace.
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPrivateKey.fromHex(SlhDsaSha2128sPrivateKey.AIP80_PREFIX + "0X" + SEED_48, true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPrivateKey.fromHex(SlhDsaSha2128sPrivateKey.AIP80_PREFIX + SEED_48, true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPrivateKey.fromHex(" " + key.toAIP80String(), true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPrivateKey.fromHex(key.toAIP80String() + " ", true));
        assertThrows(IllegalArgumentException.class,
                () -> SlhDsaSha2128sPublicKey.fromHex(SlhDsaSha2128sPublicKey.AIP80_PREFIX + "0X" + pubHex, true));
    }

    @Test
    @DisplayName("private key equals rejects null and other types")
    void privateKeyEqualsOtherTypes() {
        assertEquals(key, key);
        assertNotEquals(key, null);
        assertNotEquals(key, (Object) key.publicKey());
        assertNotEquals(key, (Object) SEED_48);
    }
}
