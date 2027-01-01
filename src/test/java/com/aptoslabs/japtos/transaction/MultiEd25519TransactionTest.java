package com.aptoslabs.japtos.transaction;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.account.MultiEd25519Account;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519Signature;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.testutil.TsSdkVectors;
import com.aptoslabs.japtos.transaction.authenticator.MultiEd25519Authenticator;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** MultiEd25519 keys, signatures and transactions are byte-identical to the TypeScript SDK's. */
class MultiEd25519TransactionTest {

    private static final byte[] HELLO = "hello".getBytes(StandardCharsets.UTF_8);

    private final Ed25519Account k0 = account(1);
    private final Ed25519Account k1 = account(2);
    private final Ed25519Account k2 = account(3);
    private final List<Ed25519PublicKey> keys = List.of(k0.getPublicKey(), k1.getPublicKey(), k2.getPublicKey());
    private final MultiEd25519Account twoOfThree = MultiEd25519Account.from(List.of(k2, k0), keys, 2);
    private final MultiEd25519Account oneOfThree = MultiEd25519Account.from(List.of(k1), keys, 1);
    private final Ed25519Account ed25519 = account(9);

    private static Ed25519Account account(int fill) {
        return Ed25519Account.fromPrivateKeyHex(String.format("%02x", fill).repeat(32));
    }

    private static RawTransaction raw(AccountAddress sender) {
        return new RawTransaction(sender, 7L, new EntryFunctionPayload(
                new ModuleId(AccountAddress.fromHex("0x" + "0".repeat(63) + "1"), new Identifier("aptos_account")),
                new Identifier("transfer"), List.of(), List.of(
                new TransactionArgument.AccountAddress(AccountAddress.fromHex("0x" + "0".repeat(61) + "b0b")),
                new TransactionArgument.U64(1000L))), 200000L, 100L, 1700000000L, 4L);
    }

    private static String hex(SignedTransaction transaction) throws Exception {
        return HexUtils.bytesToHex(transaction.bcsToBytes());
    }

    private static void assertSender(String vector, Account account) throws Exception {
        assertEquals(TsSdkVectors.get(vector, "address"), account.getAccountAddress().toString());
        RawTransaction raw = raw(account.getAccountAddress());
        SignedTransaction signed = new SignedTransaction(raw, account.signTransactionWithAuthenticator(raw));
        assertEquals(TsSdkVectors.get(vector, "signed"), hex(signed));
        // Reading the authenticator back must not lose signatures or signer indices.
        assertEquals(hex(signed), hex(new SignedTransaction(raw, signed.getAuthenticator())));
    }

    @Test
    @DisplayName("2-of-3 sender carries both signatures")
    void twoOfThreeSender() throws Exception {
        assertSender("sender_2_of_3", twoOfThree);
    }

    @Test
    @DisplayName("1-of-3 sender signing with key 1 sets bit 1")
    void oneOfThreeSender() throws Exception {
        assertSender("sender_1_of_3_index_1", oneOfThree);
    }

    @Test
    @DisplayName("Ed25519 sender is unchanged")
    void ed25519Sender() throws Exception {
        assertSender("ed25519_sender", ed25519);
    }

    @Test
    @DisplayName("MultiEd25519 secondary signer in a multi-agent transaction")
    void multiAgent() throws Exception {
        RawTransactionWithData data = RawTransactionWithData.multiAgent(
                raw(ed25519.getAccountAddress()), List.of(twoOfThree.getAccountAddress()));
        byte[] message = data.signingMessage();
        SignedTransaction signed = SignedTransaction.multiAgent(data, ed25519.signWithAuthenticator(message),
                List.of(twoOfThree.signWithAuthenticator(message)));
        assertEquals(TsSdkVectors.get("multi_agent", "signed"), hex(signed));
    }

    @Test
    @DisplayName("MultiEd25519 secondary signer and fee payer")
    void feePayer() throws Exception {
        RawTransactionWithData data = RawTransactionWithData.feePayer(raw(ed25519.getAccountAddress()),
                List.of(oneOfThree.getAccountAddress()), twoOfThree.getAccountAddress());
        byte[] message = data.signingMessage();
        SignedTransaction signed = SignedTransaction.feePayer(data, ed25519.signWithAuthenticator(message),
                List.of(oneOfThree.signWithAuthenticator(message)), twoOfThree.signWithAuthenticator(message));
        assertEquals(TsSdkVectors.get("fee_payer", "signed"), hex(signed));
    }

    @Test
    @DisplayName("Public key and signature encodings")
    void encodings() throws Exception {
        MultiEd25519PublicKey key = twoOfThree.getMultiEd25519PublicKey();
        assertEquals(TsSdkVectors.get("public_key", "raw"), key.toHexString());
        assertEquals(TsSdkVectors.get("public_key", "auth_key"), key.authKey().toString());
        Serializer keyBcs = new Serializer();
        key.serialize(keyBcs);
        assertEquals(TsSdkVectors.get("public_key", "bcs"), HexUtils.bytesToHex(keyBcs.toByteArray()));

        MultiEd25519Signature signature = twoOfThree.sign(HELLO);
        assertEquals(TsSdkVectors.get("signature", "raw"), signature.toHexString());
        assertEquals(TsSdkVectors.get("signature", "bcs"), HexUtils.bytesToHex(signature.bcsToBytes()));
        assertEquals(List.of(0, 2), signature.getSignerIndices());
        assertEquals(signature, twoOfThree.sign(HELLO));
        assertEquals(signature.hashCode(), twoOfThree.sign(HELLO).hashCode());
        assertNotEquals(signature, twoOfThree.sign(new byte[0]));
    }

    @Test
    @DisplayName("Verification enforces the threshold, the signer indices and every signature")
    void verification() {
        MultiEd25519PublicKey key = twoOfThree.getMultiEd25519PublicKey();
        Signature s0 = k0.sign(HELLO);
        Signature s2 = k2.sign(HELLO);
        assertTrue(key.verifySignature(HELLO, twoOfThree.sign(HELLO)));
        assertTrue(twoOfThree.verifySignature(HELLO, twoOfThree.sign(HELLO)));
        assertFalse(key.verifySignature(new byte[0], twoOfThree.sign(HELLO)));
        // One signature is below the threshold, with or without a bitmap.
        assertFalse(key.verifySignature(HELLO, s0));
        assertFalse(key.verifySignature(HELLO, MultiEd25519Signature.fromIndices(List.of(s0), List.of(0))));
        // Wrong signer index, swapped signatures, index outside the key set.
        assertFalse(key.verifySignature(HELLO, MultiEd25519Signature.fromIndices(List.of(s0, s2), List.of(0, 1))));
        assertFalse(key.verifySignature(HELLO, MultiEd25519Signature.fromIndices(List.of(s2, s0), List.of(0, 2))));
        assertFalse(key.verifySignature(HELLO, MultiEd25519Signature.fromIndices(List.of(s0, s2), List.of(0, 3))));
        // A 1-of-N key accepts a plain signature by any of its keys.
        assertTrue(oneOfThree.verifySignature(HELLO, s2));
        assertFalse(oneOfThree.verifySignature(HELLO, ed25519.sign(HELLO)));
    }

    @Test
    @DisplayName("fromPrivateKeys signs with exactly threshold keys")
    void fromPrivateKeys() {
        MultiEd25519Account all = MultiEd25519Account.fromPrivateKeys(
                List.of(k0.getPrivateKey(), k1.getPrivateKey(), k2.getPrivateKey()), 2);
        assertEquals(twoOfThree.getAccountAddress(), all.getAccountAddress());
        assertEquals(List.of(0, 1), all.getSignerIndices());
        assertEquals(2, all.sign(HELLO).getSignatureCount());
        assertTrue(all.verifySignature(HELLO, all.sign(HELLO)));
    }

    @Test
    @DisplayName("Accounts, keys and signatures that the chain would reject cannot be built")
    void invalidInputs() {
        Signature s0 = k0.sign(HELLO);
        List<Ed25519PrivateKey> privateKeys = List.of(k0.getPrivateKey(), k1.getPrivateKey());
        for (int threshold : new int[]{-1, 0, 3, 257}) {
            assertThrows(IllegalArgumentException.class,
                    () -> MultiEd25519Account.fromPrivateKeys(privateKeys, threshold));
        }
        assertThrows(IllegalArgumentException.class, () -> MultiEd25519Account.from(List.of(k0), keys, 2));
        assertThrows(IllegalArgumentException.class, () -> MultiEd25519Account.from(List.of(k0, k0), keys, 2));
        List<Ed25519PublicKey> tooMany = new ArrayList<>();
        for (int i = 0; i < 33; i++) {
            tooMany.add(k0.getPublicKey());
        }
        assertThrows(IllegalArgumentException.class, () -> new MultiEd25519PublicKey(tooMany, 1));

        assertThrows(IllegalArgumentException.class, () -> new MultiEd25519Signature(List.of(), new byte[4]));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiEd25519Signature(List.of(s0), MultiEd25519Signature.createBitmap(List.of(0, 1))));
        assertThrows(IllegalArgumentException.class, () -> MultiEd25519Signature.createBitmap(List.of(1, 1)));
        assertThrows(IllegalArgumentException.class,
                () -> MultiEd25519Signature.fromIndices(List.of(s0, s0), List.of(2, 0)));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiEd25519Authenticator(keys, twoOfThree.sign(HELLO), 2, List.of(0, 1)));
    }
}
