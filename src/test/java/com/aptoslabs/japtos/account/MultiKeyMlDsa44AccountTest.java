package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.AnySignature;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44PrivateKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44Signature;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPrivateKey;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.RawTransactionWithData;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.CryptoUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * High-level {@link MultiKeyAccount} signing, signer preference, and 64 KiB cap tests for
 * FIPS 204 ML-DSA-44 signers.
 */
class MultiKeyMlDsa44AccountTest {
    private static final String SEED_32 =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    private static RawTransaction sampleRawTransaction(AccountAddress sender) {
        EntryFunctionPayload payload = new EntryFunctionPayload(
                new ModuleId(AccountAddress.fromHex("0x0000000000000000000000000000000000000000000000000000000000000001"), new Identifier("coin")),
                new Identifier("transfer"),
                List.of(),
                List.of(new TransactionArgument.U64(1L)));
        return new RawTransaction(sender, 0L, payload, 100000L, 100L, 1700000000L, 4L);
    }

    private static byte[] signingMessage(RawTransaction txn) {
        byte[] prefix = CryptoUtils.sha3_256("APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8));
        byte[] body = txn.bcsToBytes();
        byte[] out = new byte[prefix.length + body.length];
        System.arraycopy(prefix, 0, out, 0, prefix.length);
        System.arraycopy(body, 0, out, prefix.length, body.length);
        return out;
    }

    @Test
    @DisplayName("MultiKeyAccount 2-of-2 (Ed25519 + ML-DSA-44) signs with both signers and AnySignature variants 0 and 5")
    void mixedEd25519AndMlDsa44Signers() throws Exception {
        Ed25519Account ed = Account.generate();
        MlDsa44Account mlDsa = MlDsa44Account.fromPrivateKey(MlDsa44PrivateKey.fromHex(SEED_32));
        List<PublicKey> pubKeys = List.of(ed.getPublicKey(), mlDsa.getPublicKey());

        // Signers out of order to exercise index sorting.
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(pubKeys, List.of(mlDsa, ed), 2);
        assertEquals(List.of(0, 1), multi.getSignerIndices());
        assertEquals(List.of(ed, mlDsa), multi.getSigners());
        assertThrows(IllegalStateException.class, multi::getPrivateKeys);

        RawTransaction raw = sampleRawTransaction(multi.getAccountAddress());
        AccountAuthenticator auth = multi.signTransactionWithAuthenticator(raw);
        MultiKeyAuthenticator mk = assertInstanceOf(MultiKeyAuthenticator.class, auth);
        assertEquals(2, mk.getSignatures().size());
        assertArrayEquals(multi.getAccountAddress().toBytes(), mk.getAuthenticationKey());

        byte[] message = signingMessage(raw);
        Serializer serializer = new Serializer();
        auth.serialize(serializer);
        byte[] authBytes = serializer.toByteArray();
        assertEquals(authBytes.length, MultiKeyAuthenticator.serializedSize(pubKeys, 2, List.of(0, 1)));

        Deserializer d = new Deserializer(authBytes);
        assertEquals(3, d.deserializeUleb128AsU32()); // AccountAuthenticator::MultiKey
        assertEquals(2, d.deserializeUleb128AsU32());
        assertEquals(AnyPublicKey.VARIANT_ED25519, d.deserializeUleb128AsU32());
        assertArrayEquals(ed.getPublicKey().toBytes(), d.deserializeBytes());
        AnyPublicKey pk1 = AnyPublicKey.deserialize(d);
        assertEquals(AnyPublicKey.VARIANT_ML_DSA_44, pk1.getVariant());
        assertEquals((byte) 2, d.deserializeU8());
        assertEquals(2, d.deserializeUleb128AsU32());
        AnySignature sig0 = AnySignature.deserialize(d);
        AnySignature sig1 = AnySignature.deserialize(d);
        assertEquals(AnySignature.VARIANT_ED25519, sig0.getVariant());
        assertEquals(AnySignature.VARIANT_ML_DSA_44, sig1.getVariant());
        assertInstanceOf(MlDsa44Signature.class, sig1.getSignature());
        assertTrue(ed.getPublicKey().verifySignature(message, sig0.getSignature()));
        assertTrue(mlDsa.getPublicKey().verifySignature(message, sig1.getSignature()));
        assertArrayEquals(new byte[]{(byte) 0xC0}, d.deserializeBytes());
        assertEquals(0, d.remaining());

        Serializer mkPk = new Serializer();
        mkPk.serializeU32AsUleb128(2);
        new AnyPublicKey(ed.getPublicKey()).serialize(mkPk);
        new AnyPublicKey(mlDsa.getPublicKey()).serialize(mkPk);
        mkPk.serializeU8((byte) 2);
        assertEquals(AuthenticationKey.fromSchemeAndBytes((byte) 3, mkPk.toByteArray()).accountAddress(),
                multi.getAccountAddress());
    }

    @Test
    @DisplayName("MultiKeyAccount 1-of-2 with only the ML-DSA-44 signer signs arbitrary messages")
    void mlDsa44OnlySigner() throws Exception {
        Ed25519Account ed = Account.generate();
        MlDsa44Account mlDsa = MlDsa44Account.fromPrivateKey(MlDsa44PrivateKey.fromHex(SEED_32));
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(ed.getPublicKey(), mlDsa.getPublicKey()), List.of(mlDsa), 1);
        assertEquals(List.of(1), multi.getSignerIndices());

        byte[] msg = "pq multikey ml-dsa-44".getBytes(StandardCharsets.UTF_8);
        MultiKeyAuthenticator mk = assertInstanceOf(MultiKeyAuthenticator.class, multi.signWithAuthenticator(msg));
        assertEquals(1, mk.getSignatures().size());
        assertTrue(mlDsa.getPublicKey().verifySignature(msg, mk.getSignatures().get(0)));
        assertTrue(mlDsa.getPublicKey().verifySignature(msg, multi.sign(msg)));

        RawTransaction raw = sampleRawTransaction(multi.getAccountAddress());
        assertTrue(mlDsa.getPublicKey().verifySignature(signingMessage(raw), multi.signTransaction(raw)));
    }

    @Test
    @DisplayName("Signer preference orders Ed25519 < ML-DSA-44 < SLH-DSA-SHA2-128s when extra signers are provided")
    void signerPreferenceOrdering() {
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.generate());
        MlDsa44Account mlDsa = MlDsa44Account.fromPrivateKey(MlDsa44PrivateKey.generate());
        Ed25519Account ed = Account.generate();
        List<PublicKey> keys = List.of(slh.getPublicKey(), mlDsa.getPublicKey(), ed.getPublicKey());

        // 1-of-3 with all 3 signers -> picks Ed25519 (index 2)
        MultiKeyAccount oneOfThree = MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(slh, mlDsa, ed), 1);
        assertEquals(List.of(2), oneOfThree.getSignerIndices());
        assertEquals(List.of(ed), oneOfThree.getSigners());

        // 2-of-3 with all 3 signers -> picks Ed25519 and ML-DSA-44 (indices 1, 2), skipping SLH-DSA
        MultiKeyAccount twoOfThree = MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(slh, mlDsa, ed), 2);
        assertEquals(List.of(1, 2), twoOfThree.getSignerIndices());
        assertEquals(List.of(mlDsa, ed), twoOfThree.getSigners());

        // 1-of-2 with [SLH-DSA, ML-DSA-44] -> picks ML-DSA-44 (index 1) over SLH-DSA (index 0)
        MultiKeyAccount pqOnly = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(slh.getPublicKey(), mlDsa.getPublicKey()), List.of(slh, mlDsa), 1);
        assertEquals(List.of(1), pqOnly.getSignerIndices());
        assertEquals(List.of(mlDsa), pqOnly.getSigners());
    }

    @Test
    @DisplayName("17-of-17 ML-DSA-44 MultiKey fits within 64 KiB; 18-of-18 exceeds 64 KiB and is rejected before signing")
    void multiKey64KiBCap17FitsVs18Rejected() throws Exception {
        // 17-of-17: 17 * (1315 + 2423) = 63,546 bytes + tiny framing/RawTransaction <= 65,536 bytes -> FITS
        List<PublicKey> keys17 = new ArrayList<>(17);
        List<Account> signers17 = new ArrayList<>(17);
        for (int i = 0; i < 17; i++) {
            MlDsa44Account acct = MlDsa44Account.create();
            keys17.add(acct.getPublicKey());
            signers17.add(acct);
        }
        MultiKeyAccount multi17 = MultiKeyAccount.fromPublicKeysAndSigners(keys17, signers17, 17);
        RawTransaction txn17 = sampleRawTransaction(multi17.getAccountAddress());
        AccountAuthenticator auth17 = multi17.signTransactionWithAuthenticator(txn17);
        SignedTransaction signed17 = new SignedTransaction(txn17, auth17);
        byte[] signed17Bytes = signed17.bcsToBytes();
        assertTrue(signed17Bytes.length <= SignedTransaction.MAX_TRANSACTION_SIZE_BYTES,
                "17-of-17 ML-DSA-44 signed txn should fit in 64 KiB, got " + signed17Bytes.length);
        assertEquals(auth17.bcsToBytes().length,
                MultiKeyAuthenticator.serializedSize(keys17, 17, multi17.getSignerIndices()));

        // 18-of-18: 18 * (1315 + 2423) = 67,284 bytes > 65,536 bytes -> REJECTED before signing
        List<PublicKey> keys18 = new ArrayList<>(keys17);
        List<Account> signers18 = new ArrayList<>(signers17);
        MlDsa44Account acct18 = MlDsa44Account.create();
        keys18.add(acct18.getPublicKey());
        signers18.add(acct18);

        MultiKeyAccount multi18 = MultiKeyAccount.fromPublicKeysAndSigners(keys18, signers18, 18);
        RawTransaction txn18 = sampleRawTransaction(multi18.getAccountAddress());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> multi18.signTransactionWithAuthenticator(txn18));
        assertTrue(e.getMessage().contains("maximum transaction size"), e.getMessage());

        RawTransactionWithData data18 = RawTransactionWithData.feePayer(
                txn18, List.of(), AccountAddress.fromHex("0x1"));
        assertThrows(IllegalArgumentException.class, () -> multi18.signTransactionWithAuthenticator(data18));
    }

    @Test
    @DisplayName("MultiKeyAuthenticator rejects mismatched ML-DSA-44 and Ed25519 schemes")
    void rejectsSchemeMismatch() {
        Ed25519PrivateKey ed = Ed25519PrivateKey.generate();
        MlDsa44PrivateKey mlDsa = MlDsa44PrivateKey.generate();
        List<PublicKey> keys = List.of(ed.publicKey(), mlDsa.publicKey());
        byte[] msg = {1, 2, 3};
        Signature mlDsaSig = MlDsa44Signature.getSimulationSignature();
        Signature edSig = ed.sign(msg);

        assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(keys, mlDsaSig, 1, List.of(0)));
        assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(keys, edSig, 1, List.of(1)));
    }

    @Test
    @DisplayName("MultiKeyAccount rejects an ML-DSA-44 signer whose key is absent from the key set")
    void mlDsa44SignerMustBeInKeySet() {
        Ed25519Account ed = Account.generate();
        MlDsa44Account mlDsa = MlDsa44Account.create();
        List<PublicKey> pubKeys = List.of((PublicKey) ed.getPublicKey());
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(pubKeys, List.of(mlDsa), 1));
    }

    @Test
    @DisplayName("getMultiKeyPublicKey works without any Ed25519 key; deprecated getPublicKey throws")
    @SuppressWarnings("deprecation")
    void multiKeyPublicKeyWithoutEd25519() {
        MlDsa44Account mlDsa = MlDsa44Account.fromPrivateKey(MlDsa44PrivateKey.fromHex(SEED_32));
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(mlDsa.getPublicKey()), List.of(mlDsa), 1);
        MultiKeyPublicKey mk = multi.getMultiKeyPublicKey();
        assertEquals(multi.getAccountAddress(), mk.accountAddress());
        assertEquals(mlDsa.getPublicKey(), mk.getPublicKeys().get(0).getPublicKey());
        assertThrows(IllegalStateException.class, multi::getPublicKey);
    }
}
