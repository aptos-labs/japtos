package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.AnySignature;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPrivateKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sSignature;
import com.aptoslabs.japtos.transaction.RawTransaction;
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
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * High-level {@link MultiKeyAccount} signing with an SLH-DSA-SHA2-128s signer (AIP-137).
 */
class MultiKeySlhDsaAccountTest {
    private static final String SEED_48 =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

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
    @DisplayName("MultiKeyAccount 2-of-2 (Ed25519 + SLH-DSA) signs with both signers and AnySignature variants 0 and 4")
    void mixedEd25519AndSlhDsaSigners() throws Exception {
        Ed25519Account ed = Account.generate();
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.fromHex(SEED_48));
        List<PublicKey> pubKeys = List.of(ed.getPublicKey(), slh.getPublicKey());

        // Signers out of order to exercise index sorting.
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(pubKeys, List.of(slh, ed), 2);
        assertEquals(List.of(0, 1), multi.getSignerIndices());
        assertEquals(List.of(ed, slh), multi.getSigners());
        assertThrows(IllegalStateException.class, multi::getPrivateKeys);

        RawTransaction raw = sampleRawTransaction(multi.getAccountAddress());
        AccountAuthenticator auth = multi.signTransactionWithAuthenticator(raw);
        MultiKeyAuthenticator mk = assertInstanceOf(MultiKeyAuthenticator.class, auth);
        assertEquals(2, mk.getSignatures().size());
        assertArrayEquals(multi.getAccountAddress().toBytes(), mk.getAuthenticationKey());

        byte[] message = signingMessage(raw);
        Serializer serializer = new Serializer();
        auth.serialize(serializer);
        Deserializer d = new Deserializer(serializer.toByteArray());
        assertEquals(3, d.deserializeUleb128AsU32()); // AccountAuthenticator::MultiKey
        assertEquals(2, d.deserializeUleb128AsU32());
        assertEquals(AnyPublicKey.VARIANT_ED25519, d.deserializeUleb128AsU32());
        assertArrayEquals(ed.getPublicKey().toBytes(), d.deserializeBytes());
        AnyPublicKey pk1 = AnyPublicKey.deserialize(d);
        assertEquals(AnyPublicKey.VARIANT_SLH_DSA_SHA2_128S, pk1.getVariant());
        assertEquals((byte) 2, d.deserializeU8());
        assertEquals(2, d.deserializeUleb128AsU32());
        AnySignature sig0 = AnySignature.deserialize(d);
        AnySignature sig1 = AnySignature.deserialize(d);
        assertEquals(AnySignature.VARIANT_ED25519, sig0.getVariant());
        assertEquals(AnySignature.VARIANT_SLH_DSA_SHA2_128S, sig1.getVariant());
        assertInstanceOf(SlhDsaSha2128sSignature.class, sig1.getSignature());
        assertTrue(ed.getPublicKey().verifySignature(message, sig0.getSignature()));
        assertTrue(slh.getPublicKey().verifySignature(message, sig1.getSignature()));
        assertArrayEquals(new byte[]{(byte) 0xC0}, d.deserializeBytes()); // ceil(2 keys / 8) = 1 byte
        assertEquals(0, d.remaining());

        // Address = sha3_256(BCS(vec<AnyPublicKey>) || threshold || 0x03)
        Serializer mkPk = new Serializer();
        mkPk.serializeU32AsUleb128(2);
        new AnyPublicKey(ed.getPublicKey()).serialize(mkPk);
        new AnyPublicKey(slh.getPublicKey()).serialize(mkPk);
        mkPk.serializeU8((byte) 2);
        assertEquals(AuthenticationKey.fromSchemeAndBytes((byte) 3, mkPk.toByteArray()).accountAddress(),
                multi.getAccountAddress());
    }

    @Test
    @DisplayName("MultiKeyAccount 1-of-2 with only the SLH-DSA signer signs arbitrary messages")
    void slhDsaOnlySigner() throws Exception {
        Ed25519Account ed = Account.generate();
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.fromHex(SEED_48));
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(ed.getPublicKey(), slh.getPublicKey()), List.of(slh), 1);
        assertEquals(List.of(1), multi.getSignerIndices());

        byte[] msg = "pq multikey".getBytes(StandardCharsets.UTF_8);
        MultiKeyAuthenticator mk = assertInstanceOf(MultiKeyAuthenticator.class, multi.signWithAuthenticator(msg));
        assertEquals(1, mk.getSignatures().size());
        assertTrue(slh.getPublicKey().verifySignature(msg, mk.getSignatures().get(0)));
        assertTrue(slh.getPublicKey().verifySignature(msg, multi.sign(msg)));

        RawTransaction raw = sampleRawTransaction(multi.getAccountAddress());
        assertTrue(slh.getPublicKey().verifySignature(signingMessage(raw), multi.signTransaction(raw)));
    }

    @Test
    @DisplayName("MultiKeyAccount rejects an SLH-DSA signer whose key is absent from the key set")
    void slhDsaSignerMustBeInKeySet() {
        Ed25519Account ed = Account.generate();
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.create();
        List<PublicKey> pubKeys = List.of((PublicKey) ed.getPublicKey());
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(pubKeys, List.of(slh), 1));
    }

    @Test
    @DisplayName("getMultiKeyPublicKey returns the MultiKey whose auth key is the account address")
    void multiKeyPublicKeyAccessor() {
        // aptos-core vector: 2-of-2 [Ed25519 0x40..0x5f, SLH-DSA seed 0x00..0x2f]
        Ed25519Account ed = Ed25519Account.fromPrivateKeyHex(
                "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.fromHex(SEED_48));
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(ed.getPublicKey(), slh.getPublicKey()), List.of(ed, slh), 2);

        MultiKeyPublicKey mk = multi.getMultiKeyPublicKey();
        assertEquals("0200202543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d"
                        + "0520202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c02",
                mk.toHexString());
        assertEquals("87bb6fc8249b14a73e23dcd0ac6a775cbbdbc099d66b6c62e951fd2bd2d73e0f", mk.authKey().toHexString());
        assertEquals(multi.getAccountAddress(), mk.accountAddress());
        assertEquals(2, mk.getThreshold());
        assertEquals(2, mk.getPublicKeys().size());
    }

    @Test
    @DisplayName("getMultiKeyPublicKey works without any Ed25519 key; deprecated getPublicKey throws")
    @SuppressWarnings("deprecation")
    void multiKeyPublicKeyWithoutEd25519() {
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.fromHex(SEED_48));
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(slh.getPublicKey()), List.of(slh), 1);
        MultiKeyPublicKey mk = multi.getMultiKeyPublicKey();
        assertEquals(multi.getAccountAddress(), mk.accountAddress());
        assertEquals(slh.getPublicKey(), mk.getPublicKeys().get(0).getPublicKey());
        assertThrows(IllegalStateException.class, multi::getPublicKey);
    }

    @Test
    @DisplayName("MultiKeyPublicKey validates threshold and key count")
    void multiKeyPublicKeyValidation() {
        PublicKey pk = Account.generate().getPublicKey();
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(List.of(), 1));
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(List.of(pk), 0));
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(List.of(pk), 2));
        assertThrows(UnsupportedOperationException.class,
                () -> new MultiKeyPublicKey(List.of(pk), 1).verifySignature(new byte[0], null));
    }
}
