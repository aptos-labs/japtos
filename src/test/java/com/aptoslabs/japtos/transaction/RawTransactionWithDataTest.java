package com.aptoslabs.japtos.transaction;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.Ed25519Authenticator;
import com.aptoslabs.japtos.transaction.authenticator.TransactionAuthenticatorFeePayer;
import com.aptoslabs.japtos.transaction.authenticator.TransactionAuthenticatorMultiAgent;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.CryptoUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link RawTransactionWithData} and the multi-agent / fee-payer
 * {@link SignedTransaction} factories.
 */
class RawTransactionWithDataTest {

    private static RawTransaction raw(AccountAddress sender) {
        return new RawTransaction(sender, 3L,
                new EntryFunctionPayload(
                        new ModuleId(AccountAddress.fromHex("0x" + "0".repeat(63) + "1"), new Identifier("coin")),
                        new Identifier("transfer"),
                        List.of(),
                        List.of(new TransactionArgument.U64(1L))),
                100000L, 100L, 1700000000L, 4L);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    @Test
    @DisplayName("feePayer encodes variant 1 and matches FeePayerRawTransaction; signing message uses the WithData salt")
    void feePayerEncoding() {
        Ed25519Account sender = Account.generate();
        AccountAddress feePayer = Account.generate().getAccountAddress();
        AccountAddress secondary = Account.generate().getAccountAddress();
        RawTransaction raw = raw(sender.getAccountAddress());

        RawTransactionWithData data = RawTransactionWithData.feePayer(raw, List.of(secondary), feePayer);
        assertTrue(data.hasFeePayer());
        assertEquals(RawTransactionWithData.VARIANT_MULTI_AGENT_WITH_FEE_PAYER, data.getVariant());
        assertArrayEquals(new FeePayerRawTransaction(raw, List.of(secondary), feePayer).bcsToBytes(), data.bcsToBytes());

        byte[] expectedBcs = concat(concat(concat(new byte[]{1}, raw.bcsToBytes()), concat(new byte[]{1}, secondary.toBytes())),
                feePayer.toBytes());
        assertArrayEquals(expectedBcs, data.bcsToBytes());
        byte[] salt = CryptoUtils.sha3_256("APTOS::RawTransactionWithData".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(concat(salt, expectedBcs), data.signingMessage());
    }

    @Test
    @DisplayName("multiAgent encodes variant 0 with no fee payer")
    void multiAgentEncoding() {
        RawTransaction raw = raw(Account.generate().getAccountAddress());
        AccountAddress secondary = Account.generate().getAccountAddress();
        RawTransactionWithData data = RawTransactionWithData.multiAgent(raw, List.of(secondary));
        assertFalse(data.hasFeePayer());
        assertNull(data.getFeePayerAddress());
        byte[] expected = concat(concat(new byte[]{0}, raw.bcsToBytes()), concat(new byte[]{1}, secondary.toBytes()));
        assertArrayEquals(expected, data.bcsToBytes());
    }

    @Test
    @DisplayName("Accounts sign RawTransactionWithData and SignedTransaction.feePayer assembles TransactionAuthenticator::FeePayer")
    void feePayerSignedTransaction() throws Exception {
        Ed25519Account sender = Account.generate();
        Ed25519Account feePayer = Account.generate();
        RawTransaction raw = raw(sender.getAccountAddress());
        RawTransactionWithData data = RawTransactionWithData.feePayer(raw, List.of(), feePayer.getAccountAddress());

        AccountAuthenticator senderAuth = sender.signTransactionWithAuthenticator(data);
        AccountAuthenticator feePayerAuth = feePayer.signTransactionWithAuthenticator(data);
        Signature senderSig = sender.signTransaction(data);
        assertEquals(senderSig, ((Ed25519Authenticator) senderAuth).getSignatureObject());
        assertTrue(sender.verifySignature(data.signingMessage(), senderSig));
        assertFalse(sender.verifySignature(raw.signingMessage(), senderSig));

        SignedTransaction signed = SignedTransaction.feePayer(data, senderAuth, List.of(), feePayerAuth);
        assertSame(senderAuth, signed.getAuthenticator());
        assertInstanceOf(TransactionAuthenticatorFeePayer.class, signed.getTransactionAuthenticator());

        Serializer expected = new Serializer();
        raw.serialize(expected);
        expected.serializeU32AsUleb128(3);
        senderAuth.serialize(expected);
        expected.serializeU32AsUleb128(0);
        expected.serializeU32AsUleb128(0);
        expected.serializeAccountAddress(feePayer.getAccountAddress());
        feePayerAuth.serialize(expected);
        assertArrayEquals(expected.toByteArray(), signed.bcsToBytes());

        assertArrayEquals(signed.bcsToBytes(), SignedTransaction.feePayer(raw, senderAuth, List.of(), List.of(),
                feePayer.getAccountAddress(), feePayerAuth).bcsToBytes());
    }

    @Test
    @DisplayName("SignedTransaction.multiAgent assembles TransactionAuthenticator::MultiAgent")
    void multiAgentSignedTransaction() throws Exception {
        Ed25519Account sender = Account.generate();
        Ed25519Account secondary = Account.generate();
        RawTransaction raw = raw(sender.getAccountAddress());
        RawTransactionWithData data = RawTransactionWithData.multiAgent(raw, List.of(secondary.getAccountAddress()));

        AccountAuthenticator senderAuth = sender.signTransactionWithAuthenticator(data);
        AccountAuthenticator secondaryAuth = secondary.signTransactionWithAuthenticator(data);
        SignedTransaction signed = SignedTransaction.multiAgent(data, senderAuth, List.of(secondaryAuth));
        assertInstanceOf(TransactionAuthenticatorMultiAgent.class, signed.getTransactionAuthenticator());

        Deserializer d = new Deserializer(signed.bcsToBytes());
        d.deserializeFixedBytes(raw.bcsToBytes().length);
        assertEquals(2, d.deserializeUleb128AsU32());
        d.deserializeFixedBytes(senderAuth.bcsToBytes().length);
        assertEquals(1, d.deserializeUleb128AsU32());
        assertArrayEquals(secondary.getAccountAddress().toBytes(), d.deserializeFixedBytes(32));
        assertEquals(1, d.deserializeUleb128AsU32());
        assertArrayEquals(secondaryAuth.bcsToBytes(), d.deserializeFixedBytes(secondaryAuth.bcsToBytes().length));
        assertEquals(0, d.remaining());
    }

    @Test
    @DisplayName("Factories reject mismatched variants and signer counts")
    void validation() {
        Ed25519Account sender = Account.generate();
        RawTransaction raw = raw(sender.getAccountAddress());
        RawTransactionWithData multi = RawTransactionWithData.multiAgent(raw, List.of(sender.getAccountAddress()));
        RawTransactionWithData fee = RawTransactionWithData.feePayer(raw, List.of(), sender.getAccountAddress());
        AccountAuthenticator auth = sender.signTransactionWithAuthenticator(fee);

        assertThrows(IllegalArgumentException.class, () -> SignedTransaction.feePayer(multi, auth, List.of(auth), auth));
        assertThrows(IllegalArgumentException.class, () -> SignedTransaction.multiAgent(fee, auth, List.of()));
        assertThrows(IllegalArgumentException.class, () -> SignedTransaction.multiAgent(multi, auth, List.of()));
        assertThrows(NullPointerException.class, () -> RawTransactionWithData.feePayer(raw, List.of(), null));
    }
}
