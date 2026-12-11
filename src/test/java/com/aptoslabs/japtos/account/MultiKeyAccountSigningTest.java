package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.RawTransactionWithData;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** {@link MultiKeyAccount} factory validation and multi-agent / fee-payer signing. */
class MultiKeyAccountSigningTest {

    @Test
    @DisplayName("fromPrivateKeys rejects a null key list")
    void fromPrivateKeysRejectsNull() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPrivateKeys(null, 1));
        assertEquals("Private keys cannot be null", e.getMessage());
    }

    @Test
    @DisplayName("a fee-payer transaction is signed over its fee-payer signing message")
    void signsRawTransactionWithData() throws Exception {
        Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
        Ed25519PrivateKey k1 = Ed25519PrivateKey.generate();
        MultiKeyAccount multi = MultiKeyAccount.fromPrivateKeys(List.of(k0, k1), 2);
        EntryFunctionPayload payload = EntryFunctionPayload.create(
                new ModuleId(AccountAddress.fromHex("0x1"), new Identifier("test")),
                new Identifier("blob"),
                List.of(),
                new TransactionArgument.U8Vector(new byte[8]));
        RawTransaction txn = new RawTransaction(multi.getAccountAddress(), 0, payload,
                100_000, 100, 4_000_000_000L, 4);
        RawTransactionWithData data = RawTransactionWithData.feePayer(txn, List.of(), AccountAddress.fromHex("0x2"));

        AccountAuthenticator auth = multi.signTransactionWithAuthenticator(data);
        MultiKeyAuthenticator multiAuth = assertInstanceOf(MultiKeyAuthenticator.class, auth);
        assertEquals(List.of(0, 1), multiAuth.getSignerIndices());
        byte[] message = data.signingMessage();
        assertTrue(k0.publicKey().verifySignature(message, multiAuth.getSignatures().get(0)));
        assertTrue(k1.publicKey().verifySignature(message, multiAuth.getSignatures().get(1)));
        // Not the plain RawTransaction signing message.
        assertFalse(k0.publicKey().verifySignature(txn.signingMessage(), multiAuth.getSignatures().get(0)));
    }
}
