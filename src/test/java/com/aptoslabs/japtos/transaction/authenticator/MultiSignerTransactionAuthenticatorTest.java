package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.core.AccountAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link TransactionAuthenticatorMultiAgent} and
 * {@link TransactionAuthenticatorFeePayer}: validation, getters and BCS layout.
 */
class MultiSignerTransactionAuthenticatorTest {

    private static final byte[] MESSAGE = {9, 8, 7};

    private static AccountAuthenticator auth(Ed25519Account account) {
        return account.signWithAuthenticator(MESSAGE);
    }

    private static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) len += p.length;
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    @Test
    @DisplayName("MultiAgent: getters return defensive copies of the inputs")
    void multiAgentGetters() {
        Ed25519Account sender = Account.generate();
        Ed25519Account second = Account.generate();
        AccountAuthenticator senderAuth = auth(sender);
        AccountAuthenticator secondAuth = auth(second);
        List<AccountAddress> addrs = new ArrayList<>(List.of(second.getAccountAddress()));
        List<AccountAuthenticator> signers = new ArrayList<>(List.of(secondAuth));

        TransactionAuthenticatorMultiAgent ma = new TransactionAuthenticatorMultiAgent(senderAuth, addrs, signers);
        addrs.clear();
        signers.clear();

        assertSame(senderAuth, ma.getSender());
        assertEquals(List.of(second.getAccountAddress()), ma.getSecondarySignerAddresses());
        assertEquals(List.of(secondAuth), ma.getSecondarySigners());
        assertThrows(UnsupportedOperationException.class, () -> ma.getSecondarySigners().add(secondAuth));

        byte[] expected = concat(new byte[]{2}, senderAuth.bcsToBytes(), new byte[]{1},
                second.getAccountAddress().toBytes(), new byte[]{1}, secondAuth.bcsToBytes());
        assertArrayEquals(expected, ma.bcsToBytes());
    }

    @Test
    @DisplayName("MultiAgent: rejects null sender and mismatched secondary lists")
    void multiAgentValidation() {
        Ed25519Account a = Account.generate();
        AccountAuthenticator auth = auth(a);
        assertThrows(NullPointerException.class,
                () -> new TransactionAuthenticatorMultiAgent(null, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new TransactionAuthenticatorMultiAgent(auth, List.of(a.getAccountAddress()), List.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new TransactionAuthenticatorMultiAgent(auth, List.of(), List.of(auth)));
    }

    @Test
    @DisplayName("FeePayer: getters and BCS layout")
    void feePayerGettersAndBcs() {
        Ed25519Account sender = Account.generate();
        Ed25519Account second = Account.generate();
        Ed25519Account payer = Account.generate();
        AccountAuthenticator senderAuth = auth(sender);
        AccountAuthenticator secondAuth = auth(second);
        AccountAuthenticator payerAuth = auth(payer);

        TransactionAuthenticatorFeePayer fp = new TransactionAuthenticatorFeePayer(senderAuth,
                List.of(second.getAccountAddress()), List.of(secondAuth), payer.getAccountAddress(), payerAuth);

        assertSame(senderAuth, fp.getSender());
        assertEquals(List.of(second.getAccountAddress()), fp.getSecondarySignerAddresses());
        assertEquals(List.of(secondAuth), fp.getSecondarySigners());
        assertEquals(payer.getAccountAddress(), fp.getFeePayerAddress());
        assertSame(payerAuth, fp.getFeePayerSigner());

        byte[] expected = concat(new byte[]{3}, senderAuth.bcsToBytes(), new byte[]{1},
                second.getAccountAddress().toBytes(), new byte[]{1}, secondAuth.bcsToBytes(),
                payer.getAccountAddress().toBytes(), payerAuth.bcsToBytes());
        assertArrayEquals(expected, fp.bcsToBytes());
    }

    @Test
    @DisplayName("FeePayer: no secondary signers encodes two empty vectors")
    void feePayerNoSecondaries() {
        Ed25519Account sender = Account.generate();
        Ed25519Account payer = Account.generate();
        AccountAuthenticator senderAuth = auth(sender);
        AccountAuthenticator payerAuth = auth(payer);
        TransactionAuthenticatorFeePayer fp = new TransactionAuthenticatorFeePayer(senderAuth,
                List.of(), List.of(), payer.getAccountAddress(), payerAuth);

        assertTrue(fp.getSecondarySigners().isEmpty());
        assertTrue(fp.getSecondarySignerAddresses().isEmpty());
        byte[] expected = concat(new byte[]{3}, senderAuth.bcsToBytes(), new byte[]{0, 0},
                payer.getAccountAddress().toBytes(), payerAuth.bcsToBytes());
        assertArrayEquals(expected, fp.bcsToBytes());
    }

    @Test
    @DisplayName("FeePayer: rejects nulls and mismatched secondary lists")
    void feePayerValidation() {
        Ed25519Account a = Account.generate();
        AccountAuthenticator auth = auth(a);
        AccountAddress addr = a.getAccountAddress();

        assertThrows(NullPointerException.class,
                () -> new TransactionAuthenticatorFeePayer(null, List.of(), List.of(), addr, auth));
        assertThrows(NullPointerException.class,
                () -> new TransactionAuthenticatorFeePayer(auth, List.of(), List.of(), null, auth));
        assertThrows(NullPointerException.class,
                () -> new TransactionAuthenticatorFeePayer(auth, List.of(), List.of(), addr, null));
        assertThrows(NullPointerException.class,
                () -> new TransactionAuthenticatorFeePayer(auth, null, List.of(), addr, auth));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new TransactionAuthenticatorFeePayer(auth, List.of(addr), List.of(), addr, auth));
        assertTrue(e.getMessage().contains("1 secondary signer addresses but 0"));
    }
}
