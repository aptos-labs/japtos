package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPrivateKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sSignature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.RawTransactionWithData;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for MultiKey validation, verification and transaction-size audit findings.
 */
class MultiKeyAuditRegressionTest {

    private static final byte[] MSG = {1, 2, 3, 4};

    private static RawTransaction rawTransaction(AccountAddress sender, byte[] payloadBytes) {
        EntryFunctionPayload payload = EntryFunctionPayload.create(
                new ModuleId(AccountAddress.fromHex("0x1"), new Identifier("test")),
                new Identifier("blob"),
                List.of(),
                new TransactionArgument.U8Vector(payloadBytes));
        return new RawTransaction(sender, 0, payload, 100_000, 100, 4_000_000_000L, 4);
    }

    @Nested
    @DisplayName("MultiKeyAccount validation (finding 1)")
    class AccountValidation {

        @Test
        @DisplayName("2-of-2 with a single signer is rejected")
        void rejectsTooFewSigners() {
            Ed25519Account a = Account.generate();
            Ed25519Account b = Account.generate();
            List<PublicKey> keys = List.of(a.getPublicKey(), b.getPublicKey());
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(a), 2));
            assertTrue(e.getMessage().contains("Not enough signers"), e.getMessage());
        }

        @Test
        @DisplayName("the same signer twice is rejected")
        void rejectsDuplicateSigner() {
            Ed25519Account a = Account.generate();
            Ed25519Account b = Account.generate();
            List<PublicKey> keys = List.of(a.getPublicKey(), b.getPublicKey());
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(a, a), 2));
            assertTrue(e.getMessage().contains("Duplicate signer"), e.getMessage());
        }

        @Test
        @DisplayName("thresholds outside 1..N (including > 255) are rejected")
        void rejectsBadThreshold() {
            Ed25519Account a = Account.generate();
            Ed25519Account b = Account.generate();
            List<PublicKey> keys = List.of(a.getPublicKey(), b.getPublicKey());
            for (int threshold : new int[]{0, -1, 3, 257}) {
                assertThrows(IllegalArgumentException.class,
                        () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(a, b), threshold),
                        "threshold " + threshold);
            }
            assertThrows(IllegalArgumentException.class,
                    () -> MultiKeyAccount.fromPrivateKeys(List.of(a.getPrivateKey(), b.getPrivateKey()), 3));
            assertThrows(IllegalArgumentException.class,
                    () -> MultiKeyAccount.from(List.of(a, b), List.of(a.getPublicKey(), b.getPublicKey()), 257));
        }

        @Test
        @DisplayName("more than 32 keys are rejected")
        void rejectsTooManyKeys() {
            Ed25519Account a = Account.generate();
            List<PublicKey> keys = new ArrayList<>();
            keys.add(a.getPublicKey());
            for (int i = 0; i < MultiKeyPublicKey.MAX_KEYS; i++) {
                keys.add(Ed25519PrivateKey.generate().publicKey());
            }
            assertThrows(IllegalArgumentException.class,
                    () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(a), 1));
        }

        @Test
        @DisplayName("with more signers than the threshold, exactly threshold sign, Ed25519 first")
        void signsWithExactlyThresholdSignersPreferringEd25519() throws Exception {
            SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.generate());
            Ed25519Account ed = Account.generate();
            List<PublicKey> keys = List.of(slh.getPublicKey(), ed.getPublicKey());

            MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(slh, ed), 1);
            assertEquals(List.of(1), multi.getSignerIndices());
            assertEquals(List.of(ed), multi.getSigners());
            MultiKeyAuthenticator auth = (MultiKeyAuthenticator) multi.signWithAuthenticator(MSG);
            assertEquals(1, auth.getSignatures().size());
            assertEquals(List.of(1), auth.getSignerIndices());
            assertTrue(ed.getPublicKey().verifySignature(MSG, auth.getSignatures().get(0)));
        }

        @Test
        @DisplayName("fromPrivateKeys signs with the lowest-index threshold keys")
        void fromPrivateKeysSignsWithThresholdKeys() {
            MultiKeyAccount multi = MultiKeyAccount.fromPrivateKeys(List.of(
                    Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()), 2);
            assertEquals(List.of(0, 1), multi.getSignerIndices());
            assertEquals(2, ((MultiKeyAuthenticator) multi.signWithAuthenticator(MSG)).getSignatures().size());
        }

        @Test
        @DisplayName("public keys are copied and exposed read-only")
        void publicKeysAreImmutable() {
            Ed25519Account a = Account.generate();
            Ed25519Account b = Account.generate();
            List<PublicKey> keys = new ArrayList<>(List.of(a.getPublicKey(), b.getPublicKey()));
            MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(a), 1);
            AccountAddress address = multi.getAccountAddress();

            keys.set(1, Ed25519PrivateKey.generate().publicKey());
            assertEquals(b.getPublicKey(), multi.getPublicKeys().get(1));
            assertThrows(UnsupportedOperationException.class,
                    () -> multi.getPublicKeys().add(Ed25519PrivateKey.generate().publicKey()));

            MultiKeyAuthenticator auth = (MultiKeyAuthenticator) multi.signWithAuthenticator(MSG);
            assertArrayEquals(address.toBytes(), auth.getAuthenticationKey());
            assertEquals(multi.getMultiKeyPublicKey().authKey().accountAddress(), address);
        }
    }

    @Nested
    @DisplayName("MultiKeyAccount.verifySignature (finding 2)")
    class VerifySignature {

        @Test
        @DisplayName("a single Ed25519 signature does not verify a 2-of-2 [Ed25519, SLH-DSA] account")
        void doesNotAcceptOneOfTwo() {
            Ed25519Account ed = Account.generate();
            SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.generate());
            MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                    List.of(ed.getPublicKey(), slh.getPublicKey()), List.of(ed, slh), 2);
            Signature edSig = ed.sign(MSG);
            assertThrows(UnsupportedOperationException.class, () -> multi.verifySignature(MSG, edSig));
        }

        @Test
        @DisplayName("an SLH-DSA-only account fails consistently with UnsupportedOperationException")
        void slhOnly() {
            SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.generate());
            MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                    List.of(slh.getPublicKey()), List.of(slh), 1);
            Signature fake = SlhDsaSha2128sSignature.fromBytes(new byte[SlhDsaSha2128sSignature.LENGTH]);
            assertThrows(UnsupportedOperationException.class, () -> multi.verifySignature(MSG, fake));
        }
    }

    @Nested
    @DisplayName("MultiKeyAuthenticator (findings 3 and 4)")
    class Authenticator {

        @Test
        @DisplayName("getAuthenticationKey/getPublicKey accept keys pre-wrapped in AnyPublicKey")
        void acceptsWrappedKeys() {
            Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
            Ed25519PrivateKey k1 = Ed25519PrivateKey.generate();
            List<PublicKey> raw = List.of(k0.publicKey(), k1.publicKey());
            List<PublicKey> wrapped = List.of(new AnyPublicKey(k0.publicKey()), new AnyPublicKey(k1.publicKey()));
            MultiKeyAuthenticator rawAuth = new MultiKeyAuthenticator(raw, k0.sign(MSG), 1, List.of(0));
            MultiKeyAuthenticator wrappedAuth = new MultiKeyAuthenticator(wrapped, k0.sign(MSG), 1, List.of(0));
            assertArrayEquals(rawAuth.getAuthenticationKey(), wrappedAuth.getAuthenticationKey());
            assertArrayEquals(rawAuth.getPublicKey(), wrappedAuth.getPublicKey());
            assertArrayEquals(rawAuth.bcsToBytes(), wrappedAuth.bcsToBytes());
        }

        @Test
        @DisplayName("a signature of the wrong scheme for its key is rejected")
        void rejectsSchemeMismatch() {
            Ed25519PrivateKey ed = Ed25519PrivateKey.generate();
            PublicKey slhKey = SlhDsaSha2128sPrivateKey.generate().publicKey();
            List<PublicKey> keys = List.of(ed.publicKey(), slhKey);
            Signature slhSig = SlhDsaSha2128sSignature.fromBytes(new byte[SlhDsaSha2128sSignature.LENGTH]);
            assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, slhSig, 1, List.of(0)));
            assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, ed.sign(MSG), 1, List.of(1)));
        }

        @Test
        @DisplayName("signature count must match the signer indices and reach the threshold")
        void rejectsCountMismatch() {
            Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
            Ed25519PrivateKey k1 = Ed25519PrivateKey.generate();
            List<PublicKey> keys = List.of(k0.publicKey(), k1.publicKey());
            assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, k0.sign(MSG), 1, List.of(0, 1)));
            assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, k0.sign(MSG), 2, List.of(0)));
            assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, k0.sign(MSG), 3, List.of(0)));
        }

        @Test
        @DisplayName("duplicate signer indices are rejected")
        void rejectsDuplicateIndices() {
            Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
            List<PublicKey> keys = List.of(k0.publicKey(), Ed25519PrivateKey.generate().publicKey());
            assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, List.of(k0.sign(MSG), k0.sign(MSG)), 2, List.of(0, 0)));
        }

        @Test
        @DisplayName("unsorted signer indices are sorted together with their signatures")
        void sortsIndicesWithSignatures() {
            Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
            Ed25519PrivateKey k1 = Ed25519PrivateKey.generate();
            List<PublicKey> keys = List.of(k0.publicKey(), k1.publicKey());
            Signature s0 = k0.sign(MSG);
            Signature s1 = k1.sign(MSG);
            MultiKeyAuthenticator sorted = new MultiKeyAuthenticator(keys, List.of(s0, s1), 2, List.of(0, 1));
            MultiKeyAuthenticator unsorted = new MultiKeyAuthenticator(keys, List.of(s1, s0), 2, List.of(1, 0));
            assertEquals(List.of(0, 1), unsorted.getSignerIndices());
            assertEquals(List.of(s0, s1), unsorted.getSignatures());
            assertArrayEquals(sorted.bcsToBytes(), unsorted.bcsToBytes());
        }

        @Test
        @DisplayName("inputs are copied defensively")
        void copiesInputs() {
            Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
            List<PublicKey> keys = new ArrayList<>(List.of(k0.publicKey()));
            MultiKeyAuthenticator auth = new MultiKeyAuthenticator(keys, k0.sign(MSG), 1, List.of(0));
            byte[] before = auth.bcsToBytes();
            keys.set(0, Ed25519PrivateKey.generate().publicKey());
            assertArrayEquals(before, auth.bcsToBytes());
            assertThrows(UnsupportedOperationException.class, () -> auth.getSignatures().clear());
        }
    }

    @Nested
    @DisplayName("64 KiB transaction size limit (finding 5)")
    class TransactionSize {

        @Test
        @DisplayName("an over-sized signed transaction is rejected when it is assembled")
        void rejectsOversizedSignedTransaction() throws Exception {
            Ed25519Account sender = Account.generate();
            RawTransaction ok = rawTransaction(sender.getAccountAddress(), new byte[1000]);
            assertNotNull(new SignedTransaction(ok, sender.signTransactionWithAuthenticator(ok)));

            RawTransaction big = rawTransaction(sender.getAccountAddress(), new byte[SignedTransaction.MAX_TRANSACTION_SIZE_BYTES]);
            AccountAuthenticator auth = sender.signTransactionWithAuthenticator(big);
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> new SignedTransaction(big, auth));
            assertTrue(e.getMessage().contains("maximum transaction size"), e.getMessage());

            RawTransactionWithData data = RawTransactionWithData.feePayer(big, List.of(), sender.getAccountAddress());
            AccountAuthenticator senderAuth = sender.signTransactionWithAuthenticator(data);
            assertThrows(IllegalArgumentException.class,
                    () -> SignedTransaction.feePayer(data, senderAuth, List.of(), senderAuth));
        }

        @Test
        @DisplayName("a MultiKey needing nine SLH-DSA signatures fails before signing")
        void rejectsTooManySlhSignersBeforeSigning() {
            List<PublicKey> keys = new ArrayList<>();
            List<Account> signers = new ArrayList<>();
            for (int i = 0; i < 9; i++) {
                SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.generate());
                keys.add(slh.getPublicKey());
                signers.add(slh);
            }
            MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(keys, signers, 9);
            RawTransaction txn = rawTransaction(multi.getAccountAddress(), new byte[0]);

            long start = System.nanoTime();
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> multi.signTransactionWithAuthenticator(txn));
            assertTrue(e.getMessage().contains("maximum transaction size"), e.getMessage());
            RawTransactionWithData data = RawTransactionWithData.feePayer(txn, List.of(), AccountAddress.fromHex("0x1"));
            assertThrows(IllegalArgumentException.class, () -> multi.signTransactionWithAuthenticator(data));
            // Nine SLH-DSA-SHA2-128s signatures take seconds; the size check is immediate.
            assertTrue(System.nanoTime() - start < 1_000_000_000L, "size check should precede signing");
        }

        @Test
        @DisplayName("the pre-signing estimate equals the actual authenticator size")
        void estimateMatchesActualSize() {
            SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.generate());
            Ed25519Account ed = Account.generate();
            List<PublicKey> keys = new ArrayList<>(List.of(ed.getPublicKey(), slh.getPublicKey()));
            for (int i = 0; i < 8; i++) {
                keys.add(Ed25519PrivateKey.generate().publicKey());
            }
            MultiKeyAuthenticator auth = (MultiKeyAuthenticator) MultiKeyAccount
                    .fromPublicKeysAndSigners(keys, List.of(ed, slh), 2).signWithAuthenticator(MSG);
            assertEquals(auth.bcsToBytes().length,
                    MultiKeyAuthenticator.serializedSize(keys, 2, List.of(0, 1)));
        }
    }
}
