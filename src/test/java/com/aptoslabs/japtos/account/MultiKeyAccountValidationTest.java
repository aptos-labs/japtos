package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPrivateKey;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Validation and key-matching branches of {@link MultiKeyAccount#fromPublicKeysAndSigners}
 * and {@link MultiKeyAccount#getPrivateKeys()}.
 */
class MultiKeyAccountValidationTest {

    private static final String SEED_48 =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";

    @Test
    @DisplayName("rejects null inputs, too many signers and empty lists")
    void rejectsBadInputs() {
        Ed25519Account ed = Account.generate();
        List<PublicKey> keys = List.of(ed.getPublicKey());
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(null, List.of(ed), 1));
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, null, 1));
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(ed, ed), 1));
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(), 1));
        assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(List.of(), List.of(ed), 1));
    }

    @Test
    @DisplayName("rejects a null signer with a descriptive message")
    void rejectsNullSigner() {
        Ed25519Account ed = Account.generate();
        List<Account> signers = Arrays.asList((Account) null);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(List.of(ed.getPublicKey()), signers, 1));
        assertTrue(e.getMessage().contains("Unsupported MultiKey signer: null"), e.getMessage());
    }

    @Test
    @DisplayName("key matching skips null entries and keys of another scheme")
    void matchingSkipsNullAndOtherSchemes() {
        Ed25519Account ed = Account.generate();
        PublicKey slhKey = SlhDsaSha2128sPrivateKey.fromHex(SEED_48).publicKey();

        // A key of a different class is never matched, even before the real key.
        List<PublicKey> keys = List.of(slhKey, ed.getPublicKey());
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(ed), 1);
        assertEquals(List.of(1), multi.getSignerIndices());

        // A null entry is skipped by the index search; the null key itself is then rejected
        // when the MultiKey is encoded, rather than failing with a NullPointerException.
        List<PublicKey> withNull = new ArrayList<>();
        withNull.add(null);
        withNull.add(ed.getPublicKey());
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> MultiKeyAccount.fromPublicKeysAndSigners(withNull, List.of(ed), 1));
        assertFalse(e instanceof NullPointerException);
    }

    @Test
    @DisplayName("keys given pre-wrapped in AnyPublicKey match and produce the same account")
    void acceptsAnyPublicKeyWrappedKeys() throws Exception {
        Ed25519Account a = Account.generate();
        Ed25519Account b = Account.generate();
        List<PublicKey> raw = List.of(a.getPublicKey(), b.getPublicKey());
        List<PublicKey> wrapped = List.of(new AnyPublicKey(a.getPublicKey()), new AnyPublicKey(b.getPublicKey()));

        MultiKeyAccount fromRaw = MultiKeyAccount.fromPublicKeysAndSigners(raw, List.of(b), 1);
        MultiKeyAccount fromWrapped = MultiKeyAccount.fromPublicKeysAndSigners(wrapped, List.of(b), 1);

        assertEquals(List.of(1), fromWrapped.getSignerIndices());
        assertEquals(fromRaw.getAccountAddress(), fromWrapped.getAccountAddress());
        assertEquals(fromRaw.getMultiKeyPublicKey(), fromWrapped.getMultiKeyPublicKey());
        assertEquals(fromWrapped.getMultiKeyPublicKey().authKey().accountAddress(), fromWrapped.getAccountAddress());

        byte[] msg = {1, 2, 3};
        AccountAuthenticator rawAuth = fromRaw.signWithAuthenticator(msg);
        AccountAuthenticator wrappedAuth = fromWrapped.signWithAuthenticator(msg);
        assertArrayEquals(rawAuth.bcsToBytes(), wrappedAuth.bcsToBytes());
    }

    @Test
    @DisplayName("getPrivateKeys returns keys of Ed25519 and SingleKey signers, in signer order")
    void getPrivateKeysEd25519AndSingleKey() {
        Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
        Ed25519PrivateKey k1 = Ed25519PrivateKey.generate();
        Ed25519Account ed = Ed25519Account.fromPrivateKey(k0);
        SingleKeyAccount single = SingleKeyAccount.fromPrivateKey(k1);
        List<PublicKey> keys = List.of(ed.getPublicKey(), single.getPublicKey());

        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(keys, List.of(single, ed), 2);
        List<Ed25519PrivateKey> privateKeys = multi.getPrivateKeys();
        assertEquals(2, privateKeys.size());
        assertArrayEquals(k0.toBytes(), privateKeys.get(0).toBytes());
        assertArrayEquals(k1.toBytes(), privateKeys.get(1).toBytes());
    }

    @Test
    @DisplayName("getPrivateKeys throws when a signer is not Ed25519")
    void getPrivateKeysRejectsSlhDsaSigner() {
        SlhDsaSha2128sAccount slh = SlhDsaSha2128sAccount.fromPrivateKey(SlhDsaSha2128sPrivateKey.fromHex(SEED_48));
        Ed25519PublicKey other = Ed25519PrivateKey.generate().publicKey();
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(slh.getPublicKey(), other), List.of(slh), 1);
        assertThrows(IllegalStateException.class, multi::getPrivateKeys);
        assertEquals(List.of(slh), multi.getSigners());
    }

    @Test
    @DisplayName("MultiKeyAuthenticator rejects more than 32 keys and out-of-range signer indices")
    void multiKeyAuthenticatorBitmapValidation() {
        Ed25519PrivateKey sk = Ed25519PrivateKey.generate();
        byte[] msg = {4, 5, 6};
        List<PublicKey> tooMany = new ArrayList<>();
        for (int i = 0; i <= MultiKeyPublicKey.MAX_KEYS; i++) {
            tooMany.add(Ed25519PrivateKey.generate().publicKey());
        }
        // Rejected at construction, before anything is serialized.
        assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(tooMany, sk.sign(msg), 1, List.of(0)));

        List<PublicKey> two = List.of(sk.publicKey(), Ed25519PrivateKey.generate().publicKey());
        assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(two, sk.sign(msg), 1, List.of(2)).bcsToBytes());
        assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(two, sk.sign(msg), 1, List.of(-1)).bcsToBytes());

        // 9 keys need a 2-byte bitmap; index 8 is the MSB of the second byte.
        List<PublicKey> nine = new ArrayList<>(tooMany.subList(0, 9));
        byte[] bytes = new MultiKeyAuthenticator(nine, sk.sign(msg), 1, List.of(8)).bcsToBytes();
        assertEquals(2, bytes[bytes.length - 3]);
        assertEquals(0, bytes[bytes.length - 2]);
        assertEquals((byte) 0x80, bytes[bytes.length - 1]);
    }
}
