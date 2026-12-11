package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.KeylessPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Input validation of {@link MultiKeyAuthenticator}'s constructor. */
class MultiKeyAuthenticatorValidationTest {

    private static final byte[] MSG = {1, 2, 3};

    private final Ed25519PrivateKey k0 = Ed25519PrivateKey.generate();
    private final Ed25519PrivateKey k1 = Ed25519PrivateKey.generate();
    private final List<PublicKey> keys = List.of(k0.publicKey(), k1.publicKey());

    @Test
    @DisplayName("null public keys, signatures or signer indices are rejected")
    void rejectsNullLists() {
        List<Signature> sigs = List.of(k0.sign(MSG));
        List<Integer> indices = List.of(0);
        for (Runnable r : List.<Runnable>of(
                () -> new MultiKeyAuthenticator(null, sigs, 1, indices),
                () -> new MultiKeyAuthenticator(keys, (List<Signature>) null, 1, indices),
                () -> new MultiKeyAuthenticator(keys, sigs, 1, null))) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, r::run);
            assertTrue(e.getMessage().contains("cannot be null"), e.getMessage());
        }
    }

    @Test
    @DisplayName("null, negative and too-large signer indices are rejected")
    void rejectsOutOfRangeIndices() {
        List<Signature> sigs = List.of(k0.sign(MSG));
        for (Integer index : Arrays.asList(null, -1, 2)) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> new MultiKeyAuthenticator(keys, sigs, 1, Arrays.asList(index)));
            assertTrue(e.getMessage().contains("out of range"), e.getMessage());
        }
    }

    @Test
    @DisplayName("a null signature is rejected")
    void rejectsNullSignature() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(keys, Arrays.asList((Signature) null), 1, List.of(1)));
        assertTrue(e.getMessage().contains("Signature for signer index 1 cannot be null"), e.getMessage());
    }

    @Test
    @DisplayName("signing with a key type other than Ed25519 / SLH-DSA is rejected")
    void rejectsUnsupportedSignerKeyType() {
        KeylessPublicKey keyless = new KeylessPublicKey("https://accounts.google.com", new byte[32]);
        List<PublicKey> mixed = List.of(k0.publicKey(), keyless);
        // The keyless key may be part of the MultiKey as long as it does not sign.
        assertNotNull(new MultiKeyAuthenticator(mixed, k0.sign(MSG), 1, List.of(0)));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyAuthenticator(mixed, k0.sign(MSG), 1, List.of(1)));
        assertTrue(e.getMessage().contains("KeylessPublicKey"), e.getMessage());
        assertTrue(e.getMessage().contains("not supported"), e.getMessage());
    }
}
