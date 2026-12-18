package com.aptoslabs.japtos.core.crypto;

import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Fallbacks of the reflective MLDSASigner secret wiping: if BouncyCastle's private fields change
 * shape or cannot be accessed, lookup yields no fields and wiping reports failure instead of throwing.
 */
class MlDsa44SecretFieldFallbackTest {

    static final class FakeSigner {
        private byte[] k = {1, 2, 3};
        private byte[] s1 = {4, 5, 6};
        private int notBytes = 7;
        private byte[] unset;
    }

    @Test
    @DisplayName("lookup finds and opens matching byte[] fields")
    void lookupFindsByteArrayFields() throws Exception {
        Field[] fields = MlDsa44PrivateKey.lookupSecretFields(FakeSigner.class, "k", "s1");
        assertEquals(2, fields.length);
        FakeSigner target = new FakeSigner();
        assertTrue(MlDsa44PrivateKey.wipeSecretFields(fields, target));
        assertArrayEquals(new byte[3], (byte[]) fields[0].get(target));
        assertArrayEquals(new byte[3], (byte[]) fields[1].get(target));
    }

    @Test
    @DisplayName("lookup yields no fields if a field is missing")
    void lookupMissingField() {
        assertEquals(0, MlDsa44PrivateKey.lookupSecretFields(FakeSigner.class, "k", "renamed").length);
    }

    @Test
    @DisplayName("lookup yields no fields if a field is not a byte[]")
    void lookupWrongType() {
        assertEquals(0, MlDsa44PrivateKey.lookupSecretFields(FakeSigner.class, "k", "notBytes").length);
        assertEquals(0, MlDsa44PrivateKey.lookupSecretFields(FakeSigner.class, "notBytes", "k").length);
    }

    @Test
    @DisplayName("lookup yields no fields if they cannot be made accessible")
    void lookupInaccessible() {
        assertEquals(0, MlDsa44PrivateKey.lookupSecretFields(String.class, "value", "value").length);
    }

    @Test
    @DisplayName("wiping with no fields reports failure")
    void wipeWithNoFields() {
        assertFalse(MlDsa44PrivateKey.wipeSecretFields(new Field[0], new MLDSASigner()));
    }

    @Test
    @DisplayName("wiping skips unset (null) fields")
    void wipeSkipsNull() {
        Field[] fields = MlDsa44PrivateKey.lookupSecretFields(FakeSigner.class, "unset", "k");
        FakeSigner target = new FakeSigner();
        assertTrue(MlDsa44PrivateKey.wipeSecretFields(fields, target));
        assertArrayEquals(new byte[3], target.k);
        assertTrue(MlDsa44PrivateKey.wipeSignerSecrets(new MLDSASigner()));
    }

    @Test
    @DisplayName("wiping reports failure for unreadable fields but still wipes the others")
    void wipeReportsUnreadableFields() throws Exception {
        FakeSigner target = new FakeSigner();
        Field accessible = MlDsa44PrivateKey.lookupSecretFields(FakeSigner.class, "k", "s1")[0];
        Field notAccessible = FakeSigner.class.getDeclaredField("s1");
        assertFalse(MlDsa44PrivateKey.wipeSecretFields(new Field[]{notAccessible, accessible}, target));
        assertArrayEquals(new byte[3], target.k);
        assertArrayEquals(new byte[]{4, 5, 6}, target.s1);

        assertFalse(MlDsa44PrivateKey.wipeSecretFields(new Field[]{accessible}, new MLDSASigner()));
    }
}
