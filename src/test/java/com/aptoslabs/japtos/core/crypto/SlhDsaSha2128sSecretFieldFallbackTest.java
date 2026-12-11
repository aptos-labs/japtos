package com.aptoslabs.japtos.core.crypto;

import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Fallbacks of the reflective SLHDSASigner secret wiping: if BouncyCastle's private fields change
 * shape or cannot be accessed, lookup yields no fields and wiping reports failure instead of throwing.
 */
class SlhDsaSha2128sSecretFieldFallbackTest {

    /** Stand-in for a signer class; its fields are private to this class. */
    static final class FakeSigner {
        private byte[] seed = {1, 2, 3};
        private byte[] prf = {4, 5, 6};
        private int notBytes = 7;
        private byte[] unset;
    }

    @Test
    @DisplayName("lookup finds and opens matching byte[] fields")
    void lookupFindsByteArrayFields() throws Exception {
        Field[] fields = SlhDsaSha2128sPrivateKey.lookupSecretFields(FakeSigner.class, "seed", "prf");
        assertEquals(2, fields.length);
        FakeSigner target = new FakeSigner();
        assertTrue(SlhDsaSha2128sPrivateKey.wipeSecretFields(fields, target));
        assertArrayEquals(new byte[3], (byte[]) fields[0].get(target));
        assertArrayEquals(new byte[3], (byte[]) fields[1].get(target));
    }

    @Test
    @DisplayName("lookup yields no fields if a field is missing")
    void lookupMissingField() {
        assertEquals(0, SlhDsaSha2128sPrivateKey.lookupSecretFields(FakeSigner.class, "seed", "renamed").length);
    }

    @Test
    @DisplayName("lookup yields no fields if a field is not a byte[]")
    void lookupWrongType() {
        assertEquals(0, SlhDsaSha2128sPrivateKey.lookupSecretFields(FakeSigner.class, "seed", "notBytes").length);
        assertEquals(0, SlhDsaSha2128sPrivateKey.lookupSecretFields(FakeSigner.class, "notBytes", "seed").length);
    }

    @Test
    @DisplayName("lookup yields no fields if they cannot be made accessible")
    void lookupInaccessible() {
        // String.value is a private byte[] in a module not opened to this one: setAccessible throws.
        assertEquals(0, SlhDsaSha2128sPrivateKey.lookupSecretFields(String.class, "value", "value").length);
    }

    @Test
    @DisplayName("wiping with no fields reports failure")
    void wipeWithNoFields() {
        assertFalse(SlhDsaSha2128sPrivateKey.wipeSecretFields(new Field[0], new SLHDSASigner()));
    }

    @Test
    @DisplayName("wiping skips unset (null) fields")
    void wipeSkipsNull() {
        Field[] fields = SlhDsaSha2128sPrivateKey.lookupSecretFields(FakeSigner.class, "unset", "seed");
        FakeSigner target = new FakeSigner();
        assertTrue(SlhDsaSha2128sPrivateKey.wipeSecretFields(fields, target));
        assertArrayEquals(new byte[3], target.seed);
        // An uninitialised BouncyCastle signer holds no secrets yet.
        assertTrue(SlhDsaSha2128sPrivateKey.wipeSignerSecrets(new SLHDSASigner()));
    }

    @Test
    @DisplayName("wiping reports failure for unreadable fields but still wipes the others")
    void wipeReportsUnreadableFields() throws Exception {
        FakeSigner target = new FakeSigner();
        Field accessible = SlhDsaSha2128sPrivateKey.lookupSecretFields(FakeSigner.class, "seed", "prf")[0];
        Field notAccessible = FakeSigner.class.getDeclaredField("prf"); // IllegalAccessException on get
        assertFalse(SlhDsaSha2128sPrivateKey.wipeSecretFields(new Field[]{notAccessible, accessible}, target));
        assertArrayEquals(new byte[3], target.seed);
        assertArrayEquals(new byte[]{4, 5, 6}, target.prf);

        // A field of another class: Field.get throws IllegalArgumentException.
        assertFalse(SlhDsaSha2128sPrivateKey.wipeSecretFields(new Field[]{accessible}, new SLHDSASigner()));
    }
}
