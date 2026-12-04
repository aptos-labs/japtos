package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link MultiKeyPublicKey}: constructor validation, BCS encoding, auth key
 * derivation and value semantics.
 */
class MultiKeyPublicKeyTest {

    private static Ed25519PublicKey edKey() {
        return Ed25519PrivateKey.generate().publicKey();
    }

    @Test
    @DisplayName("rejects null, empty and oversized key lists")
    void rejectsBadKeyLists() {
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(null, 1));
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(List.of(), 1));

        List<PublicKey> tooMany = new ArrayList<>();
        for (int i = 0; i <= MultiKeyPublicKey.MAX_KEYS; i++) {
            tooMany.add(edKey());
        }
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> new MultiKeyPublicKey(tooMany, 1));
        assertTrue(e.getMessage().contains("at most " + MultiKeyPublicKey.MAX_KEYS));

        // Exactly MAX_KEYS is accepted.
        assertEquals(MultiKeyPublicKey.MAX_KEYS,
                new MultiKeyPublicKey(tooMany.subList(0, MultiKeyPublicKey.MAX_KEYS), 1).getPublicKeys().size());
    }

    @Test
    @DisplayName("rejects thresholds outside 1..N")
    void rejectsBadThreshold() {
        List<PublicKey> keys = List.of(edKey(), edKey());
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(keys, 0));
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(keys, -1));
        assertThrows(IllegalArgumentException.class, () -> new MultiKeyPublicKey(keys, 3));
        assertEquals(2, new MultiKeyPublicKey(keys, 2).getThreshold());
    }

    @Test
    @DisplayName("wraps raw keys in AnyPublicKey and keeps already-wrapped keys as-is")
    void wrapsKeys() {
        Ed25519PublicKey a = edKey();
        AnyPublicKey b = new AnyPublicKey(edKey());
        MultiKeyPublicKey mk = new MultiKeyPublicKey(List.of(a, b), 1);

        List<AnyPublicKey> keys = mk.getPublicKeys();
        assertEquals(2, keys.size());
        assertSame(a, keys.get(0).getPublicKey());
        assertSame(b, keys.get(1));
        assertThrows(UnsupportedOperationException.class, () -> keys.add(b));

        // Wrapping is transparent: the same keys given raw or wrapped yield equal MultiKeys.
        assertEquals(mk, new MultiKeyPublicKey(List.of(new AnyPublicKey(a), b.getPublicKey()), 1));
    }

    @Test
    @DisplayName("BCS encoding is uleb128(N) || AnyPublicKey* || u8(threshold)")
    void bcsEncoding() {
        Ed25519PublicKey a = edKey();
        Ed25519PublicKey b = edKey();
        MultiKeyPublicKey mk = new MultiKeyPublicKey(List.of(a, b), 2);

        byte[] anyA = new AnyPublicKey(a).bcsToBytes();
        byte[] anyB = new AnyPublicKey(b).bcsToBytes();
        byte[] expected = new byte[1 + anyA.length + anyB.length + 1];
        expected[0] = 2;
        System.arraycopy(anyA, 0, expected, 1, anyA.length);
        System.arraycopy(anyB, 0, expected, 1 + anyA.length, anyB.length);
        expected[expected.length - 1] = 2;

        assertArrayEquals(expected, mk.toBytes());
        assertArrayEquals(expected, mk.bcsToBytes());
        assertEquals(HexUtils.bytesToHex(expected), mk.toHexString());
        assertEquals("0x" + mk.toHexString(), mk.toString());
    }

    @Test
    @DisplayName("authKey is SHA3-256(BCS(MultiKey) || 0x03)")
    void authKey() {
        MultiKeyPublicKey mk = new MultiKeyPublicKey(List.of(edKey(), edKey()), 1);
        AuthenticationKey expected = AuthenticationKey.fromSchemeAndBytes(MultiKeyPublicKey.SCHEME, mk.toBytes());
        assertEquals(expected.toString(), mk.authKey().toString());

        MultiKeyPublicKey other = new MultiKeyPublicKey(mk.getPublicKeys(), 2);
        assertNotEquals(mk.authKey().toString(), other.authKey().toString());
    }

    @Test
    @DisplayName("verifySignature is unsupported")
    void verifySignatureUnsupported() {
        Ed25519PrivateKey sk = Ed25519PrivateKey.generate();
        MultiKeyPublicKey mk = new MultiKeyPublicKey(List.of(sk.publicKey()), 1);
        byte[] msg = {1, 2, 3};
        assertThrows(UnsupportedOperationException.class, () -> mk.verifySignature(msg, sk.sign(msg)));
    }

    @Test
    @DisplayName("equals and hashCode depend on keys, key order and threshold")
    void equalsAndHashCode() {
        Ed25519PublicKey a = edKey();
        Ed25519PublicKey b = edKey();
        MultiKeyPublicKey mk = new MultiKeyPublicKey(List.of(a, b), 1);
        MultiKeyPublicKey same = new MultiKeyPublicKey(Arrays.asList(a, b), 1);

        assertEquals(mk, mk);
        assertEquals(mk, same);
        assertEquals(mk.hashCode(), same.hashCode());
        assertNotEquals(mk, new MultiKeyPublicKey(List.of(a, b), 2));
        assertNotEquals(mk, new MultiKeyPublicKey(List.of(b, a), 1));
        assertNotEquals(mk, new MultiKeyPublicKey(List.of(a), 1));
        assertNotEquals(mk, null);
        assertNotEquals(mk, (Object) a);
    }
}
