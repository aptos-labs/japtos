package com.aptoslabs.japtos.utils;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.MacSpi;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.spec.AlgorithmParameterSpec;

import static org.junit.jupiter.api.Assertions.*;

/** The in-place PBKDF2 core of {@link Bip44Utils}. */
class Bip44UtilsPbkdf2Test {

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    @Test
    @DisplayName("matches a known PBKDF2-HMAC-SHA512 vector, including a partial last block")
    void matchesKnownVector() throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec("password".getBytes(StandardCharsets.UTF_8), "HmacSHA512"));
        byte[] salt = "salt".getBytes(StandardCharsets.UTF_8);
        // PBKDF2-HMAC-SHA512("password", "salt", c=2, dkLen=64)
        assertArrayEquals(hex("e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c"
                        + "f76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e"),
                Bip44Utils.pbkdf2(mac, salt, 2, 64));
        // dkLen=70 spans two blocks; the first 64 bytes are the same.
        byte[] longer = Bip44Utils.pbkdf2(mac, salt, 2, 70);
        assertEquals(70, longer.length);
        assertArrayEquals(Bip44Utils.pbkdf2(mac, salt, 2, 64), java.util.Arrays.copyOf(longer, 64));
    }

    /** A MAC that reports a shorter length on first query than it actually produces. */
    private static final class InconsistentLengthMacSpi extends MacSpi {
        private int lengthQueries;

        @Override
        protected int engineGetMacLength() {
            return lengthQueries++ == 0 ? 8 : 64;
        }

        @Override
        protected void engineInit(Key key, AlgorithmParameterSpec params) {
        }

        @Override
        protected void engineUpdate(byte input) {
        }

        @Override
        protected void engineUpdate(byte[] input, int offset, int len) {
        }

        @Override
        protected byte[] engineDoFinal() {
            return new byte[64];
        }

        @Override
        protected void engineReset() {
        }
    }

    @Test
    @DisplayName("a too-small HMAC output buffer surfaces as IllegalStateException")
    void shortBufferIsWrapped() throws Exception {
        Mac mac = new Mac(new InconsistentLengthMacSpi(), null, "Inconsistent") {
        };
        mac.init(new SecretKeySpec(new byte[1], "Inconsistent"));
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> Bip44Utils.pbkdf2(mac, new byte[4], 2, 8));
        assertInstanceOf(ShortBufferException.class, e.getCause());
    }
}
