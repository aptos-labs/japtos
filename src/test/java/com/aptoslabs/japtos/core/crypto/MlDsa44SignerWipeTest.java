package com.aptoslabs.japtos.core.crypto;

import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** The secret-key copies BouncyCastle's MLDSASigner makes on init are wiped after signing. */
class MlDsa44SignerWipeTest {

    @Test
    @DisplayName("MLDSASigner's k / s1 / s2 / t0 copies are reachable and wiped")
    void signerSecretsAreWiped() throws Exception {
        MlDsa44PrivateKey key = MlDsa44PrivateKey.generate();

        MLDSASigner signer = new MLDSASigner();
        signer.init(true, key.bcPrivateKeyForTesting());
        byte[][] secrets = MlDsa44PrivateKey.signerSecretsForTesting(signer);
        assertEquals(4, secrets.length, "BouncyCastle MLDSASigner secret fields not found");
        for (byte[] s : secrets) {
            assertNotNull(s);
            assertTrue(s.length > 0);
            assertFalse(Arrays.equals(new byte[s.length], s), "Expected non-zero secret array before wipe");
        }

        assertTrue(MlDsa44PrivateKey.wipeSignerSecrets(signer));
        for (byte[] s : secrets) {
            assertArrayEquals(new byte[s.length], s);
        }

        // Signing (which wipes its own signer) still produces valid signatures.
        byte[] msg = {9, 8, 7};
        assertTrue(key.publicKey().verifySignature(msg, key.sign(msg)));
        assertTrue(key.publicKey().verifySignature(msg, key.sign(msg)));
    }
}
