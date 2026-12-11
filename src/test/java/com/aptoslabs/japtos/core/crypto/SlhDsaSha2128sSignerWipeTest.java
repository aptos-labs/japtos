package com.aptoslabs.japtos.core.crypto;

import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** The secret-key copies BouncyCastle's SLHDSASigner makes on init are wiped after signing. */
class SlhDsaSha2128sSignerWipeTest {

    @Test
    @DisplayName("SLHDSASigner's SK.seed / SK.prf copies are reachable and wiped")
    void signerSecretsAreWiped() throws Exception {
        SlhDsaSha2128sPrivateKey key = SlhDsaSha2128sPrivateKey.generate();
        byte[] seeds = key.toBytes();

        SLHDSASigner signer = new SLHDSASigner();
        signer.init(true, key.bcPrivateKeyForTesting());
        byte[][] secrets = SlhDsaSha2128sPrivateKey.signerSecretsForTesting(signer);
        assertEquals(2, secrets.length, "BouncyCastle SLHDSASigner secret fields not found");
        assertArrayEquals(Arrays.copyOfRange(seeds, 0, 16), secrets[0]);
        assertArrayEquals(Arrays.copyOfRange(seeds, 16, 32), secrets[1]);

        assertTrue(SlhDsaSha2128sPrivateKey.wipeSignerSecrets(signer));
        assertArrayEquals(new byte[16], secrets[0]);
        assertArrayEquals(new byte[16], secrets[1]);

        // Signing (which wipes its own signer) still produces valid signatures.
        byte[] msg = {9, 8, 7};
        assertTrue(key.publicKey().verifySignature(msg, key.sign(msg)));
        assertTrue(key.publicKey().verifySignature(msg, key.sign(msg)));
        Arrays.fill(seeds, (byte) 0);
    }
}
