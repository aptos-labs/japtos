package com.aptoslabs.japtos.core.crypto;

/**
 * Test-only bridge exposing package-private deterministic ML-DSA-44 signing to
 * cross-package vector tests without making deterministic signing part of the public API.
 */
public final class MlDsa44TestSupport {
    private MlDsa44TestSupport() {
    }

    public static MlDsa44Signature signDeterministic(MlDsa44PrivateKey privateKey, byte[] message) {
        return privateKey.signDeterministic(message);
    }
}
