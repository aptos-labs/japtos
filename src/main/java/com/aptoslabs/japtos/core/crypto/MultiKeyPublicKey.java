package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.utils.HexUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A K-of-N MultiKey public key (authentication scheme 3) over mixed key types.
 *
 * <p>BCS layout matches aptos-core's {@code MultiKey}:
 * {@code vector<AnyPublicKey> || u8 signatures_required}. The authentication key is
 * {@code sha3_256(BCS(MultiKey) || 0x03)}.</p>
 */
public class MultiKeyPublicKey implements PublicKey, Serializable {
    /** Authentication key scheme byte for MultiKey. */
    public static final byte SCHEME = 3;
    /** Maximum number of keys in a MultiKey (bitmap is 4 bytes). */
    public static final int MAX_KEYS = 32;

    private final List<AnyPublicKey> publicKeys;
    private final int threshold;

    /**
     * @param publicKeys the keys, in index order; raw keys are wrapped in {@link AnyPublicKey}
     * @param threshold  the number of signatures required (1..N)
     * @throws IllegalArgumentException if the key list is empty, longer than {@value #MAX_KEYS},
     *                                  or the threshold is out of range
     */
    public MultiKeyPublicKey(List<? extends PublicKey> publicKeys, int threshold) {
        if (publicKeys == null || publicKeys.isEmpty()) {
            throw new IllegalArgumentException("Public keys list cannot be null or empty");
        }
        if (publicKeys.size() > MAX_KEYS) {
            throw new IllegalArgumentException("MultiKey supports at most " + MAX_KEYS + " keys, got " + publicKeys.size());
        }
        if (threshold < 1 || threshold > publicKeys.size()) {
            throw new IllegalArgumentException(
                    "Threshold must be between 1 and " + publicKeys.size() + ", got: " + threshold);
        }
        List<AnyPublicKey> wrapped = new ArrayList<>(publicKeys.size());
        for (PublicKey pk : publicKeys) {
            wrapped.add(pk instanceof AnyPublicKey any ? any : new AnyPublicKey(pk));
        }
        this.publicKeys = Collections.unmodifiableList(wrapped);
        this.threshold = threshold;
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(publicKeys.size());
        for (AnyPublicKey pk : publicKeys) {
            pk.serialize(serializer);
        }
        serializer.serializeU8((byte) threshold);
    }

    /** Returns {@code BCS(MultiKey)}. */
    @Override
    public byte[] toBytes() {
        return bcsToBytes();
    }

    @Override
    public String toHexString() {
        return HexUtils.bytesToHex(toBytes());
    }

    @Override
    public String toString() {
        return "0x" + toHexString();
    }

    @Override
    public AuthenticationKey authKey() {
        return AuthenticationKey.fromSchemeAndBytes(SCHEME, toBytes());
    }

    /**
     * Not supported: a MultiKey signature is a set of {@link AnySignature}s plus a bitmap, not a
     * single {@link Signature}. Verify each signer's signature with the corresponding entry of
     * {@link #getPublicKeys()} instead.
     *
     * @throws UnsupportedOperationException always
     */
    @Override
    public boolean verifySignature(byte[] message, Signature signature) {
        throw new UnsupportedOperationException(
                "MultiKeyPublicKey cannot verify a single Signature; verify each signer against getPublicKeys()");
    }

    /** Returns the keys, wrapped as {@link AnyPublicKey}, in index order. */
    public List<AnyPublicKey> getPublicKeys() {
        return publicKeys;
    }

    /** Returns the number of signatures required. */
    public int getThreshold() {
        return threshold;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (!(obj instanceof MultiKeyPublicKey other)) return false;
        return threshold == other.threshold && publicKeys.equals(other.publicKeys);
    }

    @Override
    public int hashCode() {
        return 31 * publicKeys.hashCode() + threshold;
    }
}
