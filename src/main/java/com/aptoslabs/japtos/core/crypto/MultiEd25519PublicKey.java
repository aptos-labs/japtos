package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AuthenticationKey;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * Represents a multi-signature Ed25519 public key for threshold-based authentication.
 *
 * <p>MultiEd25519 enables M-of-N multi-signature schemes where M signatures from a set
 * of N public keys are required to authenticate a transaction. This provides enhanced
 * security through distributed key management and threshold-based consensus.</p>
 *
 * <p>Key features:</p>
 * <ul>
 *   <li>Collection of Ed25519 public keys</li>
 *   <li>Configurable signature threshold (M-of-N)</li>
 *   <li>BCS serialization support</li>
 *   <li>Authentication key derivation</li>
 *   <li>Multi-signature verification</li>
 * </ul>
 *
 * <p>The authentication key for a MultiEd25519 public key follows the Aptos scheme-1
 * derivation: {@code SHA3-256(pubkey_1 || pubkey_2 || ... || pubkey_n || threshold || 0x01)},
 * where each public key contributes its raw 32 bytes and {@code threshold} is a single byte.
 * This matches the address derivation used by {@code MultiEd25519Account}, so
 * {@link #accountAddress()} is consistent with multi-signature accounts created from the
 * same keys and threshold.</p>
 *
 * <p>Example usage:</p>
 * <pre>{@code
 * // Create a 2-of-3 multi-signature public key
 * List<Ed25519PublicKey> keys = Arrays.asList(
 *     Ed25519PublicKey.fromHex("0x1234..."),
 *     Ed25519PublicKey.fromHex("0x5678..."),
 *     Ed25519PublicKey.fromHex("0x9abc...")
 * );
 * MultiEd25519PublicKey multiKey = new MultiEd25519PublicKey(keys, 2);
 *
 * // Get authentication key
 * AuthenticationKey authKey = multiKey.authKey();
 *
 * // Raw key bytes: pubkey_1 || ... || pubkey_n || threshold
 * byte[] raw = multiKey.toBytes();
 * }</pre>
 *
 * @see Ed25519PublicKey
 * @see MultiEd25519Signature
 * @see PublicKey
 * @see AuthenticationKey
 * @since 1.0.0
 */
public class MultiEd25519PublicKey implements PublicKey {
    /**
     * The maximum number of keys in a MultiEd25519 public key.
     */
    public static final int MAX_KEYS = 32;

    private final List<Ed25519PublicKey> publicKeys;
    private final int threshold;

    /**
     * Creates a new MultiEd25519PublicKey with the specified public keys and threshold.
     *
     * <p>The threshold must be between 1 and the number of public keys (inclusive).
     * For M-of-N multi-signature, threshold = M and publicKeys.size() = N.</p>
     *
     * @param publicKeys the list of Ed25519 public keys (1 to {@value #MAX_KEYS} keys)
     * @param threshold  the minimum number of signatures required (1 ≤ threshold ≤ N)
     * @throws IllegalArgumentException if threshold is invalid, or publicKeys is empty or too long
     */
    public MultiEd25519PublicKey(List<Ed25519PublicKey> publicKeys, int threshold) {
        if (publicKeys == null || publicKeys.isEmpty()) {
            throw new IllegalArgumentException("Public keys list cannot be null or empty");
        }
        if (publicKeys.size() > MAX_KEYS) {
            throw new IllegalArgumentException(
                    "MultiEd25519 supports at most " + MAX_KEYS + " public keys, got: " + publicKeys.size());
        }
        if (threshold < 1 || threshold > publicKeys.size()) {
            throw new IllegalArgumentException(
                    "Threshold must be between 1 and " + publicKeys.size() + ", got: " + threshold);
        }
        this.publicKeys = List.copyOf(publicKeys); // Defensive copy
        this.threshold = threshold;
    }

    /**
     * Returns the raw key bytes, {@code pubkey_1 || ... || pubkey_n || threshold}.
     *
     * <p>{@link #serialize(Serializer)} writes the same bytes with a length prefix.</p>
     *
     * @return the {@code 32 * n + 1} key bytes
     */
    @Override
    public byte[] toBytes() {
        byte[] bytes = new byte[publicKeys.size() * Ed25519PublicKey.LENGTH + 1];
        int offset = 0;
        for (Ed25519PublicKey publicKey : publicKeys) {
            System.arraycopy(publicKey.toBytes(), 0, bytes, offset, Ed25519PublicKey.LENGTH);
            offset += Ed25519PublicKey.LENGTH;
        }
        bytes[offset] = (byte) threshold;
        return bytes;
    }

    @Override
    public String toHexString() {
        return com.aptoslabs.japtos.utils.HexUtils.bytesToHex(toBytes());
    }

    @Override
    public AuthenticationKey authKey() {
        return AuthenticationKey.fromSchemeAndBytes((byte) 1, toBytes());
    }

    /**
     * Verifies a multi-signature the way the Aptos network does.
     *
     * <p>For a {@link MultiEd25519Signature}, at least {@link #getThreshold()} keys must have signed, every
     * signer index must name one of the keys, and every signature must be valid. A plain Ed25519
     * {@link Signature} carries no signer index and is accepted only if the threshold is 1 and it is valid
     * for one of the keys.</p>
     *
     * @param message   the original message that was signed
     * @param signature the signature to verify
     * @return true if the signature satisfies this multi-signature key
     */
    @Override
    public boolean verifySignature(byte[] message, Signature signature) {
        if (signature instanceof MultiEd25519Signature multi) {
            List<Integer> indices = multi.getSignerIndices();
            if (indices.size() < threshold) {
                return false;
            }
            for (int i = 0; i < indices.size(); i++) {
                int index = indices.get(i);
                if (index >= publicKeys.size()
                        || !publicKeys.get(index).verifySignature(message, multi.getSignature(i))) {
                    return false;
                }
            }
            return true;
        }
        return threshold == 1
                && publicKeys.stream().anyMatch(publicKey -> publicKey.verifySignature(message, signature));
    }

    /**
     * Serializes this MultiEd25519PublicKey using BCS (Binary Canonical Serialization).
     *
     * <p>The format is the chain's: the {@link #toBytes()} bytes, prefixed with their length as ULEB128.</p>
     *
     * @param serializer the BCS serializer to write to
     * @throws IOException if serialization fails
     * @see Serializer
     */
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeBytes(toBytes());
    }

    /**
     * Returns the list of Ed25519 public keys in this multi-signature key.
     *
     * @return an immutable list of Ed25519PublicKey instances
     */
    public List<Ed25519PublicKey> getPublicKeys() {
        return publicKeys;
    }

    /**
     * Returns the signature threshold for this multi-signature key.
     *
     * <p>This is the minimum number of valid signatures required from the
     * public keys to authenticate a transaction or message.</p>
     *
     * @return the signature threshold (M in M-of-N scheme)
     */
    public int getThreshold() {
        return threshold;
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof MultiEd25519PublicKey other
                && threshold == other.threshold
                && publicKeys.equals(other.publicKeys);
    }

    @Override
    public int hashCode() {
        return Objects.hash(publicKeys, threshold);
    }

    @Override
    public String toString() {
        return "MultiEd25519PublicKey{" +
                "publicKeys=" + publicKeys.toString() +
                ", threshold=" + threshold +
                '}';
    }
}
