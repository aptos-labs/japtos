package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519Signature;
import com.aptoslabs.japtos.core.crypto.Signature;

import java.io.IOException;
import java.util.List;

/**
 * MultiEd25519 authenticator for multi-signature transactions.
 *
 * <p>This authenticator handles multi-signature transactions where multiple
 * Ed25519 public keys can sign a transaction, with a configurable threshold
 * of required signatures.</p>
 *
 * <p>The authenticator includes:</p>
 * <ul>
 *   <li>A list of Ed25519 public keys</li>
 *   <li>The signatures, normally a {@link MultiEd25519Signature}</li>
 *   <li>A threshold indicating how many signatures are required</li>
 *   <li>A bitmap indicating which public keys contributed to the signature</li>
 * </ul>
 *
 * <p>Example usage:</p>
 * <pre>{@code
 * List<Ed25519PublicKey> publicKeys = Arrays.asList(key1, key2, key3);
 * MultiEd25519Signature signature = MultiEd25519Signature.fromIndices(
 *     Arrays.asList(privateKey1.sign(message), privateKey3.sign(message)), Arrays.asList(0, 2));
 * MultiEd25519Authenticator auth = new MultiEd25519Authenticator(
 *     new MultiEd25519PublicKey(publicKeys, 2), signature);
 * }</pre>
 *
 * @see Ed25519Authenticator
 * @see AccountAuthenticator
 * @since 1.0.0
 */
public class MultiEd25519Authenticator implements AccountAuthenticator {
    private final List<Ed25519PublicKey> publicKeys;
    private final Signature signature;
    private final int threshold;
    private final List<Integer> signerIndices;

    /**
     * Creates a new MultiEd25519Authenticator with the specified parameters.
     *
     * @param publicKeys    the list of Ed25519 public keys in the multi-signature setup
     * @param signature     a {@link MultiEd25519Signature}, or a plain Ed25519 signature made by the single
     *                      key in {@code signerIndices}
     * @param threshold     the minimum number of signatures required
     * @param signerIndices the indices of the public keys that contributed to the signature
     * @throws IllegalArgumentException if {@code signature} is a {@link MultiEd25519Signature} made by other
     *                                  indices
     */
    public MultiEd25519Authenticator(List<Ed25519PublicKey> publicKeys, Signature signature, int threshold, List<Integer> signerIndices) {
        this.publicKeys = publicKeys;
        this.signature = signature;
        this.threshold = threshold;
        this.signerIndices = signerIndices;
        if (signature instanceof MultiEd25519Signature multi && !multi.getSignerIndices().equals(signerIndices)) {
            throw new IllegalArgumentException("Signer indices " + signerIndices
                    + " do not match the signature bitmap " + multi.getSignerIndices());
        }
    }

    /**
     * Creates a new MultiEd25519Authenticator from a public key and a multi-signature.
     *
     * @param publicKey the multi-signature public key
     * @param signature the multi-signature
     */
    public MultiEd25519Authenticator(MultiEd25519PublicKey publicKey, MultiEd25519Signature signature) {
        this(publicKey.getPublicKeys(), signature, publicKey.getThreshold(), signature.getSignerIndices());
    }

    /**
     * Creates a new MultiEd25519Authenticator without explicit signer indices.
     *
     * <p>The indices come from a {@link MultiEd25519Signature}'s bitmap; a plain Ed25519 signature is taken to
     * be made by the first key.</p>
     *
     * @param publicKeys the list of Ed25519 public keys in the multi-signature setup
     * @param signature  the signature from the private key
     * @param threshold  the minimum number of signatures required
     */
    public MultiEd25519Authenticator(List<Ed25519PublicKey> publicKeys, Signature signature, int threshold) {
        this(publicKeys, signature, threshold,
                signature instanceof MultiEd25519Signature multi ? multi.getSignerIndices() : List.of(0));
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        // AccountAuthenticator variant for MultiEd25519 is 1 (Ed25519=0, MultiEd25519=1, SingleKey=2...)
        serializer.serializeU8((byte) 1);

        getMultiEd25519PublicKey().serialize(serializer);
        getMultiEd25519Signature().serialize(serializer);
    }

    /**
     * Returns the public keys and threshold as one multi-signature public key.
     */
    public MultiEd25519PublicKey getMultiEd25519PublicKey() {
        return new MultiEd25519PublicKey(publicKeys, threshold);
    }

    /**
     * Returns the signature with its signer bitmap.
     *
     * @throws IllegalArgumentException if the signer indices do not match the signature or the public keys
     */
    public MultiEd25519Signature getMultiEd25519Signature() {
        for (int index : signerIndices) {
            if (index < 0 || index >= publicKeys.size()) {
                throw new IllegalArgumentException(
                        "Signer index " + index + " is out of bounds for " + publicKeys.size() + " keys");
            }
        }
        return signature instanceof MultiEd25519Signature multi
                ? multi
                : MultiEd25519Signature.fromIndices(List.of(signature), signerIndices);
    }

    @Override
    public byte[] getAuthenticationKey() {
        return getMultiEd25519PublicKey().authKey().toBytes();
    }

    @Override
    public byte[] getPublicKey() {
        // Return the first public key as the primary one
        return publicKeys.get(0).toBytes();
    }

    @Override
    public byte[] getSignature() {
        return signature.toBytes();
    }

    public Signature getSignatureObject() {
        return signature;
    }

    public List<Ed25519PublicKey> getPublicKeys() {
        return publicKeys;
    }

    public int getThreshold() {
        return threshold;
    }

    public List<Integer> getSignerIndices() {
        return signerIndices;
    }
}
