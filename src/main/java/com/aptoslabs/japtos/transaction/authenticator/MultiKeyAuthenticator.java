package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.AnySignature;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.utils.Logger;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * AccountAuthenticator for MultiKey signature scheme (scheme 3).
 *
 * <p>This authenticator is used for multi-signature accounts created with MultiKeyAccount.
 * It supports K-of-N signature schemes where K signatures are required from N public keys.</p>
 *
 * <p>The MultiKey scheme uses BCS serialization for the public keys and includes
 * a bitmap to indicate which signers have signed the transaction.</p>
 */
public class MultiKeyAuthenticator implements AccountAuthenticator {
    private static final int AUTHENTICATOR_VARIANT_MULTIKEY = 3;
    private static final int BITMAP_LEN = 4; // maximum: 32 keys = 4 bytes

    private final List<PublicKey> publicKeys;
    private final List<Signature> signatures;
    private final int threshold;
    private final List<Integer> signerIndices;

    /**
     * Creates a new MultiKeyAuthenticator.
     *
     * @param publicKeys    All public keys in the multi-key setup
     * @param signatures    The signatures from the signers
     * @param threshold     The minimum number of signatures required
     * @param signerIndices The indices of the signers who signed
     */
    public MultiKeyAuthenticator(List<PublicKey> publicKeys, List<Signature> signatures,
                                 int threshold, List<Integer> signerIndices) {
        this.publicKeys = publicKeys;
        this.signatures = signatures;
        this.threshold = threshold;
        this.signerIndices = signerIndices;
    }

    /**
     * Creates a new MultiKeyAuthenticator with a single signature.
     * This is a convenience constructor for the common case of signing with one key.
     */
    public MultiKeyAuthenticator(List<PublicKey> publicKeys, Signature signature,
                                 int threshold, List<Integer> signerIndices) {
        this.publicKeys = publicKeys;
        this.signatures = new ArrayList<>();
        this.signatures.add(signature);
        this.threshold = threshold;
        this.signerIndices = signerIndices;
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        // Serialize authenticator variant (3 for MultiKey) as ULEB128 (matches TS)
        serializer.serializeU32AsUleb128(AUTHENTICATOR_VARIANT_MULTIKEY);

        // Serialize MultiKeyPublicKey: vector<AnyPublicKey> + u8 threshold
        serializer.serializeU32AsUleb128(publicKeys.size());
        for (PublicKey pk : publicKeys) {
            // Wrap in AnyPublicKey (unless already wrapped) and serialize
            AnyPublicKey anyPk = pk instanceof AnyPublicKey any ? any : new AnyPublicKey(pk);
            anyPk.serialize(serializer);
        }
        serializer.serializeU8((byte) threshold);

        // Serialize MultiKeySignature: vector<AnySignature> + bitmap
        serializer.serializeU32AsUleb128(signatures.size());
        for (Signature sig : signatures) {
            new AnySignature(sig).serialize(serializer);
        }

        byte[] bitmap = createBitmap(signerIndices);
        // Serialize bitmap as bytes (length-prefixed)
        serializer.serializeBytes(bitmap);
    }

    /**
     * Creates a bitmap indicating which signers have signed.
     * Uses MSB-first ordering to match TypeScript SDK.
     *
     * @param signerIndices The indices of the signers
     * @return A 4-byte bitmap
     */
    /**
     * Builds the signatures bitmap the way aptos-core's {@code BitVec::with_num_bits(num_keys)} does:
     * {@code ceil(num_keys / 8)} bytes, MSB-first. (Any length up to {@value #BITMAP_LEN} bytes is
     * accepted on chain, but only the canonical length matches transactions built by aptos-core.)
     */
    private byte[] createBitmap(List<Integer> signerIndices) {
        if (publicKeys.size() > BITMAP_LEN * 8) {
            throw new IllegalArgumentException("MultiKey supports at most " + (BITMAP_LEN * 8) + " public keys");
        }
        byte[] bitmap = new byte[(publicKeys.size() + 7) / 8];
        for (int index : signerIndices) {
            if (index < 0 || index >= publicKeys.size()) {
                throw new IllegalArgumentException("Signer index " + index + " is out of range for "
                        + publicKeys.size() + " public keys");
            }
            int byteIndex = index / 8;
            int bitIndex = 7 - (index % 8); // MSB-first: bit 0 is the leftmost bit
            bitmap[byteIndex] |= (1 << bitIndex);
        }
        return bitmap;
    }

    public List<PublicKey> getPublicKeys() {
        return publicKeys;
    }

    public List<Signature> getSignatures() {
        return signatures;
    }

    public int getThreshold() {
        return threshold;
    }

    public List<Integer> getSignerIndices() {
        return signerIndices;
    }

    @Override
    public byte[] getAuthenticationKey() {
        // Derive the MultiKey (scheme 3) authentication key over the BCS encoding
        // vector<AnyPublicKey> + u8 threshold, matching MultiKeyAccount.deriveAccountAddress()
        // so the authentication key equals the signing account's address.
        try {
            Serializer serializer = new Serializer();
            serializer.serializeU32AsUleb128(publicKeys.size());
            for (PublicKey pk : publicKeys) {
                new AnyPublicKey(pk).serialize(serializer);
            }
            serializer.serializeU8((byte) threshold);
            return com.aptoslabs.japtos.core.AuthenticationKey
                    .fromSchemeAndBytes((byte) 3, serializer.toByteArray()).toBytes();
        } catch (IOException e) {
            Logger.error("Failed to derive MultiKey authentication key", e);
            throw new RuntimeException("Failed to derive MultiKey authentication key", e);
        }
    }

    @Override
    public byte[] getPublicKey() {
        // Return serialized representation of all public keys
        try {
            Serializer serializer = new Serializer();
            for (PublicKey pk : publicKeys) {
                AnyPublicKey anyPk = new AnyPublicKey(pk);
                anyPk.serialize(serializer);
            }
            return serializer.toByteArray();
        } catch (IOException e) {
            Logger.error("Failed to serialize public keys", e);
            throw new RuntimeException("Failed to serialize public keys", e);
        }
    }

    @Override
    public byte[] getSignature() {
        // Return the concatenated signatures
        if (signatures.isEmpty()) {
            return new byte[0];
        }

        // For now, return the first signature's bytes
        // In a full implementation, this would concatenate all signatures
        return signatures.get(0).toBytes();
    }
}
