package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.AnySignature;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44PublicKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44Signature;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPublicKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sSignature;
import com.aptoslabs.japtos.utils.Logger;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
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
     * <p>The inputs are validated against the rules aptos-core applies to a
     * {@code MultiKeyAuthenticator}: {@code 1 <= threshold <= N <= 32}, one signature per signer
     * index, indices unique and in range, at least {@code threshold} signatures, and each
     * signature of the same scheme as the key at its index. Signatures are reordered by ascending
     * signer index (the order aptos-core matches them to the bitmap).</p>
     *
     * @param publicKeys    All public keys in the multi-key setup
     * @param signatures    The signatures from the signers, {@code signatures.get(i)} made by the
     *                      key at {@code signerIndices.get(i)}
     * @param threshold     The minimum number of signatures required
     * @param signerIndices The indices of the signers who signed
     * @throws IllegalArgumentException if any of the rules above is violated
     */
    public MultiKeyAuthenticator(List<PublicKey> publicKeys, List<Signature> signatures,
                                 int threshold, List<Integer> signerIndices) {
        if (publicKeys == null || signatures == null || signerIndices == null) {
            throw new IllegalArgumentException("Public keys, signatures and signer indices cannot be null");
        }
        // Validates 1 <= threshold <= N <= 32 and that every key fits in an AnyPublicKey.
        MultiKeyPublicKey multiKey = new MultiKeyPublicKey(publicKeys, threshold);
        if (signatures.size() != signerIndices.size()) {
            throw new IllegalArgumentException("Got " + signatures.size() + " signatures for "
                    + signerIndices.size() + " signer indices; they must correspond one-to-one");
        }
        if (signatures.size() < threshold) {
            throw new IllegalArgumentException("Not enough signatures: " + signatures.size()
                    + " provided, threshold is " + threshold);
        }
        int n = publicKeys.size();
        Integer[] order = new Integer[signerIndices.size()];
        boolean[] seen = new boolean[n];
        for (int i = 0; i < order.length; i++) {
            Integer index = signerIndices.get(i);
            if (index == null || index < 0 || index >= n) {
                throw new IllegalArgumentException("Signer index " + index + " is out of range for "
                        + n + " public keys");
            }
            if (seen[index]) {
                throw new IllegalArgumentException("Duplicate signer index " + index);
            }
            seen[index] = true;
            order[i] = i;
        }
        Arrays.sort(order, Comparator.comparingInt(signerIndices::get));
        List<Signature> sortedSignatures = new ArrayList<>(order.length);
        List<Integer> sortedIndices = new ArrayList<>(order.length);
        for (int i : order) {
            int index = signerIndices.get(i);
            Signature signature = signatures.get(i);
            checkSchemeMatches(multiKey.getPublicKeys().get(index).getPublicKey(), signature, index);
            sortedSignatures.add(signature);
            sortedIndices.add(index);
        }
        this.publicKeys = List.copyOf(publicKeys);
        this.signatures = List.copyOf(sortedSignatures);
        this.threshold = threshold;
        this.signerIndices = List.copyOf(sortedIndices);
    }

    /**
     * Creates a new MultiKeyAuthenticator with a single signature.
     * This is a convenience constructor for the common case of signing with one key.
     *
     * @throws IllegalArgumentException under the same rules as
     *                                  {@link #MultiKeyAuthenticator(List, List, int, List)}
     */
    public MultiKeyAuthenticator(List<PublicKey> publicKeys, Signature signature,
                                 int threshold, List<Integer> signerIndices) {
        this(publicKeys, Collections.singletonList(signature), threshold, signerIndices);
    }

    private static void checkSchemeMatches(PublicKey key, Signature signature, int index) {
        if (signature == null) {
            throw new IllegalArgumentException("Signature for signer index " + index + " cannot be null");
        }
        boolean matches;
        if (key instanceof SlhDsaSha2128sPublicKey) {
            matches = signature instanceof SlhDsaSha2128sSignature;
        } else if (key instanceof MlDsa44PublicKey) {
            matches = signature instanceof MlDsa44Signature;
        } else if (key instanceof Ed25519PublicKey) {
            matches = signature.getClass() == Signature.class;
        } else {
            throw new IllegalArgumentException("Signing with a " + key.getClass().getSimpleName()
                    + " key (signer index " + index + ") is not supported in a MultiKey authenticator");
        }
        if (!matches) {
            throw new IllegalArgumentException("Signature at signer index " + index + " is a "
                    + signature.getClass().getSimpleName() + " but the key at that index is a "
                    + key.getClass().getSimpleName());
        }
    }

    /**
     * Returns the exact BCS size, in bytes, of a MultiKey {@code AccountAuthenticator} (variant
     * byte included) over {@code publicKeys} / {@code threshold} carrying one signature for each
     * key at {@code signerIndices}. Used to reject an over-sized transaction before spending time
     * on (slow) SLH-DSA signing.
     */
    public static int serializedSize(List<PublicKey> publicKeys, int threshold, List<Integer> signerIndices) {
        int size = ulebSize(AUTHENTICATOR_VARIANT_MULTIKEY)
                + new MultiKeyPublicKey(publicKeys, threshold).toBytes().length
                + ulebSize(signerIndices.size());
        for (int index : signerIndices) {
            PublicKey key = publicKeys.get(index);
            if (key instanceof AnyPublicKey any) {
                key = any.getPublicKey();
            }
            int sigLength;
            if (key instanceof SlhDsaSha2128sPublicKey) {
                sigLength = SlhDsaSha2128sSignature.LENGTH;
            } else if (key instanceof MlDsa44PublicKey) {
                sigLength = MlDsa44Signature.LENGTH;
            } else {
                sigLength = Signature.LENGTH;
            }
            size += 1 /* AnySignature variant */ + ulebSize(sigLength) + sigLength;
        }
        int bitmapLength = (publicKeys.size() + 7) / 8;
        return size + ulebSize(bitmapLength) + bitmapLength;
    }

    private static int ulebSize(int value) {
        int size = 1;
        while ((value >>>= 7) != 0) {
            size++;
        }
        return size;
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
     * Builds the signatures bitmap (MSB-first, matching the TypeScript SDK) the way aptos-core's {@code BitVec::with_num_bits(num_keys)} does:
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
                AnyPublicKey anyPk = pk instanceof AnyPublicKey any ? any : new AnyPublicKey(pk);
                anyPk.serialize(serializer);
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
                AnyPublicKey anyPk = pk instanceof AnyPublicKey any ? any : new AnyPublicKey(pk);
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
