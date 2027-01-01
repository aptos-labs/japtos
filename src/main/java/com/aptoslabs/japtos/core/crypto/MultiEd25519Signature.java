package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.utils.HexUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Represents a multi-signature for Ed25519 keys.
 *
 * <p>This class implements a multi-signature scheme that combines multiple Ed25519
 * signatures with a bitmap indicating which public keys participated in the signing.
 * The bitmap is a 4-byte array where each bit represents whether a corresponding
 * public key signed the message.</p>
 *
 * <p>The multi-signature format follows the Aptos specification:
 * <ul>
 *   <li>The signatures (each 64 bytes), ordered by signer index</li>
 *   <li>4-byte bitmap indicating which keys signed, one set bit per signature</li>
 * </ul></p>
 *
 * <p>Example usage:</p>
 * <pre>{@code
 * List<Signature> signatures = Arrays.asList(sig1, sig2, sig3);
 * List<Integer> signerIndices = Arrays.asList(0, 2, 5);
 * byte[] bitmap = MultiEd25519Signature.createBitmap(signerIndices);
 * MultiEd25519Signature multiSig = new MultiEd25519Signature(signatures, bitmap);
 * }</pre>
 *
 * @author rrigoni (rrigoni@gmail.com)
 * @see <a href="https://github.com/rrigoni">GitHub Profile</a>
 * @see Signature
 * @see Serializable
 * @since 1.0.0
 */
public class MultiEd25519Signature extends Signature implements Serializable {

    /**
     * The length of the bitmap in bytes.
     */
    public static final int BITMAP_LEN = 4;

    private final List<Signature> signatures;
    private final byte[] bitmap;

    /**
     * Constructs a new MultiEd25519Signature with the specified signatures and bitmap.
     *
     * <p>The bitmap must be exactly 4 bytes long and indicate which public keys
     * participated in the signing process. It must have one bit set for each signature.</p>
     *
     * @param signatures the individual signatures, ordered by ascending signer index
     * @param bitmap     the 4-byte bitmap indicating which keys signed
     * @throws IllegalArgumentException if there are no signatures, the bitmap length is incorrect, or the
     *                                  bitmap does not have exactly one bit per signature
     */
    public MultiEd25519Signature(List<Signature> signatures, byte[] bitmap) {
        super(Signature.fromBytes(new byte[LENGTH]).toBytes()); // Dummy signature for base class, actual signature is in 'signatures'
        if (bitmap.length != BITMAP_LEN) {
            throw new IllegalArgumentException("Bitmap must be exactly " + BITMAP_LEN + " bytes");
        }
        if (signatures.isEmpty()) {
            throw new IllegalArgumentException("At least one signature is required");
        }
        for (Signature signature : signatures) {
            if (signature instanceof MultiEd25519Signature || signature.toBytes().length != LENGTH) {
                throw new IllegalArgumentException("Each signature must be a " + LENGTH + "-byte Ed25519 signature");
            }
        }
        int bits = 0;
        for (byte b : bitmap) {
            bits += Integer.bitCount(b & 0xFF);
        }
        if (bits != signatures.size()) {
            throw new IllegalArgumentException(
                    "Bitmap has " + bits + " bits set but there are " + signatures.size() + " signatures");
        }
        this.signatures = List.copyOf(signatures);
        this.bitmap = bitmap.clone();
    }

    /**
     * Constructs a multi-signature from the signatures and the key indices that made them.
     *
     * @param signatures    the individual signatures
     * @param signerIndices the index of the signing key for each signature, strictly ascending (0-31)
     * @return the multi-signature
     * @throws IllegalArgumentException if the lists do not match or the indices are invalid
     */
    public static MultiEd25519Signature fromIndices(List<Signature> signatures, List<Integer> signerIndices) {
        for (int i = 1; i < signerIndices.size(); i++) {
            if (signerIndices.get(i) <= signerIndices.get(i - 1)) {
                throw new IllegalArgumentException("Signer indices must be unique and ascending: " + signerIndices);
            }
        }
        return new MultiEd25519Signature(signatures, createBitmap(signerIndices));
    }

    /**
     * Creates a bitmap from a list of bit positions.
     *
     * <p>This method creates a 4-byte bitmap where each bit position in the
     * input list is set to 1. The bitmap uses MSB-first (Most Significant Bit first)
     * ordering within each byte.</p>
     *
     * <p>For example, if the input is [0, 2, 5], the bitmap will have bits 0, 2, and 5
     * set to 1, with the result being a 4-byte array where the appropriate bits are set.</p>
     *
     * @param bits the list of bit positions to set (0-31)
     * @return a 4-byte bitmap with the specified bits set
     * @throws IllegalArgumentException if any bit position is out of range or repeated
     */
    public static byte[] createBitmap(List<Integer> bits) {
        byte[] bitmap = new byte[BITMAP_LEN];
        for (int bit : bits) {
            if (bit < 0 || bit >= 32) {
                throw new IllegalArgumentException("Bit position must be between 0 and 31.");
            }
            int byteOffset = bit / 8;
            int bitOffsetInByte = 7 - (bit % 8); // MSB first
            if ((bitmap[byteOffset] & (1 << bitOffsetInByte)) != 0) {
                throw new IllegalArgumentException("Duplicate bit position " + bit);
            }
            bitmap[byteOffset] |= (byte) (1 << bitOffsetInByte);
        }
        return bitmap;
    }

    /**
     * Serializes the multi-signature to BCS format.
     *
     * <p>The format is the chain's: the {@link #toBytes()} bytes, prefixed with their length as ULEB128.</p>
     *
     * @param serializer the serializer to write to
     * @throws IOException if serialization fails
     * @see Serializer
     */
    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeBytes(toBytes());
    }

    /**
     * Gets the list of individual signatures.
     *
     * @return the list of signatures
     * @see Signature
     */
    public List<Signature> getSignatures() {
        return signatures;
    }

    /**
     * Gets the bitmap indicating which keys signed.
     *
     * <p>The bitmap is a 4-byte array where each bit represents whether a
     * corresponding public key participated in the signing.</p>
     *
     * @return the 4-byte bitmap
     */
    public byte[] getBitmap() {
        return bitmap.clone();
    }

    /**
     * Gets the indices of the public keys that signed, decoded from the bitmap.
     *
     * @return the signer indices in ascending order, one per signature
     */
    public List<Integer> getSignerIndices() {
        List<Integer> indices = new ArrayList<>();
        for (int bit = 0; bit < BITMAP_LEN * 8; bit++) {
            if ((bitmap[bit / 8] & (1 << (7 - bit % 8))) != 0) {
                indices.add(bit);
            }
        }
        return indices;
    }

    /**
     * Gets the number of signatures in this multi-signature.
     *
     * @return the number of signatures
     */
    public int getSignatureCount() {
        return signatures.size();
    }

    /**
     * Gets a specific signature by index.
     *
     * @param index the index of the signature to retrieve
     * @return the signature at the specified index
     * @throws IndexOutOfBoundsException if the index is out of range
     */
    public Signature getSignature(int index) {
        return signatures.get(index);
    }

    /**
     * Returns the raw multi-signature bytes, {@code signature_1 || ... || signature_n || bitmap}.
     *
     * <p>{@link #serialize(Serializer)} writes the same bytes with a length prefix.</p>
     *
     * @return the {@code 64 * n + 4} signature bytes
     */
    @Override
    public byte[] toBytes() {
        byte[] bytes = new byte[signatures.size() * LENGTH + BITMAP_LEN];
        int offset = 0;
        for (Signature signature : signatures) {
            System.arraycopy(signature.toBytes(), 0, bytes, offset, LENGTH);
            offset += LENGTH;
        }
        System.arraycopy(bitmap, 0, bytes, offset, BITMAP_LEN);
        return bytes;
    }

    @Override
    public String toHexString() {
        return HexUtils.bytesToHex(toBytes());
    }

    @Override
    public boolean equals(Object obj) {
        return obj instanceof MultiEd25519Signature other && Arrays.equals(toBytes(), other.toBytes());
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(toBytes());
    }

    /**
     * Returns a string representation of this multi-signature.
     *
     * <p>The string includes the number of signatures and a hex representation
     * of the bitmap.</p>
     *
     * @return a string representation of this multi-signature
     */
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append("MultiEd25519Signature{");
        sb.append("signatures=").append(signatures.size());
        sb.append(", bitmap=");
        for (byte b : bitmap) {
            sb.append(String.format("%02x", b));
        }
        sb.append("}");
        return sb.toString();
    }
}
