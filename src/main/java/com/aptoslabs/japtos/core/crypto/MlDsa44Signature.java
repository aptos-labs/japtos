package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;

import java.io.IOException;

/**
 * ML-DSA-44 signature (FIPS 204 pure ML-DSA with empty context).
 * Signatures are fixed at 2,420 bytes.
 *
 * <p>Wire format matches aptos-core: BCS {@code serializeBytes} (ULEB128 length prefix
 * {@code 0xf4 0x12} followed by the 2,420 raw signature bytes), carried inside
 * {@link AnySignature} at variant {@link AnySignature#VARIANT_ML_DSA_44} (5).</p>
 */
public class MlDsa44Signature extends Signature implements Serializable {
    public static final int LENGTH = 2420;
    public static final String AIP80_PREFIX = "ml-dsa-44-sig-";

    private MlDsa44Signature(byte[] signature) {
        super(signature, LENGTH);
    }

    public static MlDsa44Signature fromBytes(byte[] signature) {
        return new MlDsa44Signature(signature);
    }

    /**
     * Parses a signature from raw hex (with optional {@code 0x}) or AIP-80 format
     * ({@code ml-dsa-44-sig-0x<hex>}).
     */
    public static MlDsa44Signature fromHex(String hex) {
        return fromHex(hex, false);
    }

    /**
     * Parses a signature from a hex or AIP-80 string.
     *
     * @param hex    the signature string
     * @param strict if {@code true}, requires the AIP-80 prefix ({@code ml-dsa-44-sig-0x...})
     */
    public static MlDsa44Signature fromHex(String hex, boolean strict) {
        return fromBytes(Aip80.parse(hex, AIP80_PREFIX, strict, "Signature", "signature"));
    }

    /**
     * Returns the 2,420 all-zero dummy signature used for transaction simulation.
     *
     * <p>Matches aptos-core's ML-DSA-44 simulation dummy signature: passes BCS serialization
     * and length validation, and is rejected by cryptographic verification.</p>
     */
    public static MlDsa44Signature getSimulationSignature() {
        return fromBytes(new byte[LENGTH]);
    }

    /** AIP-80 form: {@code ml-dsa-44-sig-0x<4840 hex chars>}. */
    public String toAIP80String() {
        return Aip80.format(AIP80_PREFIX, toBytes());
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeBytes(toBytes());
    }

    public static MlDsa44Signature deserialize(Deserializer deserializer) throws IOException {
        int length = deserializer.deserializeUleb128AsU32();
        if (length != LENGTH) {
            throw new IOException("Invalid ML-DSA-44 signature length: expected "
                    + LENGTH + ", got " + length);
        }
        return fromBytes(deserializer.deserializeFixedBytes(LENGTH));
    }
}
