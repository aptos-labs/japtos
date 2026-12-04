package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;

import java.io.IOException;

/**
 * SLH-DSA-SHA2-128s signature (FIPS 205 / SPHINCS+ SHA2-128s), as added by AIP-137.
 * Signatures are fixed at 7,856 bytes.
 *
 * <p>Wire format matches the TypeScript SDK ({@code SlhDsaSha2128sSignature}) and
 * aptos-core: BCS {@code serializeBytes} (ULEB128 length prefix followed by the raw
 * signature bytes), carried inside {@link AnySignature} at variant
 * {@link AnySignature#VARIANT_SLH_DSA_SHA2_128S}.</p>
 */
public class SlhDsaSha2128sSignature extends Signature implements Serializable {
    public static final int LENGTH = 7856;
    public static final String AIP80_PREFIX = "slh-dsa-sha2-128s-sig-";

    private SlhDsaSha2128sSignature(byte[] signature) {
        super(signature, LENGTH);
    }

    public static SlhDsaSha2128sSignature fromBytes(byte[] signature) {
        return new SlhDsaSha2128sSignature(signature);
    }

    /**
     * Parses a signature from raw hex (with optional {@code 0x}) or AIP-80 format
     * ({@code slh-dsa-sha2-128s-sig-0x<hex>}).
     */
    public static SlhDsaSha2128sSignature fromHex(String hex) {
        return fromHex(hex, false);
    }

    /**
     * Parses a signature from a hex or AIP-80 string.
     *
     * @param hex    the signature string
     * @param strict if {@code true}, requires the AIP-80 prefix ({@code slh-dsa-sha2-128s-sig-0x...})
     */
    public static SlhDsaSha2128sSignature fromHex(String hex, boolean strict) {
        return fromBytes(SlhDsaAip80.parse(hex, AIP80_PREFIX, strict, "Signature", "signature"));
    }

    /** AIP-80 form: {@code slh-dsa-sha2-128s-sig-0x<15712 hex chars>}. */
    public String toAIP80String() {
        return SlhDsaAip80.format(AIP80_PREFIX, toBytes());
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeBytes(toBytes());
    }

    public static SlhDsaSha2128sSignature deserialize(Deserializer deserializer) throws IOException {
        int length = deserializer.deserializeUleb128AsU32();
        if (length != LENGTH) {
            throw new IOException("Invalid SLH-DSA-SHA2-128s signature length: expected "
                    + LENGTH + ", got " + length);
        }
        return fromBytes(deserializer.deserializeFixedBytes(LENGTH));
    }
}
