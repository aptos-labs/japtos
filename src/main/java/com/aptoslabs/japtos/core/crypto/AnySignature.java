package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.utils.HexUtils;

import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;

/**
 * Wrapper for any signature type, mirroring the TypeScript SDK's {@code AnySignature}.
 * BCS encoding is ULEB128 variant followed by the signature's own BCS encoding
 * ({@code serializeBytes} of the raw signature bytes).
 */
public class AnySignature implements Serializable {
    public static final int VARIANT_ED25519 = 0;
    public static final int VARIANT_SECP256K1 = 1;
    public static final int VARIANT_SECP256R1_WEBAUTHN = 2;
    public static final int VARIANT_KEYLESS = 3;
    public static final int VARIANT_SLH_DSA_SHA2_128S = 4;
    public static final int VARIANT_ML_DSA_44 = 5;

    private final Signature signature;
    private final int variant;

    public AnySignature(Signature signature) {
        if (signature == null) {
            throw new IllegalArgumentException("Signature cannot be null");
        }
        this.signature = signature;
        if (signature instanceof SlhDsaSha2128sSignature) {
            this.variant = VARIANT_SLH_DSA_SHA2_128S;
        } else if (signature instanceof MlDsa44Signature) {
            this.variant = VARIANT_ML_DSA_44;
        } else if (signature.getClass() == Signature.class) {
            this.variant = VARIANT_ED25519;
        } else {
            throw new IllegalArgumentException("Unsupported signature type: " + signature.getClass().getName());
        }
    }

    private AnySignature(Signature signature, int variant) {
        this.signature = signature;
        this.variant = variant;
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(variant);
        serializer.serializeBytes(signature.toBytes());
    }

    public static AnySignature deserialize(Deserializer deserializer) throws IOException {
        int variant = deserializer.deserializeUleb128AsU32();
        switch (variant) {
            case VARIANT_ED25519: {
                int length = deserializer.deserializeUleb128AsU32();
                if (length != Signature.LENGTH) {
                    throw new IOException("Invalid Ed25519 signature length: expected "
                            + Signature.LENGTH + ", got " + length);
                }
                return new AnySignature(
                        Signature.fromBytes(deserializer.deserializeFixedBytes(Signature.LENGTH)),
                        variant);
            }
            case VARIANT_SLH_DSA_SHA2_128S:
                return new AnySignature(SlhDsaSha2128sSignature.deserialize(deserializer), variant);
            case VARIANT_ML_DSA_44:
                return new AnySignature(MlDsa44Signature.deserialize(deserializer), variant);
            case VARIANT_SECP256K1:
                throw new IOException("AnySignature variant 1 (Secp256k1Ecdsa) is not supported by this SDK");
            case VARIANT_SECP256R1_WEBAUTHN:
                throw new IOException("AnySignature variant 2 (WebAuthn) is not supported by this SDK");
            case VARIANT_KEYLESS:
                throw new IOException("AnySignature variant 3 (Keyless) is not supported by this SDK");
            default:
                throw new IOException("Unknown variant index for AnySignature: " + variant
                        + ". Ensure the corresponding signature-scheme support is available.");
        }
    }

    public Signature getSignature() {
        return signature;
    }

    public int getVariant() {
        return variant;
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        AnySignature other = (AnySignature) obj;
        return variant == other.variant && Objects.equals(signature, other.signature);
    }

    @Override
    public int hashCode() {
        return Objects.hash(variant, signature);
    }

    @Override
    public String toString() {
        byte[] bytes = signature.toBytes();
        String preview = bytes.length <= 16
                ? "0x" + HexUtils.bytesToHex(bytes)
                : "0x" + HexUtils.bytesToHex(Arrays.copyOf(bytes, 8))
                        + "..."
                        + HexUtils.bytesToHex(Arrays.copyOfRange(bytes, bytes.length - 8, bytes.length));
        return "AnySignature{variant=" + variant + ", length=" + bytes.length + ", signature=" + preview + '}';
    }
}
