package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;

import java.io.IOException;
import java.util.Arrays;

/**
 * Wrapper for any public key type supported by Aptos.
 * This allows SingleKey and MultiKey accounts to contain mixed key types (Ed25519, Keyless, SLH-DSA-SHA2-128s, ML-DSA-44, etc.).
 * Matches TypeScript SDK's AnyPublicKey implementation.
 */
public class AnyPublicKey implements PublicKey, Serializable {
    
    /**
     * Public key variant identifiers matching TypeScript AnyPublicKeyVariant enum
     */
    public static final int VARIANT_ED25519 = 0;
    public static final int VARIANT_SECP256K1 = 1;
    public static final int VARIANT_SECP256R1 = 2;
    public static final int VARIANT_KEYLESS = 3;
    public static final int VARIANT_FEDERATED_KEYLESS = 4;
    public static final int VARIANT_SLH_DSA_SHA2_128S = 5;
    public static final int VARIANT_ML_DSA_44 = 6;
    
    private static final byte SINGLE_KEY_SCHEME = 2;

    private final PublicKey publicKey;
    private final int variant;
    
    /**
     * Creates an AnyPublicKey wrapping the provided public key.
     * Automatically determines the variant based on the key type.
     *
     * @param publicKey the public key to wrap
     * @throws IllegalArgumentException if the key type is unsupported
     */
    public AnyPublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            throw new IllegalArgumentException("Public key cannot be null");
        }
        this.publicKey = publicKey;
        
        if (publicKey instanceof Ed25519PublicKey) {
            this.variant = VARIANT_ED25519;
        } else if (publicKey instanceof KeylessPublicKey) {
            this.variant = VARIANT_KEYLESS;
        } else if (publicKey instanceof SlhDsaSha2128sPublicKey) {
            this.variant = VARIANT_SLH_DSA_SHA2_128S;
        } else if (publicKey instanceof MlDsa44PublicKey) {
            this.variant = VARIANT_ML_DSA_44;
        } else {
            throw new IllegalArgumentException("Unsupported public key type: " + publicKey.getClass().getName());
        }
    }
    
    /**
     * Deserializes an AnyPublicKey from a deserializer.
     *
     * @param deserializer the deserializer to read from
     * @return the deserialized AnyPublicKey
     * @throws IOException if deserialization fails
     */
    public static AnyPublicKey deserialize(Deserializer deserializer)
            throws IOException {
        int variant = deserializer.deserializeUleb128AsU32();
        
        PublicKey publicKey;
        switch (variant) {
            case VARIANT_ED25519:
                publicKey = Ed25519PublicKey.deserialize(deserializer);
                break;
            case VARIANT_KEYLESS:
                publicKey = KeylessPublicKey.deserialize(deserializer);
                break;
            case VARIANT_SLH_DSA_SHA2_128S:
                publicKey = SlhDsaSha2128sPublicKey.deserialize(deserializer);
                break;
            case VARIANT_ML_DSA_44:
                publicKey = MlDsa44PublicKey.deserialize(deserializer);
                break;
            case VARIANT_SECP256K1:
                throw new IOException("AnyPublicKey variant 1 (Secp256k1Ecdsa) is not supported by this SDK");
            case VARIANT_SECP256R1:
                throw new IOException("AnyPublicKey variant 2 (Secp256r1Ecdsa) is not supported by this SDK");
            case VARIANT_FEDERATED_KEYLESS:
                throw new IOException("AnyPublicKey variant 4 (FederatedKeyless) is not supported by this SDK");
            default:
                throw new IOException("Unknown variant index for AnyPublicKey: " + variant
                        + ". Ensure the corresponding signature-scheme support is available.");
        }
        
        return new AnyPublicKey(publicKey);
    }
    
    /**
     * Serializes this AnyPublicKey.
     *
     * @param serializer the serializer to write to
     * @throws IOException if serialization fails
     */
    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(variant);
        
        if (publicKey instanceof Ed25519PublicKey) {
            ((Ed25519PublicKey) publicKey).serialize(serializer);
        } else if (publicKey instanceof KeylessPublicKey) {
            ((KeylessPublicKey) publicKey).serialize(serializer);
        } else if (publicKey instanceof SlhDsaSha2128sPublicKey) {
            ((SlhDsaSha2128sPublicKey) publicKey).serialize(serializer);
        } else if (publicKey instanceof MlDsa44PublicKey) {
            ((MlDsa44PublicKey) publicKey).serialize(serializer);
        } else {
            throw new IOException("Cannot serialize unsupported public key type");
        }
    }
    
    @Override
    public byte[] toBytes() {
        return publicKey.toBytes();
    }
    
    @Override
    public String toHexString() {
        return publicKey.toHexString();
    }
    
    @Override
    public String toString() {
        return publicKey.toString();
    }
    
    /**
     * Returns the SingleKey authentication key, {@code sha3_256(BCS(AnyPublicKey) || 0x02)}.
     *
     * <p>For an Ed25519 key this differs from {@link Ed25519PublicKey#authKey()}, which is the legacy
     * Ed25519 scheme; use {@code getPublicKey().authKey()} for that.</p>
     */
    @Override
    public AuthenticationKey authKey() {
        return AuthenticationKey.fromSchemeAndBytes(SINGLE_KEY_SCHEME, bcsToBytes());
    }
    
    @Override
    public AccountAddress accountAddress() {
        return authKey().accountAddress();
    }
    
    public PublicKey getPublicKey() {
        return publicKey;
    }
    
    public int getVariant() {
        return variant;
    }
    
    @Override
    public boolean verifySignature(byte[] message, Signature signature) {
        // Delegate to the wrapped public key
        return publicKey.verifySignature(message, signature);
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        AnyPublicKey other = (AnyPublicKey) obj;
        return variant == other.variant && Arrays.equals(toBytes(), other.toBytes());
    }

    @Override
    public int hashCode() {
        return 31 * variant + Arrays.hashCode(toBytes());
    }
}

