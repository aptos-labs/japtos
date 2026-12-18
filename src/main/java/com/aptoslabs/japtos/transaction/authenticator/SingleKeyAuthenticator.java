package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.AnySignature;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;

import java.io.IOException;
import java.util.Objects;

/**
 * AccountAuthenticator for the SingleKey scheme (variant 2), as used by
 * SLH-DSA-SHA2-128s and other {@link AnyPublicKey}/{@link AnySignature}
 * schemes. BCS encoding is {@code ULEB128(2) || AnyPublicKey || AnySignature}.
 *
 * <p>On the wire this authenticator is wrapped in TransactionAuthenticator
 * SingleSender (variant 4); see {@link com.aptoslabs.japtos.transaction.SignedTransaction}.</p>
 */
public class SingleKeyAuthenticator implements AccountAuthenticator {
    public static final int VARIANT_SINGLE_KEY = 2;

    private final AnyPublicKey anyPublicKey;
    private final AnySignature anySignature;

    public SingleKeyAuthenticator(PublicKey publicKey, Signature signature) {
        this.anyPublicKey = publicKey instanceof AnyPublicKey
                ? (AnyPublicKey) publicKey
                : new AnyPublicKey(publicKey);
        this.anySignature = new AnySignature(signature);
        if (!variantsMatch(this.anyPublicKey.getVariant(), this.anySignature.getVariant())) {
            throw new IllegalArgumentException(
                    "Public key variant (" + this.anyPublicKey.getVariant()
                            + ") does not match signature variant (" + this.anySignature.getVariant() + ")");
        }
    }

    private static boolean variantsMatch(int publicKeyVariant, int signatureVariant) {
        return switch (publicKeyVariant) {
            case AnyPublicKey.VARIANT_ED25519 ->
                    signatureVariant == AnySignature.VARIANT_ED25519;
            case AnyPublicKey.VARIANT_SECP256K1 ->
                    signatureVariant == AnySignature.VARIANT_SECP256K1;
            case AnyPublicKey.VARIANT_SECP256R1 ->
                    signatureVariant == AnySignature.VARIANT_SECP256R1_WEBAUTHN;
            case AnyPublicKey.VARIANT_KEYLESS, AnyPublicKey.VARIANT_FEDERATED_KEYLESS ->
                    signatureVariant == AnySignature.VARIANT_KEYLESS;
            case AnyPublicKey.VARIANT_SLH_DSA_SHA2_128S ->
                    signatureVariant == AnySignature.VARIANT_SLH_DSA_SHA2_128S;
            case AnyPublicKey.VARIANT_ML_DSA_44 ->
                    signatureVariant == AnySignature.VARIANT_ML_DSA_44;
            default -> false;
        };
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(VARIANT_SINGLE_KEY);
        anyPublicKey.serialize(serializer);
        anySignature.serialize(serializer);
    }

    public static SingleKeyAuthenticator deserialize(Deserializer deserializer) throws IOException {
        int variant = deserializer.deserializeUleb128AsU32();
        if (variant != VARIANT_SINGLE_KEY) {
            throw new IOException("Expected SingleKey authenticator variant "
                    + VARIANT_SINGLE_KEY + ", got " + variant);
        }
        AnyPublicKey publicKey = AnyPublicKey.deserialize(deserializer);
        AnySignature signature = AnySignature.deserialize(deserializer);
        try {
            return new SingleKeyAuthenticator(publicKey, signature.getSignature());
        } catch (IllegalArgumentException e) {
            throw new IOException(e.getMessage(), e);
        }
    }

    @Override
    public byte[] getAuthenticationKey() {
        // SingleKey authentication key: SHA3-256(BCS(AnyPublicKey) || 0x02)
        return AuthenticationKey
                .fromSchemeAndBytes((byte) VARIANT_SINGLE_KEY, anyPublicKey.bcsToBytes())
                .toBytes();
    }

    @Override
    public byte[] getPublicKey() {
        return anyPublicKey.toBytes();
    }

    @Override
    public byte[] getSignature() {
        return anySignature.getSignature().toBytes();
    }

    public PublicKey getPublicKeyObject() {
        return anyPublicKey.getPublicKey();
    }

    public Signature getSignatureObject() {
        return anySignature.getSignature();
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        SingleKeyAuthenticator other = (SingleKeyAuthenticator) obj;
        return Objects.equals(anyPublicKey, other.anyPublicKey)
                && Objects.equals(anySignature, other.anySignature);
    }

    @Override
    public int hashCode() {
        return Objects.hash(anyPublicKey, anySignature);
    }

    @Override
    public String toString() {
        return "SingleKeyAuthenticator{"
                + "publicKey=" + anyPublicKey
                + ", signature=" + anySignature
                + '}';
    }
}
