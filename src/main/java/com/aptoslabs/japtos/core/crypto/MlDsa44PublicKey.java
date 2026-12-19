package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.utils.HexUtils;
import com.aptoslabs.japtos.utils.Logger;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.io.IOException;
import java.util.Arrays;

/**
 * ML-DSA-44 public key (1,312 bytes: raw FIPS 204 {@code pkEncode(ρ, t1)}).
 *
 * <p>Matches aptos-core: BCS serialization is {@code serializeBytes} (ULEB128 length prefix
 * {@code 0xa0 0x0a} followed by 1,312 bytes), the {@link AnyPublicKey} variant is
 * {@link AnyPublicKey#VARIANT_ML_DSA_44} (6), and the account authentication key is the
 * SingleKey derivation {@code SHA3-256(BCS(AnyPublicKey) || 0x02)}.</p>
 *
 * <p>Verification uses BouncyCastle's FIPS 204 pure ML-DSA implementation
 * ({@code MLDSAParameters.ml_dsa_44}, empty context) and accepts both hedged and
 * deterministic signatures.</p>
 */
public class MlDsa44PublicKey implements PublicKey, Serializable {
    public static final int LENGTH = 1312;
    public static final String AIP80_PREFIX = "ml-dsa-44-pub-";
    /** Signing-scheme byte for SingleKey authentication keys. */
    static final byte SINGLE_KEY_SCHEME = 2;

    private final byte[] key;

    private MlDsa44PublicKey(byte[] key) {
        if (key == null || key.length != LENGTH) {
            int received = key == null ? 0 : key.length;
            throw new IllegalArgumentException(
                    "PublicKey length should be " + LENGTH + ", received " + received);
        }
        this.key = Arrays.copyOf(key, key.length);
    }

    public static MlDsa44PublicKey fromBytes(byte[] key) {
        return new MlDsa44PublicKey(key);
    }

    /**
     * Parses a public key from raw hex (with optional {@code 0x}) or AIP-80 format
     * ({@code ml-dsa-44-pub-0x<hex>}).
     */
    public static MlDsa44PublicKey fromHex(String hex) {
        return fromHex(hex, false);
    }

    /**
     * Parses a public key from a hex or AIP-80 string.
     *
     * @param hex    the public key string
     * @param strict if {@code true}, requires the AIP-80 prefix ({@code ml-dsa-44-pub-0x...})
     */
    public static MlDsa44PublicKey fromHex(String hex, boolean strict) {
        return fromBytes(Aip80.parse(hex, AIP80_PREFIX, strict, "PublicKey", "public key"));
    }

    /** AIP-80 form, e.g. {@code ml-dsa-44-pub-0x<2624 hex chars>}. */
    public String toAIP80String() {
        return Aip80.format(AIP80_PREFIX, key);
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeBytes(key);
    }

    public static MlDsa44PublicKey deserialize(Deserializer deserializer) throws IOException {
        int length = deserializer.deserializeUleb128AsU32();
        if (length != LENGTH) {
            throw new IOException("Invalid ML-DSA-44 public key length: expected "
                    + LENGTH + ", got " + length);
        }
        return fromBytes(deserializer.deserializeFixedBytes(LENGTH));
    }

    @Override
    public byte[] toBytes() {
        return Arrays.copyOf(key, key.length);
    }

    @Override
    public String toHexString() {
        return HexUtils.bytesToHex(key);
    }

    @Override
    public String toString() {
        return "0x" + toHexString();
    }

    @Override
    public AuthenticationKey authKey() {
        // SingleKey: SHA3-256(BCS(AnyPublicKey(this)) || 0x02)
        return AuthenticationKey.fromSchemeAndBytes(SINGLE_KEY_SCHEME, new AnyPublicKey(this).bcsToBytes());
    }

    @Override
    public AccountAddress accountAddress() {
        return authKey().accountAddress();
    }

    @Override
    public boolean verifySignature(byte[] message, Signature signature) {
        if (message == null || !(signature instanceof MlDsa44Signature)) {
            return false;
        }
        try {
            MLDSAPublicKeyParameters params =
                    new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44, key);
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, params);
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature.toBytes());
        } catch (Exception e) {
            Logger.warn("ML-DSA-44 signature verification failed", e);
            return false;
        }
    }

    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        return Arrays.equals(key, ((MlDsa44PublicKey) obj).key);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(key);
    }
}
