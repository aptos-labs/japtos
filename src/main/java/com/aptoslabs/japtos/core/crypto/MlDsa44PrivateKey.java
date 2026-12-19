package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.utils.Bip44Utils;
import com.aptoslabs.japtos.utils.HexUtils;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

import javax.security.auth.Destroyable;
import java.io.IOException;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * ML-DSA-44 private key (FIPS 204 pure ML-DSA, empty context).
 *
 * <p>The serialized private-key material is the 32-byte FIPS 204 key-generation seed ({@code ξ}),
 * matching aptos-core and all other Aptos SDKs. BouncyCastle's FIPS 204 implementation expands
 * the seed via {@code ML-DSA.KeyGen_internal(ξ)} to derive the expanded signing key and
 * 1,312-byte public key; the expanded 2,560-byte secret key is never serialized.</p>
 *
 * <p>Public signing ({@link #sign(byte[])}) uses FIPS 204 hedged (randomized) mode via
 * {@link ParametersWithRandom} with a CSPRNG, matching aptos-core and FIPS 204 &sect;3.4.
 * Verification accepts both hedged and deterministic signatures.</p>
 *
 * <p>AIP-80 string form: {@code ml-dsa-44-priv-0x<hex>}.</p>
 *
 * <p>Secret hygiene: call {@link #destroy()} when the key is no longer needed to zero
 * the stored seed material (including BouncyCastle's internal copy). Strings returned by
 * {@link #toHexString()} / {@link #toAIP80String()} are immutable and cannot be wiped,
 * so prefer {@link #toBytes()} and clear the returned array after use.</p>
 */
public class MlDsa44PrivateKey implements Serializable, Destroyable {
    public static final int LENGTH = 32;
    /**
     * The ML-DSA-44 key seed to use for BIP-32/SLIP-0010 hardened HD derivation.
     */
    public static final String SLIP_0010_SEED = Bip44Utils.ML_DSA_44_SEED;
    public static final String AIP80_PREFIX = "ml-dsa-44-priv-";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final byte[] seed;
    private final MLDSAPrivateKeyParameters bcPrivateKey;
    private final MlDsa44PublicKey publicKey;
    private volatile boolean destroyed;

    private MlDsa44PrivateKey(byte[] seed) {
        if (seed == null || seed.length != LENGTH) {
            throw new IllegalArgumentException("PrivateKey length should be " + LENGTH);
        }
        this.seed = Arrays.copyOf(seed, seed.length);
        // Pass an independent copy to BouncyCastle and wipe it immediately after construction.
        byte[] bcSeed = Arrays.copyOf(seed, seed.length);
        try {
            this.bcPrivateKey = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, bcSeed);
        } finally {
            Arrays.fill(bcSeed, (byte) 0);
        }
        this.publicKey = MlDsa44PublicKey.fromBytes(this.bcPrivateKey.getPublicKey());
    }

    public static MlDsa44PrivateKey fromBytes(byte[] key) {
        return new MlDsa44PrivateKey(key);
    }

    /**
     * Parses a private key from raw hex (with optional {@code 0x}) or AIP-80 format
     * ({@code ml-dsa-44-priv-0x<hex>}).
     */
    public static MlDsa44PrivateKey fromHex(String hex) {
        return fromHex(hex, false);
    }

    /**
     * Parses a private key from a hex or AIP-80 string.
     *
     * @param hex    the private key string
     * @param strict if {@code true}, requires the AIP-80 prefix ({@code ml-dsa-44-priv-0x...})
     */
    public static MlDsa44PrivateKey fromHex(String hex, boolean strict) {
        byte[] bytes = Aip80.parse(hex, AIP80_PREFIX, strict, "PrivateKey", "private key");
        try {
            return fromBytes(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static MlDsa44PrivateKey generate() {
        byte[] seedBytes = new byte[LENGTH];
        try {
            SECURE_RANDOM.nextBytes(seedBytes);
            return fromBytes(seedBytes);
        } finally {
            Arrays.fill(seedBytes, (byte) 0);
        }
    }

    /**
     * Hardened-only HD derivation from a BIP-39 English mnemonic using an Aptos BIP44 path
     * ({@code m/44'/637'/a'/c'/i'}, with every segment hardened).
     *
     * <p>Validates the normalized mnemonic against the BIP-39 English wordlist and checksum.</p>
     *
     * @param path     the hardened BIP44 derivation path
     * @param mnemonic the BIP-39 English mnemonic seed phrase
     * @return the derived ML-DSA-44 private key
     * @throws IllegalArgumentException if the path is invalid or the mnemonic is not a valid BIP-39 English phrase
     */
    public static MlDsa44PrivateKey fromDerivationPath(String path, String mnemonic) {
        if (!Bip44Utils.isValidHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path " + path);
        }
        byte[] derivedSeed = Bip44Utils.deriveMlDsa44PrivateKey(path, mnemonic);
        try {
            return fromBytes(derivedSeed);
        } finally {
            Arrays.fill(derivedSeed, (byte) 0);
        }
    }

    /** Seed-based derivation entry point mirroring the TypeScript SDK's {@code fromDerivationPathInner}. */
    public static MlDsa44PrivateKey fromDerivationPathInner(String path, byte[] seed) {
        byte[] derivedSeed = Bip44Utils.deriveMlDsa44PrivateKeyFromSeed(path, seed);
        try {
            return fromBytes(derivedSeed);
        } finally {
            Arrays.fill(derivedSeed, (byte) 0);
        }
    }

    /**
     * Signs {@code message} using FIPS 204 hedged (randomized) pure ML-DSA-44 with empty context.
     */
    public MlDsa44Signature sign(byte[] message) {
        return signInternal(message, SECURE_RANDOM);
    }

    /**
     * Deterministic FIPS 204 pure ML-DSA-44 signing ({@code rnd = 0^32}, empty context).
     * Package-private for verifying aptos-core's deterministic test vectors byte-for-byte;
     * public signing always uses hedged mode via {@link #sign(byte[])}.
     */
    MlDsa44Signature signDeterministic(byte[] message) {
        return signInternal(message, null);
    }

    private MlDsa44Signature signInternal(byte[] message, SecureRandom random) {
        if (message == null) {
            throw new IllegalArgumentException("Message to sign cannot be null");
        }
        MLDSASigner signer = new MLDSASigner();
        try {
            // MLDSASigner.init(true, privKey) is deterministic; wrapping in ParametersWithRandom
            // enables FIPS 204 hedged signing (32 random bytes per signature). init() stores clones
            // of k, s1, s2, and t0 in the signer's private fields; they are wiped in finally.
            synchronized (seed) {
                checkNotDestroyed();
                CipherParameters params = random != null
                        ? new ParametersWithRandom(bcPrivateKey, random)
                        : bcPrivateKey;
                signer.init(true, params);
            }
            signer.update(message, 0, message.length);
            return MlDsa44Signature.fromBytes(signer.generateSignature());
        } catch (CryptoException e) {
            throw new IllegalStateException("ML-DSA-44 signature generation failed", e);
        } finally {
            wipeSignerSecrets(signer);
        }
    }

    /**
     * Private {@code byte[]} fields of BouncyCastle's {@link MLDSASigner} holding secret-key
     * copies. BouncyCastle offers no API to clear them, so they are reached reflectively; if that
     * is not possible (e.g. a future BouncyCastle renames them), this is empty and the copies are
     * left to the garbage collector.
     */
    private static final Field[] SIGNER_SECRET_FIELDS =
            lookupSecretFields(MLDSASigner.class, "k", "s1", "s2", "t0");

    /**
     * Looks up the private {@code byte[]} fields of {@code owner} and makes them accessible;
     * returns an empty array if any is missing, not a {@code byte[]}, or cannot be made accessible.
     * Package-private so the fallback is testable.
     */
    static Field[] lookupSecretFields(Class<?> owner, String... fieldNames) {
        if (fieldNames == null || fieldNames.length == 0) {
            return new Field[0];
        }
        try {
            Field[] fields = new Field[fieldNames.length];
            for (int i = 0; i < fieldNames.length; i++) {
                Field field = owner.getDeclaredField(fieldNames[i]);
                if (field.getType() != byte[].class) {
                    return new Field[0];
                }
                field.setAccessible(true);
                fields[i] = field;
            }
            return fields;
        } catch (ReflectiveOperationException | RuntimeException e) {
            return new Field[0];
        }
    }

    /** Zeroes the secret-key copies held by {@code signer}; returns whether all were wiped. */
    static boolean wipeSignerSecrets(MLDSASigner signer) {
        return wipeSecretFields(SIGNER_SECRET_FIELDS, signer);
    }

    /**
     * Zeroes the {@code byte[]} values of {@code fields} in {@code target}; returns whether all
     * were wiped ({@code false} if {@code fields} is empty or any field could not be read).
     */
    static boolean wipeSecretFields(Field[] fields, Object target) {
        if (fields.length == 0) {
            return false;
        }
        boolean wiped = true;
        for (Field field : fields) {
            try {
                byte[] value = (byte[]) field.get(target);
                if (value != null) {
                    Arrays.fill(value, (byte) 0);
                }
            } catch (IllegalAccessException | RuntimeException e) {
                wiped = false;
            }
        }
        return wiped;
    }

    /** Returns the signer's secret-key copies (test hook for verifying they are wiped). */
    static byte[][] signerSecretsForTesting(MLDSASigner signer) throws IllegalAccessException {
        byte[][] values = new byte[SIGNER_SECRET_FIELDS.length][];
        for (int i = 0; i < values.length; i++) {
            values[i] = (byte[]) SIGNER_SECRET_FIELDS[i].get(signer);
        }
        return values;
    }

    /** Package-private access to the BouncyCastle key for tests. */
    MLDSAPrivateKeyParameters bcPrivateKeyForTesting() {
        return bcPrivateKey;
    }

    public MlDsa44PublicKey publicKey() {
        return publicKey;
    }

    /** Returns a copy of the 32-byte seed material; callers should zero it after use. */
    public byte[] toBytes() {
        synchronized (seed) {
            checkNotDestroyed();
            return Arrays.copyOf(seed, seed.length);
        }
    }

    /** Raw lowercase hex of the 32-byte seed material, without {@code 0x}. */
    public String toHexString() {
        synchronized (seed) {
            checkNotDestroyed();
            return HexUtils.bytesToHex(seed);
        }
    }

    @Override
    public String toString() {
        return "MlDsa44PrivateKey{<redacted>}";
    }

    /** AIP-80 form, e.g. {@code ml-dsa-44-priv-0x<64 hex chars>}. */
    public String toAIP80String() {
        synchronized (seed) {
            checkNotDestroyed();
            return Aip80.format(AIP80_PREFIX, seed);
        }
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        synchronized (seed) {
            checkNotDestroyed();
            serializer.serializeBytes(seed);
        }
    }

    public static MlDsa44PrivateKey deserialize(Deserializer deserializer) throws IOException {
        int length = deserializer.deserializeUleb128AsU32();
        if (length != LENGTH) {
            throw new IOException("Invalid ML-DSA-44 private key length: expected "
                    + LENGTH + ", got " + length);
        }
        byte[] bytes = deserializer.deserializeFixedBytes(LENGTH);
        try {
            return fromBytes(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * Zeroes the stored seed material and BouncyCastle's internal secret-key copy.
     * After this call, signing and secret-exporting methods throw {@link IllegalStateException};
     * {@link #publicKey()} remains available. Idempotent.
     */
    @Override
    public void destroy() {
        synchronized (seed) {
            destroyed = true;
            Arrays.fill(seed, (byte) 0);
            bcPrivateKey.destroy();
        }
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }

    private void checkNotDestroyed() {
        if (destroyed) {
            throw new IllegalStateException("ML-DSA-44 private key has been destroyed");
        }
    }

    /** Compares key material in constant time. */
    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        MlDsa44PrivateKey other = (MlDsa44PrivateKey) obj;
        if (!publicKey.equals(other.publicKey)) {
            return false;
        }
        boolean thisDestroyed;
        boolean otherDestroyed;
        byte[] thisSeed;
        byte[] otherSeed;
        synchronized (this.seed) {
            thisDestroyed = this.destroyed;
            thisSeed = Arrays.copyOf(this.seed, this.seed.length);
        }
        try {
            synchronized (other.seed) {
                otherDestroyed = other.destroyed;
                otherSeed = Arrays.copyOf(other.seed, other.seed.length);
            }
            try {
                return thisDestroyed == otherDestroyed && MessageDigest.isEqual(thisSeed, otherSeed);
            } finally {
                Arrays.fill(otherSeed, (byte) 0);
            }
        } finally {
            Arrays.fill(thisSeed, (byte) 0);
        }
    }

    /** Derived from the public key so that no secret-dependent value is exposed. */
    @Override
    public int hashCode() {
        return publicKey.hashCode();
    }
}
