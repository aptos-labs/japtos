package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.utils.Bip44Utils;
import com.aptoslabs.japtos.utils.HexUtils;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;

import javax.security.auth.Destroyable;
import java.io.IOException;
import java.lang.reflect.Field;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * SLH-DSA-SHA2-128s private key (AIP-137 post-quantum scheme).
 *
 * <p>The serialized private-key material is the 48-byte "three seeds"
 * (SK seed || PRF seed || PK seed, 16 bytes each), matching the TypeScript SDK
 * ({@code @noble/post-quantum}). BouncyCastle's FIPS 205 implementation derives
 * the 64-byte secret key (three seeds || PK root) and 32-byte public key
 * (PK seed || PK root) from those seeds.</p>
 *
 * <p>Signing uses FIPS 205 deterministic mode; verification accepts both
 * deterministic and hedged signatures.</p>
 *
 * <p>AIP-80 string form: {@code slh-dsa-sha2-128s-priv-0x<hex>}.</p>
 *
 * <p>Secret hygiene: call {@link #destroy()} when the key is no longer needed to zero
 * the stored seed material (including BouncyCastle's internal copy). Strings returned by
 * {@link #toHexString()} / {@link #toAIP80String()} are immutable and cannot be wiped,
 * so prefer {@link #toBytes()} and clear the returned array after use.</p>
 */
public class SlhDsaSha2128sPrivateKey implements Serializable, Destroyable {
    public static final int LENGTH = 48;
    /**
     * The SLH-DSA-SHA2-128s key seed to use for BIP-32/SLIP-0010 compatibility.
     *
     * <p>Note: This is not standardized but is described in AIP-137.</p>
     */
    public static final String SLIP_0010_SEED = Bip44Utils.SLH_DSA_SHA2_128S_SEED;
    public static final String AIP80_PREFIX = "slh-dsa-sha2-128s-priv-";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int SEED_LENGTH = 16;

    private final byte[] threeSeeds;
    private final SLHDSAPrivateKeyParameters bcPrivateKey;
    private final SlhDsaSha2128sPublicKey publicKey;
    private volatile boolean destroyed;

    private SlhDsaSha2128sPrivateKey(byte[] threeSeeds) {
        if (threeSeeds == null || threeSeeds.length != LENGTH) {
            throw new IllegalArgumentException("PrivateKey length should be " + LENGTH);
        }
        this.threeSeeds = Arrays.copyOf(threeSeeds, threeSeeds.length);
        // Expand the three 16-byte seeds into the full FIPS 205 key pair (derives PK root).
        byte[] skSeed = Arrays.copyOfRange(threeSeeds, 0, SEED_LENGTH);
        byte[] prfSeed = Arrays.copyOfRange(threeSeeds, SEED_LENGTH, 2 * SEED_LENGTH);
        byte[] pkSeed = Arrays.copyOfRange(threeSeeds, 2 * SEED_LENGTH, LENGTH);
        try {
            SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
            // init() only records the parameter set here: internalGenerateKeyPair is the
            // deterministic FIPS 205 slh_keygen_internal and never reads the SecureRandom,
            // which the BouncyCastle API nevertheless requires.
            generator.init(new SLHDSAKeyGenerationParameters(SECURE_RANDOM, SLHDSAParameters.sha2_128s));
            AsymmetricCipherKeyPair pair = generator.internalGenerateKeyPair(skSeed, prfSeed, pkSeed);
            this.bcPrivateKey = (SLHDSAPrivateKeyParameters) pair.getPrivate();
            this.publicKey = SlhDsaSha2128sPublicKey.fromBytes(
                    ((SLHDSAPublicKeyParameters) pair.getPublic()).getEncoded());
        } finally {
            Arrays.fill(skSeed, (byte) 0);
            Arrays.fill(prfSeed, (byte) 0);
            Arrays.fill(pkSeed, (byte) 0);
        }
    }

    public static SlhDsaSha2128sPrivateKey fromBytes(byte[] key) {
        return new SlhDsaSha2128sPrivateKey(key);
    }

    /**
     * Parses a private key from raw hex (with optional {@code 0x}) or AIP-80 format
     * ({@code slh-dsa-sha2-128s-priv-0x<hex>}).
     */
    public static SlhDsaSha2128sPrivateKey fromHex(String hex) {
        return fromHex(hex, false);
    }

    /**
     * Parses a private key from a hex or AIP-80 string.
     *
     * @param hex    the private key string
     * @param strict if {@code true}, requires the AIP-80 prefix ({@code slh-dsa-sha2-128s-priv-0x...})
     */
    public static SlhDsaSha2128sPrivateKey fromHex(String hex, boolean strict) {
        byte[] bytes = SlhDsaAip80.parse(hex, AIP80_PREFIX, strict, "PrivateKey", "private key");
        try {
            return fromBytes(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static SlhDsaSha2128sPrivateKey generate() {
        byte[] seeds = new byte[LENGTH];
        try {
            SECURE_RANDOM.nextBytes(seeds);
            return fromBytes(seeds);
        } finally {
            Arrays.fill(seeds, (byte) 0);
        }
    }

    /**
     * Hardened-only HD derivation from a BIP-39 English mnemonic using an Aptos BIP44 path
     * ({@code m/44'/637'/a'/c'/i'}, with every segment hardened).
     *
     * <p>Unlike legacy Ed25519 derivation, this validates the normalized mnemonic against
     * the BIP-39 English wordlist and checksum.</p>
     *
     * @param path     the hardened BIP44 derivation path
     * @param mnemonic the BIP-39 English mnemonic seed phrase
     * @return the derived SLH-DSA-SHA2-128s private key
     * @throws IllegalArgumentException if the path is invalid or the mnemonic is not a valid BIP-39 English phrase
     */
    public static SlhDsaSha2128sPrivateKey fromDerivationPath(String path, String mnemonic) {
        if (!Bip44Utils.isValidHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path " + path);
        }
        byte[] threeSeeds = Bip44Utils.deriveSlhDsaSha2128sThreeSeeds(path, mnemonic);
        try {
            return fromBytes(threeSeeds);
        } finally {
            Arrays.fill(threeSeeds, (byte) 0);
        }
    }

    /** Seed-based derivation entry point mirroring the TypeScript SDK's {@code fromDerivationPathInner}. */
    public static SlhDsaSha2128sPrivateKey fromDerivationPathInner(String path, byte[] seed) {
        byte[] threeSeeds = Bip44Utils.deriveSlhDsaSha2128sThreeSeedsFromSeed(path, seed);
        try {
            return fromBytes(threeSeeds);
        } finally {
            Arrays.fill(threeSeeds, (byte) 0);
        }
    }

    public SlhDsaSha2128sSignature sign(byte[] message) {
        if (message == null) {
            throw new IllegalArgumentException("Message to sign cannot be null");
        }
        checkNotDestroyed();
        SLHDSASigner signer = new SLHDSASigner();
        try {
            // init() stores clones of SK.seed and SK.prf (getSeed()/getPrf() return copies) in
            // the signer's private fields; they are wiped in the finally block.
            signer.init(true, bcPrivateKey);
            return SlhDsaSha2128sSignature.fromBytes(signer.generateSignature(message));
        } finally {
            wipeSignerSecrets(signer);
        }
    }

    /**
     * Private {@code byte[]} fields of BouncyCastle's {@link SLHDSASigner} holding secret-key
     * copies. BouncyCastle offers no API to clear them, so they are reached reflectively; if that
     * is not possible (e.g. a future BouncyCastle renames them), this is empty and the copies are
     * left to the garbage collector.
     */
    private static final Field[] SIGNER_SECRET_FIELDS =
            lookupSecretFields(SLHDSASigner.class, "skSeed", "skPrf");

    /**
     * Looks up the private {@code byte[]} fields {@code seedName} and {@code prfName} of
     * {@code owner} and makes them accessible; returns an empty array if either is missing, not a
     * {@code byte[]}, or cannot be made accessible. Package-private so the fallback is testable.
     */
    static Field[] lookupSecretFields(Class<?> owner, String seedName, String prfName) {
        try {
            Field skSeed = owner.getDeclaredField(seedName);
            Field skPrf = owner.getDeclaredField(prfName);
            if (skSeed.getType() != byte[].class || skPrf.getType() != byte[].class) {
                return new Field[0];
            }
            skSeed.setAccessible(true);
            skPrf.setAccessible(true);
            return new Field[]{skSeed, skPrf};
        } catch (ReflectiveOperationException | RuntimeException e) {
            return new Field[0];
        }
    }

    /** Zeroes the secret-key copies held by {@code signer}; returns whether all were wiped. */
    static boolean wipeSignerSecrets(SLHDSASigner signer) {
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
    static byte[][] signerSecretsForTesting(SLHDSASigner signer) throws IllegalAccessException {
        byte[][] values = new byte[SIGNER_SECRET_FIELDS.length][];
        for (int i = 0; i < values.length; i++) {
            values[i] = (byte[]) SIGNER_SECRET_FIELDS[i].get(signer);
        }
        return values;
    }

    /** Package-private access to the BouncyCastle key for tests. */
    SLHDSAPrivateKeyParameters bcPrivateKeyForTesting() {
        return bcPrivateKey;
    }

    public SlhDsaSha2128sPublicKey publicKey() {
        return publicKey;
    }

    /** Returns a copy of the 48-byte seed material; callers should zero it after use. */
    public byte[] toBytes() {
        checkNotDestroyed();
        return Arrays.copyOf(threeSeeds, threeSeeds.length);
    }

    /** Raw lowercase hex of the 48-byte seed material, without {@code 0x}. */
    public String toHexString() {
        checkNotDestroyed();
        return HexUtils.bytesToHex(threeSeeds);
    }

    @Override
    public String toString() {
        return "SlhDsaSha2128sPrivateKey{<redacted>}";
    }

    /** AIP-80 form, e.g. {@code slh-dsa-sha2-128s-priv-0x<96 hex chars>}. */
    public String toAIP80String() {
        checkNotDestroyed();
        return SlhDsaAip80.format(AIP80_PREFIX, threeSeeds);
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        checkNotDestroyed();
        serializer.serializeBytes(threeSeeds);
    }

    public static SlhDsaSha2128sPrivateKey deserialize(Deserializer deserializer) throws IOException {
        int length = deserializer.deserializeUleb128AsU32();
        if (length != LENGTH) {
            throw new IOException("Invalid SLH-DSA-SHA2-128s private key length: expected "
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
        synchronized (threeSeeds) {
            Arrays.fill(threeSeeds, (byte) 0);
            bcPrivateKey.destroy();
            destroyed = true;
        }
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }

    private void checkNotDestroyed() {
        if (destroyed) {
            throw new IllegalStateException("SLH-DSA-SHA2-128s private key has been destroyed");
        }
    }

    /** Compares key material in constant time. */
    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        SlhDsaSha2128sPrivateKey other = (SlhDsaSha2128sPrivateKey) obj;
        return publicKey.equals(other.publicKey) && MessageDigest.isEqual(threeSeeds, other.threeSeeds);
    }

    /** Derived from the public key so that no secret-dependent value is exposed. */
    @Override
    public int hashCode() {
        return publicKey.hashCode();
    }
}
