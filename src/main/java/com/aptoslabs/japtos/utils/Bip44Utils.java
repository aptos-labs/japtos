package com.aptoslabs.japtos.utils;

import com.aptoslabs.japtos.utils.Logger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Utility class for BIP44 hierarchical deterministic key derivation.
 *
 * <p>This class implements the BIP44 standard for deterministic key generation
 * from mnemonic seed phrases. It supports the Aptos-specific derivation path
 * format: m/44'/637'/account'/change'/address_index'</p>
 *
 * <p>Key features:</p>
 * <ul>
 *   <li>Mnemonic to seed conversion using PBKDF2</li>
 *   <li>HMAC-SHA512 based key derivation</li>
 *   <li>BIP44 path validation for Aptos (coin type 637)</li>
 *   <li>Hardened derivation support for Ed25519, SLH-DSA-SHA2-128s, and ML-DSA-44</li>
 * </ul>
 *
 * @see <a href="https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki">BIP-44</a>
 * @see <a href="https://github.com/satoshilabs/slips/blob/master/slip-0010.md">SLIP-0010</a>
 * @since 1.0.0
 */
public class Bip44Utils {

    /**
     * The Ed25519 seed phrase for SLIP-0010 compatibility.
     */
    public static final String ED25519_SEED = "ed25519 seed";

    /**
     * The SLH-DSA-SHA2-128s seed phrase for SLIP-0010 HD derivation (matches TypeScript SDK).
     *
     * <p>Note: This is not standardized but is described in AIP-137.</p>
     */
    public static final String SLH_DSA_SHA2_128S_SEED = "SLH-DSA-SHA2-128s seed";

    /**
     * The ML-DSA-44 seed phrase for SLIP-0010 hardened HD derivation.
     */
    public static final String ML_DSA_44_SEED = "ML-DSA-44 seed";

    /**
     * Hardened derivation offset (2^31).
     */
    public static final int HARDENED_OFFSET = 0x80000000;

    /**
     * Aptos coin type as defined in SLIP-0044.
     */
    public static final int APTOS_COIN_TYPE = 637;

    /**
     * Regex pattern for validating Aptos BIP44 hardened paths.
     * Format: m/44'/637'/account'/change'/address_index' (no leading zeros on multi-digit indices).
     */
    private static final Pattern APTOS_HARDENED_PATH_PATTERN =
            Pattern.compile("^m/44'/637'/(0|[1-9][0-9]*)'/(0|[1-9][0-9]*)'/(0|[1-9][0-9]*)'$");

    private static final Pattern GENERIC_HARDENED_PATH_PATTERN =
            Pattern.compile("^m(/(0|[1-9][0-9]*)')*$");

    /**
     * Validates whether a derivation path follows the Aptos BIP44 hardened format.
     *
     * <p>Valid paths must follow the format: m/44'/637'/account'/change'/address_index'
     * where all components are hardened (indicated by the apostrophe), each index is
     * strictly below {@code 2^31}, and multi-digit indices have no leading zeros.</p>
     *
     * @param path the derivation path to validate
     * @return true if the path is valid, false otherwise
     */
    public static boolean isValidHardenedPath(String path) {
        return path != null
                && APTOS_HARDENED_PATH_PATTERN.matcher(path).matches()
                && hasValidSegmentIndices(path);
    }

    /**
     * Validates whether {@code path} is a fully-hardened path such as {@code m} or {@code m/0'/1'/2'}
     * with every segment index strictly below {@code 2^31} and no leading zeros on multi-digit indices.
     *
     * @param path the derivation path to validate
     * @return true if the path is valid, false otherwise
     */
    public static boolean isValidGenericHardenedPath(String path) {
        return path != null
                && GENERIC_HARDENED_PATH_PATTERN.matcher(path).matches()
                && hasValidSegmentIndices(path);
    }

    private static boolean hasValidSegmentIndices(String path) {
        String[] parts = path.split("/");
        for (int i = 1; i < parts.length; i++) {
            String digits = parts[i].substring(0, parts[i].length() - 1);
            try {
                // Pattern already restricts digits to 0 or [1-9][0-9]*, so parseInt succeeds iff 0 <= index < 2^31.
                Integer.parseInt(digits);
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }

    /**
     * Derives the 48-byte SLH-DSA-SHA2-128s three-seeds value
     * (SK seed || PRF seed || PK seed) from a BIP-39 English mnemonic, following the TypeScript SDK:
     * SLIP-0010 with curve seed {@value #SLH_DSA_SHA2_128S_SEED}, hardened derivation only,
     * then {@code derivedKey(32) || chainCode[0..16]}.
     *
     * <p>Validates the normalized mnemonic against the BIP-39 English wordlist and checksum.</p>
     *
     * @param path     an Aptos BIP44 hardened derivation path ({@code m/44'/637'/a'/c'/i'})
     * @param mnemonic the BIP39 English mnemonic seed phrase
     * @return the 48-byte three-seeds key material
     * @throws IllegalArgumentException if the path is invalid or the mnemonic is not a valid BIP-39 English phrase
     */
    public static byte[] deriveSlhDsaSha2128sThreeSeeds(String path, String mnemonic) {
        if (!isValidHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path: " + path);
        }
        if (!Bip39Utils.isValidMnemonic(mnemonic)) {
            throw new IllegalArgumentException("Invalid BIP-39 mnemonic phrase");
        }
        byte[] seed = mnemonicToSeed(mnemonic);
        try {
            return deriveSlhDsaSha2128sThreeSeedsFromSeed(path, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Seed-based variant of {@link #deriveSlhDsaSha2128sThreeSeeds(String, String)}.
     *
     * @param path a fully-hardened derivation path
     * @param seed the raw master seed bytes
     * @return the 48-byte three-seeds key material
     */
    public static byte[] deriveSlhDsaSha2128sThreeSeedsFromSeed(String path, byte[] seed) {
        if (!isValidGenericHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path " + path);
        }
        if (seed == null || seed.length == 0) {
            throw new IllegalArgumentException("Seed cannot be null or empty");
        }
        DerivedKeys current = deriveKey(
                SLH_DSA_SHA2_128S_SEED.getBytes(StandardCharsets.UTF_8), seed);
        try {
            for (int segment : parsePath(path)) {
                DerivedKeys next = ckdPriv(current, segment + HARDENED_OFFSET);
                Arrays.fill(current.key, (byte) 0);
                Arrays.fill(current.chainCode, (byte) 0);
                current = next;
            }
            byte[] threeSeeds = new byte[48];
            System.arraycopy(current.key, 0, threeSeeds, 0, 32);
            // See [AIP-137](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-137-post-quantum-aptos-accounts-via-slh-dsa-sha2-128s.md#support-for-slip-0010-hd-wallets) for why it is okay to rely partially on the chain code here.
            System.arraycopy(current.chainCode, 0, threeSeeds, 32, 16);
            return threeSeeds;
        } finally {
            Arrays.fill(current.key, (byte) 0);
            Arrays.fill(current.chainCode, (byte) 0);
        }
    }

    /**
     * Derives the 32-byte ML-DSA-44 private key seed ({@code ξ}) from a BIP-39 English mnemonic,
     * using SLIP-0010 with root HMAC key {@value #ML_DSA_44_SEED} and hardened derivation only.
     * Returns the 32-byte derived key {@code k_d} directly (no chain code bytes are used).
     *
     * <p>Validates the normalized mnemonic against the BIP-39 English wordlist and checksum.</p>
     *
     * @param path     an Aptos BIP44 hardened derivation path ({@code m/44'/637'/a'/c'/i'})
     * @param mnemonic the BIP39 English mnemonic seed phrase
     * @return the 32-byte ML-DSA-44 seed material
     * @throws IllegalArgumentException if the path is invalid or the mnemonic is not a valid BIP-39 English phrase
     */
    public static byte[] deriveMlDsa44PrivateKey(String path, String mnemonic) {
        if (!isValidHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path: " + path);
        }
        if (!Bip39Utils.isValidMnemonic(mnemonic)) {
            throw new IllegalArgumentException("Invalid BIP-39 mnemonic phrase");
        }
        byte[] seed = mnemonicToSeed(mnemonic);
        try {
            return deriveMlDsa44PrivateKeyFromSeed(path, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Seed-based variant of {@link #deriveMlDsa44PrivateKey(String, String)}.
     *
     * @param path a fully-hardened derivation path
     * @param seed the raw master seed bytes
     * @return the 32-byte ML-DSA-44 seed material ({@code k_d})
     */
    public static byte[] deriveMlDsa44PrivateKeyFromSeed(String path, byte[] seed) {
        if (!isValidGenericHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path " + path);
        }
        if (seed == null || seed.length == 0) {
            throw new IllegalArgumentException("Seed cannot be null or empty");
        }
        DerivedKeys current = deriveKey(
                ML_DSA_44_SEED.getBytes(StandardCharsets.UTF_8), seed);
        try {
            for (int segment : parsePath(path)) {
                DerivedKeys next = ckdPriv(current, segment + HARDENED_OFFSET);
                Arrays.fill(current.key, (byte) 0);
                Arrays.fill(current.chainCode, (byte) 0);
                current = next;
            }
            return Arrays.copyOf(current.key, 32);
        } finally {
            Arrays.fill(current.key, (byte) 0);
            Arrays.fill(current.chainCode, (byte) 0);
        }
    }

    /**
     * Converts a mnemonic seed phrase to a seed byte array using PBKDF2.
     *
     * <p>This method normalizes the mnemonic by converting it to Unicode NFKD, trimming
     * whitespace, converting to lowercase, and removing extra spaces between words. It does not
     * check the words or the checksum: see {@link Bip39Utils#isValidMnemonic(String)}.</p>
     *
     * @param mnemonic the mnemonic seed phrase
     * @return the seed bytes derived from the mnemonic
     * @throws RuntimeException if PBKDF2 generation fails
     */
    public static byte[] mnemonicToSeed(String mnemonic) {
        return normalizedMnemonicToSeed(Bip39Utils.normalizeMnemonic(mnemonic));
    }

    private static byte[] normalizedMnemonicToSeed(String normalizedMnemonic) {
        try {
            // Use PBKDF2 with HMAC-SHA512 (standard BIP39 approach)
            String passphrase = ""; // Empty passphrase for simplicity
            String saltString = "mnemonic" + passphrase;
            byte[] salt = saltString.getBytes(StandardCharsets.UTF_8);

            // Simple PBKDF2 implementation
            byte[] password = normalizedMnemonic.getBytes(StandardCharsets.UTF_8);
            try {
                return pbkdf2(password, salt, 2048, 64);
            } finally {
                Arrays.fill(password, (byte) 0);
            }
        } catch (Exception e) {
            Logger.error("Failed to derive seed from mnemonic", e);
            throw new RuntimeException("Failed to derive seed from mnemonic", e);
        }
    }

    /**
     * Derives an Ed25519 private key from a BIP-39 English mnemonic using BIP44 derivation.
     *
     * <p>The phrase must have 12, 15, 18, 21 or 24 words of the BIP-39 English wordlist. A wrong checksum is
     * <strong>accepted</strong>, because wallets exist that were created from such phrases. Call
     * {@link Bip39Utils#isValidMnemonic(String)} first to detect it: a phrase with a valid but wrong word, or
     * with swapped words, silently gives a different wallet.</p>
     *
     * @param path     the BIP44 derivation path
     * @param mnemonic the BIP39 English mnemonic seed phrase
     * @return the derived private key bytes
     * @throws IllegalArgumentException if the path is invalid, or the mnemonic has unknown words or a wrong length
     * @throws RuntimeException         if key derivation fails
     * @see #derivePrivateKeyUnchecked(String, String)
     */
    public static byte[] derivePrivateKey(String path, String mnemonic) {
        if (!isValidHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path: " + path);
        }

        if (!Bip39Utils.isValidMnemonic(mnemonic, false)) {
            throw new IllegalArgumentException(
                    "Invalid BIP-39 mnemonic phrase: it must have 12, 15, 18, 21 or 24 words of the English wordlist");
        }
        byte[] seed = mnemonicToSeed(mnemonic);
        try {
            return derivePrivateKeyFromSeed(path, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Derives an Ed25519 private key from any text, exactly as {@link #derivePrivateKey(String, String)} did
     * up to version 2.1.0.
     *
     * <p><strong>Only for recovering a wallet that was created from an invalid phrase.</strong> The words and
     * checksum are not checked, so a typing mistake silently gives a different wallet. The phrase is trimmed,
     * lowercased and its whitespace collapsed, but not converted to Unicode NFKD.</p>
     *
     * @param path     the BIP44 derivation path
     * @param mnemonic the phrase the wallet was created with
     * @return the derived private key bytes
     * @throws IllegalArgumentException if the path is invalid
     */
    public static byte[] derivePrivateKeyUnchecked(String path, String mnemonic) {
        if (!isValidHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path: " + path);
        }
        byte[] seed = normalizedMnemonicToSeed(
                mnemonic.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT));
        try {
            return derivePrivateKeyFromSeed(path, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * Seed-based variant of {@link #derivePrivateKey(String, String)}, for example for a phrase in another
     * BIP-39 language: pass the result of {@link #mnemonicToSeed(String)}.
     *
     * @param path a fully-hardened derivation path
     * @param seed the raw master seed bytes
     * @return the derived private key bytes
     */
    public static byte[] derivePrivateKeyFromSeed(String path, byte[] seed) {
        if (!isValidGenericHardenedPath(path)) {
            throw new IllegalArgumentException("Invalid derivation path " + path);
        }
        if (seed == null || seed.length == 0) {
            throw new IllegalArgumentException("Seed cannot be null or empty");
        }
        List<Integer> pathComponents = parsePath(path);
        DerivedKeys currentKeys = deriveKey(ED25519_SEED.getBytes(StandardCharsets.UTF_8), seed);
        for (int component : pathComponents) {
            DerivedKeys next;
            try {
                next = ckdPriv(currentKeys, component + HARDENED_OFFSET);
            } finally {
                Arrays.fill(currentKeys.key, (byte) 0);
                Arrays.fill(currentKeys.chainCode, (byte) 0);
            }
            currentKeys = next;
        }
        Arrays.fill(currentKeys.chainCode, (byte) 0);
        return currentKeys.key;
    }

    /**
     * Derives a key using HMAC-SHA512.
     *
     * @param hmacKey the HMAC key
     * @param data    the data to derive from
     * @return the derived keys (key + chain code)
     */
    private static DerivedKeys deriveKey(byte[] hmacKey, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");
            SecretKeySpec secretKey = new SecretKeySpec(hmacKey, "HmacSHA512");
            mac.init(secretKey);
            byte[] digest = mac.doFinal(data);
            byte[] key = Arrays.copyOfRange(digest, 0, 32);
            byte[] chainCode = Arrays.copyOfRange(digest, 32, 64);
            try {
                // DerivedKeys stores its own copies; wipe the intermediates.
                return new DerivedKeys(key, chainCode);
            } finally {
                Arrays.fill(digest, (byte) 0);
                Arrays.fill(key, (byte) 0);
                Arrays.fill(chainCode, (byte) 0);
            }
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            Logger.error("Failed to derive key", e);
            throw new RuntimeException("Failed to derive key", e);
        }
    }

    /**
     * Child Key Derivation (Private) - derives a child private key.
     *
     * @param parentKeys the parent keys (key + chain code)
     * @param index      the child index (should include hardened offset if needed)
     * @return the derived child keys
     */
    private static DerivedKeys ckdPriv(DerivedKeys parentKeys, int index) {
        ByteBuffer buffer = ByteBuffer.allocate(37); // 1 + 32 + 4 bytes
        try {
            buffer.put((byte) 0); // 0x00 padding for hardened derivation
            buffer.put(parentKeys.key); // 32-byte parent private key
            buffer.putInt(index); // 4-byte index

            return deriveKey(parentKeys.chainCode, buffer.array());
        } catch (Exception e) {
            Logger.error("Failed to derive child key", e);
            throw new RuntimeException("Failed to derive child key", e);
        } finally {
            // The buffer holds the parent private key.
            Arrays.fill(buffer.array(), (byte) 0);
        }
    }

    /**
     * Parses a BIP44 derivation path into its numeric components.
     *
     * @param path the derivation path (e.g., "m/44'/637'/0'/0'/0'")
     * @return list of path components as integers
     */
    private static List<Integer> parsePath(String path) {
        String[] parts = path.split("/");
        List<Integer> components = new ArrayList<>();

        // Skip the first part (should be "m")
        for (int i = 1; i < parts.length; i++) {
            String part = parts[i];
            // Remove apostrophe if present
            if (part.endsWith("'")) {
                part = part.substring(0, part.length() - 1);
            }
            components.add(Integer.parseInt(part));
        }

        return components;
    }

    /**
     * Simple PBKDF2 implementation using HMAC-SHA512.
     *
     * @param password   the password bytes
     * @param salt       the salt bytes
     * @param iterations the number of iterations
     * @param keyLength  the desired key length in bytes
     * @return the derived key bytes
     */
    private static byte[] pbkdf2(byte[] password, byte[] salt, int iterations, int keyLength)
            throws NoSuchAlgorithmException, InvalidKeyException {
        Mac mac = Mac.getInstance("HmacSHA512");
        SecretKeySpec secretKey = new SecretKeySpec(password, "HmacSHA512");
        mac.init(secretKey);
        return pbkdf2(mac, salt, iterations, keyLength);
    }

    /**
     * PBKDF2 core over an already-initialized HMAC ({@code mac} keyed with the password).
     * Package-private so the defensive {@code ShortBufferException} handling is testable.
     */
    static byte[] pbkdf2(Mac mac, byte[] salt, int iterations, int keyLength) {
        byte[] result = new byte[keyLength];
        int hashLength = mac.getMacLength();
        int blocks = (keyLength + hashLength - 1) / hashLength;

        for (int i = 1; i <= blocks; i++) {
            byte[] block = new byte[salt.length + 4];
            System.arraycopy(salt, 0, block, 0, salt.length);

            // Add block index in big-endian format
            block[salt.length] = (byte) (i >>> 24);
            block[salt.length + 1] = (byte) (i >>> 16);
            block[salt.length + 2] = (byte) (i >>> 8);
            block[salt.length + 3] = (byte) i;

            // u holds U_j and temp the running XOR (the output block): both are secret.
            byte[] u = new byte[hashLength];
            byte[] temp = new byte[hashLength];
            try {
                mac.update(block);
                mac.doFinal(u, 0);
                System.arraycopy(u, 0, temp, 0, hashLength);

                for (int j = 1; j < iterations; j++) {
                    mac.update(u);
                    mac.doFinal(u, 0); // reuse u instead of allocating a fresh array per round
                    for (int k = 0; k < u.length; k++) {
                        temp[k] ^= u[k];
                    }
                }

                int copyLength = Math.min(temp.length, keyLength - (i - 1) * hashLength);
                System.arraycopy(temp, 0, result, (i - 1) * hashLength, copyLength);
            } catch (javax.crypto.ShortBufferException e) {
                throw new IllegalStateException("HMAC output buffer too small", e);
            } finally {
                Arrays.fill(u, (byte) 0);
                Arrays.fill(temp, (byte) 0);
            }
        }

        return result;
    }

    /**
     * Represents a derived cryptographic key pair.
     */
    public static class DerivedKeys {
        public final byte[] key;
        public final byte[] chainCode;

        public DerivedKeys(byte[] key, byte[] chainCode) {
            this.key = Arrays.copyOf(key, key.length);
            this.chainCode = Arrays.copyOf(chainCode, chainCode.length);
        }
    }
}
