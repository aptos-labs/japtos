package com.aptoslabs.japtos.utils;

import org.bouncycastle.jcajce.provider.digest.SHA3;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Utility class for cryptographic operations.
 *
 * <p>This class provides a centralized way to handle cryptographic algorithms
 * that may not be available on all platforms (particularly Android). SHA3-256 comes from
 * the platform if it has it, and otherwise straight from the BouncyCastle classes the SDK
 * depends on. The JVM-wide list of security providers is never changed.</p>
 *
 * <p>Key features:</p>
 * <ul>
 *   <li>SHA3-256 support with fallback</li>
 *   <li>Platform-agnostic cryptographic operations</li>
 *   <li>Self-contained - no external setup required</li>
 * </ul>
 *
 * @since 1.0.0
 */
public class CryptoUtils {

    private static final String SHA3_256_ALGORITHM = "SHA3-256";
    private static final String SHA256_ALGORITHM = "SHA-256";

    /**
     * Does nothing. SHA3-256 no longer needs a registered provider.
     *
     * @deprecated Up to version 2.1.0 this put BouncyCastle first in the JVM-wide provider list. An
     * application that needs the provider for its own use should register it itself.
     */
    @Deprecated
    public static void ensureCryptoProvider() {
    }

    /**
     * Gets a MessageDigest instance for SHA3-256: the platform's, or BouncyCastle's if the platform has none
     * (older Android versions).
     *
     * @return MessageDigest instance for SHA3-256
     */
    public static MessageDigest getSHA3_256Digest() {
        try {
            return MessageDigest.getInstance(SHA3_256_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            return new SHA3.Digest256();
        }
    }

    /**
     * Gets a MessageDigest instance for SHA-256.
     *
     * @return MessageDigest instance for SHA-256
     * @throws RuntimeException if SHA-256 is not available
     */
    public static MessageDigest getSHA256Digest() {
        try {
            return MessageDigest.getInstance(SHA256_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            Logger.error("SHA-256 not available", e);
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /**
     * Computes SHA3-256 hash of the given data.
     *
     * @param data the data to hash
     * @return the SHA3-256 hash bytes
     */
    public static byte[] sha3_256(byte[] data) {
        MessageDigest digest = getSHA3_256Digest();
        return digest.digest(data);
    }

    /**
     * Computes SHA-256 hash of the given data.
     *
     * @param data the data to hash
     * @return the SHA-256 hash bytes
     * @throws RuntimeException if SHA-256 is not available
     */
    public static byte[] sha256(byte[] data) {
        MessageDigest digest = getSHA256Digest();
        return digest.digest(data);
    }

    /**
     * Builds an Aptos signing message: {@code sha3_256(salt) || bcsBytes}.
     *
     * <p>This matches aptos-core's {@code signing_message}, where the salt is the
     * type's {@code CryptoHasher} seed (e.g. {@code "APTOS::RawTransaction"} or
     * {@code "APTOS::RawTransactionWithData"}).</p>
     *
     * @param salt     the domain-separation salt (UTF-8)
     * @param bcsBytes the BCS encoding of the value being signed
     * @return the signing message bytes
     */
    public static byte[] signingMessage(String salt, byte[] bcsBytes) {
        byte[] prefixHash = sha3_256(salt.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        byte[] message = new byte[prefixHash.length + bcsBytes.length];
        System.arraycopy(prefixHash, 0, message, 0, prefixHash.length);
        System.arraycopy(bcsBytes, 0, message, prefixHash.length, bcsBytes.length);
        return message;
    }
}
