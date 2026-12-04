package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import com.aptoslabs.japtos.utils.CryptoUtils;
import com.aptoslabs.japtos.utils.Logger;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * MultiKey account implementation that matches TypeScript SDK's MultiKeyAccount.
 * This uses authentication scheme 3 (MultiKey) and BCS serialization.
 * Supports mixed key types (Ed25519, Keyless, SLH-DSA-SHA2-128s, etc.) via AnyPublicKey wrapper;
 * signers may be Ed25519 or SLH-DSA-SHA2-128s single-key accounts.
 */
public class MultiKeyAccount extends Account {
    /** Signers, sorted by ascending index into {@link #publicKeys}. */
    private final List<Account> signers;
    private final List<PublicKey> publicKeys;
    private final int threshold;
    private final AccountAddress accountAddress;
    private final List<Integer> signerIndices;

    private MultiKeyAccount(List<Account> signers, List<PublicKey> publicKeys, int threshold, List<Integer> signerIndices) {
        this.signers = Collections.unmodifiableList(new ArrayList<>(signers));
        this.publicKeys = publicKeys;
        this.threshold = threshold;
        this.signerIndices = signerIndices;
        this.accountAddress = deriveAccountAddress();
    }

    public static MultiKeyAccount fromPrivateKeys(List<Ed25519PrivateKey> privateKeys, int threshold) {
        List<PublicKey> publicKeys = new ArrayList<>();
        List<Account> signers = new ArrayList<>();
        for (Ed25519PrivateKey privateKey : privateKeys) {
            Ed25519Account signer = Ed25519Account.fromPrivateKey(privateKey);
            signers.add(signer);
            publicKeys.add(signer.getPublicKey());
        }
        // For fromPrivateKeys, assume indices are 0, 1, 2, etc.
        List<Integer> indices = new ArrayList<>();
        for (int i = 0; i < privateKeys.size(); i++) {
            indices.add(i);
        }
        return new MultiKeyAccount(signers, publicKeys, threshold, indices);
    }

    public static MultiKeyAccount from(List<Account> signers, List<Ed25519PublicKey> publicKeys, int threshold) {
        // Convert Ed25519PublicKey list to PublicKey list for compatibility
        List<PublicKey> genericPublicKeys = new ArrayList<>(publicKeys);
        return fromPublicKeysAndSigners(genericPublicKeys, signers, threshold);
    }

    /**
     * Creates a MultiKeyAccount from public keys and signers (supports mixed key types).
     * Matches TypeScript SDK's fromPublicKeysAndSigners method.
     *
     * <p>Supported signers are single-key accounts whose signatures can be carried in an
     * {@link com.aptoslabs.japtos.core.crypto.AnySignature}: {@link Ed25519Account} /
     * {@link SingleKeyAccount} (Ed25519, AnySignature variant 0) and
     * {@link SlhDsaSha2128sAccount} (SLH-DSA-SHA2-128s, AnySignature variant 4).
     * Multi-signature accounts cannot be nested as signers.</p>
     *
     * @param publicKeys list of public keys (can be Ed25519, Keyless, SLH-DSA-SHA2-128s, etc.)
     * @param signers list of signers (Ed25519 or SLH-DSA-SHA2-128s single-key accounts)
     * @param threshold minimum signatures required
     * @return MultiKeyAccount instance
     */
    public static MultiKeyAccount fromPublicKeysAndSigners(
            List<PublicKey> publicKeys, 
            List<Account> signers, 
            int threshold) {
        
        // Validate inputs
        if (signers == null || publicKeys == null) {
            throw new IllegalArgumentException("Signers and public keys cannot be null");
        }
        if (signers.size() > threshold) {
            throw new IllegalArgumentException("Number of signers cannot exceed threshold");
        }
        if (signers.size() == 0) {
            throw new IllegalArgumentException("At least one signer is required");
        }
        if (publicKeys.size() == 0) {
            throw new IllegalArgumentException("At least one public key is required");
        }
        
        // Validate signers and find their indices
        List<Object[]> signersAndIndices = new ArrayList<>();
        for (Account signer : signers) {
            if (!isSupportedSigner(signer)) {
                throw new IllegalArgumentException(
                        "Unsupported MultiKey signer: " + (signer == null ? "null" : signer.getClass().getName())
                                + ". Signers must be Ed25519 or SLH-DSA-SHA2-128s single-key accounts");
            }
            PublicKey signerPublicKey = signer.getPublicKey();

            // Find the index of this signer's public key in the publicKeys array
            int index = findPublicKeyIndexGeneric(signerPublicKey, publicKeys);
            if (index == -1) {
                throw new IllegalArgumentException(
                    "Signer's public key " + signerPublicKey.toString() +
                    " not found in the provided public keys array"
                );
            }
            signersAndIndices.add(new Object[]{signer, index});
        }
        
        // Sort signers by their indices (ascending order)
        signersAndIndices.sort((a, b) -> Integer.compare((Integer) a[1], (Integer) b[1]));
        
        List<Account> sortedSigners = new ArrayList<>();
        List<Integer> sortedSignerIndices = new ArrayList<>();
        for (Object[] pair : signersAndIndices) {
            sortedSigners.add((Account) pair[0]);
            sortedSignerIndices.add((Integer) pair[1]);
        }
        
        return new MultiKeyAccount(sortedSigners, publicKeys, threshold, sortedSignerIndices);
    }

    /**
     * Returns whether {@code signer} produces a signature that fits in an {@code AnySignature}
     * and whose public key fits in an {@code AnyPublicKey}.
     */
    private static boolean isSupportedSigner(Account signer) {
        return signer instanceof Ed25519Account
                || signer instanceof SingleKeyAccount
                || signer instanceof SlhDsaSha2128sAccount;
    }

    /**
     * Finds the index of a public key in the public keys array.
     *
     * @param targetKey  the public key to find
     * @param publicKeys the array of public keys to search in
     * @return the index of the target key, or -1 if not found
     */
    private static int findPublicKeyIndex(Ed25519PublicKey targetKey, List<Ed25519PublicKey> publicKeys) {
        for (int i = 0; i < publicKeys.size(); i++) {
            if (publicKeys.get(i).toString().equals(targetKey.toString())) {
                return i;
            }
        }
        return -1;
    }
    
    /**
     * Finds the index of a public key in a generic public keys array.
     *
     * @param targetKey  the public key to find
     * @param publicKeys the array of public keys to search in
     * @return the index of the target key, or -1 if not found
     */
    private static int findPublicKeyIndexGeneric(PublicKey targetKey, List<PublicKey> publicKeys) {
        PublicKey target = unwrap(targetKey);
        for (int i = 0; i < publicKeys.size(); i++) {
            PublicKey candidate = unwrap(publicKeys.get(i));
            if (candidate != null && candidate.getClass() == target.getClass()
                    && Arrays.equals(candidate.toBytes(), target.toBytes())) {
                return i;
            }
        }
        return -1;
    }

    private static PublicKey unwrap(PublicKey key) {
        return key instanceof AnyPublicKey ? ((AnyPublicKey) key).getPublicKey() : key;
    }

    /**
     * Returns the first Ed25519 key in this account's key list.
     *
     * <p>This is <em>not</em> the account's public key: a MultiKey account is controlled by the
     * whole K-of-N {@link MultiKeyPublicKey}, and its key list may contain no Ed25519 key at all.</p>
     *
     * @return the first Ed25519 key in {@link #getPublicKeys()}
     * @throws IllegalStateException if the account has no Ed25519 key
     * @deprecated Use {@link #getMultiKeyPublicKey()} for the account's public key, or
     *             {@link #getPublicKeys()} for the individual keys.
     */
    @Deprecated
    @Override
    public Ed25519PublicKey getPublicKey() {
        // Return the first Ed25519 public key found
        for (PublicKey pk : publicKeys) {
            if (pk instanceof Ed25519PublicKey) {
                return (Ed25519PublicKey) pk;
            }
        }
        // If no Ed25519 key found, throw exception
        throw new IllegalStateException("No Ed25519PublicKey found in MultiKeyAccount");
    }

    /**
     * Returns the account's K-of-N MultiKey public key (authentication scheme 3), whose
     * authentication key is this account's address.
     *
     * @return the MultiKey public key over {@link #getPublicKeys()} and {@link #getThreshold()}
     */
    public MultiKeyPublicKey getMultiKeyPublicKey() {
        return new MultiKeyPublicKey(publicKeys, threshold);
    }

    @Override
    public AccountAddress getAccountAddress() {
        return accountAddress;
    }

    @Override
    public SigningScheme getSigningScheme() {
        return SigningScheme.MULTI_KEY;
    }

    /**
     * Signs {@code message} with every signer (in ascending key-index order) and returns a
     * MultiKey authenticator carrying one {@code AnySignature} per signer.
     */
    @Override
    public AccountAuthenticator signWithAuthenticator(byte[] message) {
        return new MultiKeyAuthenticator(publicKeys, signAll(message), threshold, signerIndices);
    }

    /**
     * Signs the transaction's signing message ({@code sha3_256("APTOS::RawTransaction") || BCS(txn)})
     * with every signer and returns a MultiKey authenticator.
     */
    @Override
    public AccountAuthenticator signTransactionWithAuthenticator(RawTransaction transaction) throws Exception {
        return new MultiKeyAuthenticator(publicKeys, signAll(signingMessage(transaction)), threshold, signerIndices);
    }

    /**
     * Returns the signature of the first (lowest-index) signer only. Use
     * {@link #signWithAuthenticator(byte[])} to obtain all signers' signatures.
     */
    @Override
    public Signature sign(byte[] message) {
        return signers.get(0).sign(message);
    }

    /**
     * Returns the first (lowest-index) signer's signature over the transaction signing
     * message. Use {@link #signTransactionWithAuthenticator(RawTransaction)} to obtain all
     * signers' signatures.
     */
    @Override
    public Signature signTransaction(RawTransaction transaction) throws Exception {
        return signers.get(0).sign(signingMessage(transaction));
    }

    private List<Signature> signAll(byte[] message) {
        List<Signature> signatures = new ArrayList<>(signers.size());
        for (Account signer : signers) {
            signatures.add(signer.sign(message));
        }
        return signatures;
    }

    private static byte[] signingMessage(RawTransaction transaction) {
        // Match Ed25519Account.signTransaction: sha3("APTOS::RawTransaction") || BCS(RawTransaction)
        byte[] domain = "APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8);
        byte[] prefixHash = CryptoUtils.sha3_256(domain);
        byte[] txnBytes = transaction.bcsToBytes();
        byte[] signingMessage = new byte[prefixHash.length + txnBytes.length];
        System.arraycopy(prefixHash, 0, signingMessage, 0, prefixHash.length);
        System.arraycopy(txnBytes, 0, signingMessage, prefixHash.length, txnBytes.length);
        return signingMessage;
    }

    private AccountAddress deriveAccountAddress() {
        // Derive auth key for MultiKey using BCS serialization (matching TypeScript SDK)
        // MultiKey serializes as: vector<AnyPublicKey> + u8 threshold
        // AnyPublicKey serializes as: uleb128(variant) + public_key_bytes

        try {
            // Create BCS serializer
            Serializer serializer = new Serializer();

            // Serialize vector of public keys as AnyPublicKey
            serializer.serializeU32AsUleb128(publicKeys.size()); // Vector length
            for (PublicKey pk : publicKeys) {
                // Wrap in AnyPublicKey (unless already wrapped) and serialize
                AnyPublicKey anyPk = pk instanceof AnyPublicKey any ? any : new AnyPublicKey(pk);
                anyPk.serialize(serializer);
            }

            // Serialize threshold
            serializer.serializeU8((byte) threshold);

            // Get the serialized bytes
            byte[] multiKeyBytes = serializer.toByteArray();

            // Create authentication key with scheme 3 (MultiKey)
            AuthenticationKey ak = AuthenticationKey.fromSchemeAndBytes((byte) 3, multiKeyBytes);
            return ak.accountAddress();

        } catch (Exception e) {
            Logger.error("Failed to derive account address for MultiKeyAccount", e);
            throw new RuntimeException("Failed to derive account address", e);
        }
    }

    /**
     * Returns the Ed25519 private keys of the signers, in signer order.
     *
     * @throws IllegalStateException if any signer is not an Ed25519 account; use
     *                               {@link #getSigners()} for mixed-scheme accounts
     */
    public List<Ed25519PrivateKey> getPrivateKeys() {
        List<Ed25519PrivateKey> keys = new ArrayList<>(signers.size());
        for (Account signer : signers) {
            if (signer instanceof Ed25519Account ed25519Account) {
                keys.add(ed25519Account.getPrivateKey());
            } else if (signer instanceof SingleKeyAccount singleKeyAccount) {
                keys.add(singleKeyAccount.getPrivateKey());
            } else {
                throw new IllegalStateException(
                        "MultiKeyAccount has non-Ed25519 signers; use getSigners() instead");
            }
        }
        return keys;
    }

    /** Returns the signers, sorted by ascending index into {@link #getPublicKeys()}. */
    public List<Account> getSigners() {
        return signers;
    }

    public List<PublicKey> getPublicKeys() {
        return publicKeys;
    }

    public int getThreshold() {
        return threshold;
    }

    public List<Integer> getSignerIndices() {
        return signerIndices;
    }
}
