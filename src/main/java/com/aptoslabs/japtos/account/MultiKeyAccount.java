package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44Signature;
import com.aptoslabs.japtos.core.crypto.MultiKeyPublicKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sSignature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.RawTransactionWithData;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import com.aptoslabs.japtos.utils.CryptoUtils;
import com.aptoslabs.japtos.utils.Logger;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * MultiKey account implementation that matches TypeScript SDK's MultiKeyAccount.
 * This uses authentication scheme 3 (MultiKey) and BCS serialization.
 * Supports mixed key types (Ed25519, Keyless, SLH-DSA-SHA2-128s, ML-DSA-44, etc.) via AnyPublicKey wrapper;
 * signers may be Ed25519, SLH-DSA-SHA2-128s, or ML-DSA-44 single-key accounts.
 */
public class MultiKeyAccount extends Account {
    /** Signers that sign, exactly {@link #threshold} of them, sorted by ascending index into {@link #publicKeys}. */
    private final List<Account> signers;
    private final List<PublicKey> publicKeys;
    private final int threshold;
    private final AccountAddress accountAddress;
    private final List<Integer> signerIndices;
    /** Exact BCS size of the MultiKey AccountAuthenticator this account produces. */
    private final int authenticatorSize;

    /**
     * @param publicKeys already validated by {@link MultiKeyPublicKey}
     * @param signers    exactly {@code threshold} signers, sorted by index
     * @param signerIndices their unique, ascending indices into {@code publicKeys}
     */
    private MultiKeyAccount(List<Account> signers, List<PublicKey> publicKeys, int threshold, List<Integer> signerIndices) {
        this.signers = List.copyOf(signers);
        this.publicKeys = List.copyOf(publicKeys);
        this.threshold = threshold;
        this.signerIndices = List.copyOf(signerIndices);
        this.accountAddress = deriveAccountAddress();
        this.authenticatorSize = MultiKeyAuthenticator.serializedSize(this.publicKeys, threshold, this.signerIndices);
    }

    /**
     * Creates a K-of-N MultiKey account over the Ed25519 keys of {@code privateKeys} (in order).
     * All keys are available as signers; as with {@link #fromPublicKeysAndSigners}, exactly
     * {@code threshold} of them (the lowest-index ones) sign.
     *
     * @throws IllegalArgumentException if {@code threshold} is not in {@code 1..N} or N is not in {@code 1..32}
     */
    public static MultiKeyAccount fromPrivateKeys(List<Ed25519PrivateKey> privateKeys, int threshold) {
        if (privateKeys == null) {
            throw new IllegalArgumentException("Private keys cannot be null");
        }
        List<PublicKey> publicKeys = new ArrayList<>();
        List<Account> signers = new ArrayList<>();
        for (Ed25519PrivateKey privateKey : privateKeys) {
            Ed25519Account signer = Ed25519Account.fromPrivateKey(privateKey);
            signers.add(signer);
            publicKeys.add(signer.getPublicKey());
        }
        return fromPublicKeysAndSigners(publicKeys, signers, threshold);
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
     * {@link SingleKeyAccount} (Ed25519, AnySignature variant 0),
     * {@link SlhDsaSha2128sAccount} (SLH-DSA-SHA2-128s, AnySignature variant 4), and
     * {@link MlDsa44Account} (ML-DSA-44, AnySignature variant 5).
     * Multi-signature accounts cannot be nested as signers.</p>
     *
     * <p>At least {@code threshold} distinct signers are required. If more are provided, exactly
     * {@code threshold} of them sign: signers with smaller signatures are preferred
     * (Ed25519 &lt; ML-DSA-44 &lt; SLH-DSA-SHA2-128s), then lower key indices.</p>
     *
     * @param publicKeys list of public keys (can be Ed25519, Keyless, SLH-DSA-SHA2-128s, ML-DSA-44, etc.)
     * @param signers list of signers (Ed25519, SLH-DSA-SHA2-128s, or ML-DSA-44 single-key accounts)
     * @param threshold minimum signatures required
     * @return MultiKeyAccount instance
     * @throws IllegalArgumentException if {@code threshold} is not in {@code 1..N}, N is not in
     *                                  {@code 1..32}, fewer than {@code threshold} signers are given,
     *                                  two signers share a key, or a signer's key is not in {@code publicKeys}
     */
    public static MultiKeyAccount fromPublicKeysAndSigners(
            List<PublicKey> publicKeys, 
            List<Account> signers, 
            int threshold) {
        
        // Validate inputs
        if (signers == null || publicKeys == null) {
            throw new IllegalArgumentException("Signers and public keys cannot be null");
        }
        if (publicKeys.isEmpty()) {
            throw new IllegalArgumentException("At least one public key is required");
        }
        if (signers.isEmpty()) {
            throw new IllegalArgumentException("At least one signer is required");
        }
        // Validates 1 <= threshold <= N <= 32 and that every key fits in an AnyPublicKey, so the
        // derived address always belongs to a MultiKey that aptos-core accepts.
        new MultiKeyPublicKey(publicKeys, threshold);
        if (signers.size() < threshold) {
            throw new IllegalArgumentException("Not enough signers: " + threshold + " of "
                    + publicKeys.size() + " signatures are required but only " + signers.size()
                    + " signer(s) were provided");
        }

        // Validate signers and find their indices
        List<Object[]> signersAndIndices = new ArrayList<>();
        boolean[] used = new boolean[publicKeys.size()];
        for (Account signer : signers) {
            if (!isSupportedSigner(signer)) {
                throw new IllegalArgumentException(
                        "Unsupported MultiKey signer: " + (signer == null ? "null" : signer.getClass().getName())
                                + ". Signers must be Ed25519, SLH-DSA-SHA2-128s, or ML-DSA-44 single-key accounts");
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
            if (used[index]) {
                throw new IllegalArgumentException(
                        "Duplicate signer: more than one signer has the public key at index " + index);
            }
            used[index] = true;
            signersAndIndices.add(new Object[]{signer, index});
        }

        // Sign with exactly `threshold` signers: aptos-core needs no more, and every extra
        // signature costs transaction size (2420 bytes for ML-DSA-44, 7856 bytes for SLH-DSA)
        // and signing time. Prefer smaller signatures (Ed25519 < ML-DSA-44 < SLH-DSA), then lower key indices.
        if (signersAndIndices.size() > threshold) {
            signersAndIndices.sort(Comparator
                    .comparingInt((Object[] pair) -> estimatedSignatureSize((Account) pair[0]))
                    .thenComparingInt(pair -> (Integer) pair[1]));
            signersAndIndices = new ArrayList<>(signersAndIndices.subList(0, threshold));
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
                || signer instanceof SlhDsaSha2128sAccount
                || signer instanceof MlDsa44Account;
    }

    private static int estimatedSignatureSize(Account signer) {
        if (signer instanceof SlhDsaSha2128sAccount) {
            return SlhDsaSha2128sSignature.LENGTH;
        }
        if (signer instanceof MlDsa44Account) {
            return MlDsa44Signature.LENGTH;
        }
        return Signature.LENGTH;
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
        byte[] txnBytes = transaction.bcsToBytes();
        // SignedTransaction = RawTransaction || TransactionAuthenticator::SingleSender(1 byte) || authenticator
        checkFitsInTransaction(txnBytes.length + 1);
        return new MultiKeyAuthenticator(publicKeys, signAll(signingMessage(txnBytes)), threshold, signerIndices);
    }

    /**
     * Signs a multi-agent or fee-payer message with every signer. Fails before signing if the
     * raw transaction plus this account's authenticator alone already exceed
     * {@link SignedTransaction#MAX_TRANSACTION_SIZE_BYTES}.
     */
    @Override
    public AccountAuthenticator signTransactionWithAuthenticator(RawTransactionWithData transaction) {
        // RawTransaction || TransactionAuthenticator variant (1 byte) || ... || this authenticator
        checkFitsInTransaction(transaction.getRawTransaction().bcsToBytes().length + 1);
        return signWithAuthenticator(transaction.signingMessage());
    }

    /**
     * Throws if a signed transaction made of {@code otherBytes} plus this account's authenticator
     * cannot fit in {@link SignedTransaction#MAX_TRANSACTION_SIZE_BYTES}. The authenticator size is
     * known exactly before signing, so over-sized transactions (e.g. many SLH-DSA signers, 7856
     * bytes each) are rejected without spending time on signing.
     */
    private void checkFitsInTransaction(int otherBytes) {
        long total = (long) otherBytes + authenticatorSize;
        if (total > SignedTransaction.MAX_TRANSACTION_SIZE_BYTES) {
            throw new IllegalArgumentException("Signed transaction would be at least " + total
                    + " bytes (MultiKey authenticator: " + authenticatorSize + " bytes for " + signers.size()
                    + " signature(s)), exceeding the maximum transaction size of "
                    + SignedTransaction.MAX_TRANSACTION_SIZE_BYTES + " bytes");
        }
    }

    /**
     * Not supported: a MultiKey account is controlled by its K-of-N {@link MultiKeyPublicKey}, and
     * a single {@link Signature} cannot satisfy it. (Previously this verified against the first
     * Ed25519 key only, accepting a signature from just one of the keys.) Verify each signer's
     * signature against the corresponding entry of {@link #getPublicKeys()} instead.
     *
     * @throws UnsupportedOperationException always
     */
    @Override
    public boolean verifySignature(byte[] message, Signature signature) {
        throw new UnsupportedOperationException(
                "MultiKeyAccount cannot verify a single Signature; verify each signer against getPublicKeys()");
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
        return signingMessage(transaction.bcsToBytes());
    }

    private static byte[] signingMessage(byte[] txnBytes) {
        // Match Ed25519Account.signTransaction: sha3("APTOS::RawTransaction") || BCS(RawTransaction)
        byte[] domain = "APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8);
        byte[] prefixHash = CryptoUtils.sha3_256(domain);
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

    /**
     * Returns the signers that sign (exactly {@link #getThreshold()} of them), sorted by ascending
     * index into {@link #getPublicKeys()}.
     */
    public List<Account> getSigners() {
        return signers;
    }

    /** Returns the account's public keys, in index order, as an unmodifiable list. */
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
