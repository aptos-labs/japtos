package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519PublicKey;
import com.aptoslabs.japtos.core.crypto.MultiEd25519Signature;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiEd25519Authenticator;
import com.aptoslabs.japtos.utils.CryptoUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * MultiEd25519 (M-of-N, legacy scheme 1) account implementation for multi-signature transactions.
 *
 * <p>The account holds exactly {@code threshold} signers, and every signature it makes is a
 * {@link MultiEd25519Signature} by all of them.</p>
 */
public class MultiEd25519Account extends Account {
    private final List<Ed25519PrivateKey> privateKeys;
    private final List<Ed25519PublicKey> publicKeys;
    private final MultiEd25519PublicKey multiPublicKey;
    private final AccountAddress accountAddress;
    private final List<Integer> signerIndices;

    private MultiEd25519Account(List<Ed25519PrivateKey> privateKeys, List<Ed25519PublicKey> publicKeys, int threshold, List<Integer> signerIndices) {
        this.multiPublicKey = new MultiEd25519PublicKey(publicKeys, threshold);
        this.privateKeys = List.copyOf(privateKeys);
        this.publicKeys = multiPublicKey.getPublicKeys();
        this.signerIndices = List.copyOf(signerIndices);
        this.accountAddress = multiPublicKey.accountAddress();
    }

    /**
     * Creates an account from all of its private keys. The first {@code threshold} of them sign.
     *
     * @param privateKeys the private keys of every key in the account, in key order (1 to 32)
     * @param threshold   the number of signatures the account needs
     * @throws IllegalArgumentException if {@code threshold} is not between 1 and the number of keys
     */
    public static MultiEd25519Account fromPrivateKeys(List<Ed25519PrivateKey> privateKeys, int threshold) {
        List<Ed25519PublicKey> publicKeys = new ArrayList<>();
        for (Ed25519PrivateKey privateKey : privateKeys) {
            publicKeys.add(privateKey.publicKey());
        }
        if (threshold < 1 || threshold > privateKeys.size()) {
            throw new IllegalArgumentException(
                    "Threshold must be between 1 and " + privateKeys.size() + ", got: " + threshold);
        }
        List<Integer> indices = new ArrayList<>();
        for (int i = 0; i < threshold; i++) {
            indices.add(i);
        }
        return new MultiEd25519Account(privateKeys.subList(0, threshold), publicKeys, threshold, indices);
    }

    /**
     * Creates an account from its public keys and the signers available here.
     *
     * @param signers    exactly {@code threshold} different {@link Ed25519Account}s, in any order
     * @param publicKeys every public key in the account, in key order (1 to 32)
     * @param threshold  the number of signatures the account needs
     * @throws IllegalArgumentException if the signers, keys or threshold are invalid
     */
    public static MultiEd25519Account from(List<Account> signers, List<Ed25519PublicKey> publicKeys, int threshold) {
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
        if (signers.size() < threshold) {
            throw new IllegalArgumentException("Number of signers (" + signers.size()
                    + ") is below the threshold (" + threshold + ")");
        }
        if (publicKeys.size() == 0) {
            throw new IllegalArgumentException("At least one public key is required");
        }

        // Extract private keys and find their indices in the public keys array
        List<Ed25519PrivateKey> privateKeys = new ArrayList<>();
        List<Integer> signerIndices = new ArrayList<>();

        for (Account signer : signers) {
            if (signer instanceof Ed25519Account ed25519Account) {
                Ed25519PublicKey signerPublicKey = ed25519Account.getPublicKey();

                // Find the index of this signer's public key in the publicKeys array
                int index = findPublicKeyIndex(signerPublicKey, publicKeys);
                if (index == -1) {
                    throw new IllegalArgumentException(
                            "Signer's public key " + signerPublicKey.toString() +
                                    " not found in the provided public keys array"
                    );
                }

                if (signerIndices.contains(index)) {
                    throw new IllegalArgumentException("Duplicate signer " + signerPublicKey);
                }
                privateKeys.add(ed25519Account.getPrivateKey());
                signerIndices.add(index);
            } else {
                throw new IllegalArgumentException("All signers must be Ed25519Account instances");
            }
        }

        // Sort signers by their indices (ascending order) - this is critical for proper signing
        List<Object[]> signersAndIndices = new ArrayList<>();
        for (int i = 0; i < privateKeys.size(); i++) {
            signersAndIndices.add(new Object[]{privateKeys.get(i), signerIndices.get(i)});
        }

        // Sort by index (ascending)
        signersAndIndices.sort((a, b) -> Integer.compare((Integer) a[1], (Integer) b[1]));

        // Extract sorted private keys and indices
        List<Ed25519PrivateKey> sortedPrivateKeys = new ArrayList<>();
        List<Integer> sortedSignerIndices = new ArrayList<>();
        for (Object[] pair : signersAndIndices) {
            sortedPrivateKeys.add((Ed25519PrivateKey) pair[0]);
            sortedSignerIndices.add((Integer) pair[1]);
        }

        // Use the provided public keys directly
        return new MultiEd25519Account(sortedPrivateKeys, publicKeys, threshold, sortedSignerIndices);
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
     * Returns the first public key only.
     *
     * @deprecated This single key neither derives the account address nor verifies the account's signatures.
     * Use {@link #getMultiEd25519PublicKey()}.
     */
    @Deprecated
    @Override
    public Ed25519PublicKey getPublicKey() {
        return publicKeys.get(0);
    }

    /**
     * Returns the account's multi-signature public key, which derives its address and verifies its signatures.
     */
    public MultiEd25519PublicKey getMultiEd25519PublicKey() {
        return multiPublicKey;
    }

    @Override
    public boolean verifySignature(byte[] message, Signature signature) {
        return multiPublicKey.verifySignature(message, signature);
    }

    @Override
    public AccountAddress getAccountAddress() {
        return accountAddress;
    }

    @Override
    public SigningScheme getSigningScheme() {
        return SigningScheme.MULTI_ED25519;
    }

    @Override
    public AccountAuthenticator signWithAuthenticator(byte[] message) {
        return new MultiEd25519Authenticator(multiPublicKey, sign(message));
    }

    @Override
    public AccountAuthenticator signTransactionWithAuthenticator(RawTransaction transaction) throws Exception {
        return new MultiEd25519Authenticator(multiPublicKey, signTransaction(transaction));
    }

    /**
     * Signs a message with every signer of this account.
     *
     * @return one signature per signer, in key order, with the signer bitmap
     */
    @Override
    public MultiEd25519Signature sign(byte[] message) {
        List<Signature> signatures = new ArrayList<>();
        for (Ed25519PrivateKey privateKey : privateKeys) {
            signatures.add(privateKey.sign(message));
        }
        return MultiEd25519Signature.fromIndices(signatures, signerIndices);
    }

    @Override
    public MultiEd25519Signature signTransaction(RawTransaction transaction) throws Exception {
        // Match Ed25519Account.signTransaction: sha3("APTOS::RawTransaction") || BCS(RawTransaction)
        byte[] domain = "APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8);
        byte[] prefixHash = CryptoUtils.sha3_256(domain);
        byte[] txnBytes = transaction.bcsToBytes();
        byte[] signingMessage = new byte[prefixHash.length + txnBytes.length];
        System.arraycopy(prefixHash, 0, signingMessage, 0, prefixHash.length);
        System.arraycopy(txnBytes, 0, signingMessage, prefixHash.length, txnBytes.length);
        return sign(signingMessage);
    }

    /**
     * Returns the private keys that sign, in key order: {@code threshold} of them.
     */
    public List<Ed25519PrivateKey> getPrivateKeys() {
        return privateKeys;
    }

    public List<Ed25519PublicKey> getPublicKeys() {
        return publicKeys;
    }

    public int getThreshold() {
        return multiPublicKey.getThreshold();
    }

    /**
     * Returns the indices of the signing keys in {@link #getPublicKeys()}, ascending.
     */
    public List<Integer> getSignerIndices() {
        return signerIndices;
    }
}
