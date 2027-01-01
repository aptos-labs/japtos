package com.aptoslabs.japtos.transaction;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.transaction.authenticator.*;
import com.aptoslabs.japtos.utils.CryptoUtils;
import com.aptoslabs.japtos.utils.HexUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Represents a signed Aptos transaction ready for submission to the blockchain.
 *
 * <p>A SignedTransaction combines a RawTransaction with its corresponding
 * cryptographic signature(s) and authentication information. This is the final
 * form of a transaction that can be submitted to the Aptos network for execution.</p>
 *
 * <p>The class supports multiple authentication schemes:</p>
 * <ul>
 *   <li><strong>Ed25519</strong> - Single signature using Ed25519 cryptography</li>
 *   <li><strong>MultiEd25519</strong> - Multi-signature with threshold requirements</li>
 *   <li><strong>SingleSender</strong> - SingleKey / MultiKey account authenticators</li>
 *   <li><strong>MultiAgent / FeePayer</strong> - via {@link #multiAgent} and {@link #feePayer},
 *       signed over {@link RawTransactionWithData#signingMessage()}</li>
 * </ul>
 *
 * <p>Transaction Flow:</p>
 * <ol>
 *   <li>Create a RawTransaction with all transaction parameters</li>
 *   <li>Sign the RawTransaction using appropriate private key(s)</li>
 *   <li>Create SignedTransaction with raw transaction + authenticator</li>
 *   <li>Serialize and submit to the Aptos network</li>
 *   <li>Network validates signature and executes transaction</li>
 * </ol>
 *
 * <p>The SignedTransaction implements BCS serialization to produce the canonical
 * byte representation that is transmitted to the blockchain network. The
 * serialization includes both the raw transaction data and the authentication
 * information required for signature verification.</p>
 *
 * <p>Example usage:</p>
 * <pre>{@code
 * // Create raw transaction
 * RawTransaction rawTx = new RawTransaction(sender, seqNum, payload, ...);
 *
 * // Sign with Ed25519 account
 * Ed25519Account account = // ... obtain account
 * AccountAuthenticator auth = account.signTransactionWithAuthenticator(rawTx);
 * SignedTransaction signedTx = new SignedTransaction(rawTx, auth);
 *
 * // Submit to network
 * byte[] txBytes = serializer.serialize(signedTx);
 * aptosClient.submitTransaction(txBytes);
 * }</pre>
 *
 * @see RawTransaction
 * @see AccountAuthenticator
 * @see Ed25519Authenticator
 * @see MultiEd25519Authenticator
 * @see Serializable
 * @since 1.0.0
 */
public class SignedTransaction implements Serializable {
    /**
     * Maximum BCS size of a signed transaction accepted by aptos-core
     * ({@code max_transaction_size_in_bytes}, 64 KiB).
     */
    public static final int MAX_TRANSACTION_SIZE_BYTES = 64 * 1024;

    private final RawTransaction rawTransaction;
    private final Serializable authenticator; // Can be either Ed25519 or MultiEd25519

    /**
     * Creates a new SignedTransaction with the specified raw transaction and authenticator.
     *
     * <p>This constructor converts the provided AccountAuthenticator into the appropriate
     * internal transaction authenticator format for serialization. It supports both
     * Ed25519 and MultiEd25519 authentication schemes.</p>
     *
     * @param rawTransaction the raw (unsigned) transaction to be signed
     * @param authenticator  the account authenticator containing signature and public key info
     * @throws IllegalArgumentException if the authenticator type is not supported
     */
    public SignedTransaction(RawTransaction rawTransaction, AccountAuthenticator authenticator) {
        this.rawTransaction = rawTransaction;
        // Extract the appropriate transaction authenticator from the AccountAuthenticator
        if (authenticator instanceof Ed25519Authenticator ed25519Auth) {
            this.authenticator = new TransactionAuthenticatorEd25519(
                    ed25519Auth.getPublicKeyObject(),
                    ed25519Auth.getSignatureObject()
            );
        } else if (authenticator instanceof MultiEd25519Authenticator multiAuth) {
            this.authenticator = new TransactionAuthenticatorMultiEd25519(
                    multiAuth.getPublicKeys(),
                    multiAuth.getMultiEd25519Signature(),
                    multiAuth.getThreshold()
            );
        } else if (authenticator instanceof MultiKeyAuthenticator multiKeyAuth) {
            // Wrap the AccountAuthenticator(MultiKey) inside TransactionAuthenticator.SingleSender(4)
            this.authenticator = new TransactionAuthenticatorSingleSender(multiKeyAuth);
        } else if (authenticator instanceof SingleKeyAuthenticator singleKeyAuth) {
            // Wrap the AccountAuthenticator(SingleKey) inside TransactionAuthenticator.SingleSender(4)
            this.authenticator = new TransactionAuthenticatorSingleSender(singleKeyAuth);
        } else {
            throw new IllegalArgumentException("Unsupported authenticator type: " + authenticator.getClass().getName());
        }
        checkSize();
    }

    private SignedTransaction(RawTransaction rawTransaction, Serializable transactionAuthenticator) {
        this.rawTransaction = rawTransaction;
        this.authenticator = transactionAuthenticator;
        checkSize();
    }

    /**
     * Rejects a transaction that aptos-core would refuse for exceeding
     * {@link #MAX_TRANSACTION_SIZE_BYTES}, with a clear message instead of a submission error.
     */
    private void checkSize() {
        int size = bcsToBytes().length;
        if (size > MAX_TRANSACTION_SIZE_BYTES) {
            throw new IllegalArgumentException("Signed transaction is " + size
                    + " bytes, exceeding the maximum transaction size of " + MAX_TRANSACTION_SIZE_BYTES + " bytes");
        }
    }

    /**
     * Assembles a multi-agent transaction (TransactionAuthenticator {@code MultiAgent}, variant 2).
     *
     * @param rawTransaction           the raw transaction
     * @param sender                   the sender's authenticator over the {@link RawTransactionWithData} message
     * @param secondarySignerAddresses the secondary signers' addresses, as signed
     * @param secondarySigners         the secondary signers' authenticators, in the same order
     * @return the signed transaction
     */
    public static SignedTransaction multiAgent(RawTransaction rawTransaction,
                                               AccountAuthenticator sender,
                                               List<AccountAddress> secondarySignerAddresses,
                                               List<AccountAuthenticator> secondarySigners) {
        return new SignedTransaction(rawTransaction,
                new TransactionAuthenticatorMultiAgent(sender, secondarySignerAddresses, secondarySigners));
    }

    /**
     * Assembles a multi-agent transaction from the {@code MultiAgent} message its signers signed.
     *
     * @param data             the {@link RawTransactionWithData#multiAgent} message
     * @param sender           the sender's authenticator
     * @param secondarySigners the secondary signers' authenticators, in
     *                         {@link RawTransactionWithData#getSecondarySignerAddresses()} order
     * @return the signed transaction
     * @throws IllegalArgumentException if {@code data} has a fee payer or the signer count is wrong
     */
    public static SignedTransaction multiAgent(RawTransactionWithData data,
                                               AccountAuthenticator sender,
                                               List<AccountAuthenticator> secondarySigners) {
        if (data.hasFeePayer()) {
            throw new IllegalArgumentException("RawTransactionWithData has a fee payer; use SignedTransaction.feePayer");
        }
        return multiAgent(data.getRawTransaction(), sender, data.getSecondarySignerAddresses(), secondarySigners);
    }

    /**
     * Assembles a fee-payer (sponsored) transaction (TransactionAuthenticator {@code FeePayer}, variant 3).
     *
     * @param rawTransaction           the raw transaction
     * @param sender                   the sender's authenticator over the {@link RawTransactionWithData} message
     * @param secondarySignerAddresses the secondary signers' addresses, as signed (may be empty)
     * @param secondarySigners         the secondary signers' authenticators, in the same order
     * @param feePayerAddress          the fee payer's address
     * @param feePayerSigner           the fee payer's authenticator over the same message
     * @return the signed transaction
     */
    public static SignedTransaction feePayer(RawTransaction rawTransaction,
                                             AccountAuthenticator sender,
                                             List<AccountAddress> secondarySignerAddresses,
                                             List<AccountAuthenticator> secondarySigners,
                                             AccountAddress feePayerAddress,
                                             AccountAuthenticator feePayerSigner) {
        return new SignedTransaction(rawTransaction, new TransactionAuthenticatorFeePayer(
                sender, secondarySignerAddresses, secondarySigners, feePayerAddress, feePayerSigner));
    }

    /**
     * Assembles a fee-payer transaction from the {@code MultiAgentWithFeePayer} message its signers signed.
     *
     * @param data             the {@link RawTransactionWithData#feePayer} message
     * @param sender           the sender's authenticator
     * @param secondarySigners the secondary signers' authenticators, in
     *                         {@link RawTransactionWithData#getSecondarySignerAddresses()} order
     * @param feePayerSigner   the fee payer's authenticator
     * @return the signed transaction
     * @throws IllegalArgumentException if {@code data} has no fee payer or the signer count is wrong
     */
    public static SignedTransaction feePayer(RawTransactionWithData data,
                                             AccountAuthenticator sender,
                                             List<AccountAuthenticator> secondarySigners,
                                             AccountAuthenticator feePayerSigner) {
        if (!data.hasFeePayer()) {
            throw new IllegalArgumentException("RawTransactionWithData has no fee payer; use SignedTransaction.multiAgent");
        }
        return feePayer(data.getRawTransaction(), sender, data.getSecondarySignerAddresses(), secondarySigners,
                data.getFeePayerAddress(), feePayerSigner);
    }

    /**
     * Serializes this SignedTransaction using BCS (Binary Canonical Serialization).
     *
     * <p>The serialization format includes:
     * <ol>
     *   <li>Raw transaction data (all transaction parameters)</li>
     *   <li>Transaction authenticator (signatures and public keys)</li>
     * </ol>
     *
     * <p>This serialized form is what gets submitted to the Aptos network.</p>
     *
     * @param serializer the BCS serializer to write to
     * @throws IOException if serialization fails
     */
    @Override
    public void serialize(Serializer serializer) throws IOException {
        rawTransaction.serialize(serializer);
        authenticator.serialize(serializer);
    }

    /**
     * Computes the hash by which the network identifies this transaction, without contacting a node.
     *
     * @return the transaction hash as a hex string with '0x' prefix
     */
    public String getTransactionHash() {
        byte[] prefix = CryptoUtils.sha3_256("APTOS::Transaction".getBytes(StandardCharsets.UTF_8));
        byte[] transaction = bcsToBytes();
        // BCS(Transaction::UserTransaction(SignedTransaction)), enum variant 0
        byte[] preimage = new byte[prefix.length + 1 + transaction.length];
        System.arraycopy(prefix, 0, preimage, 0, prefix.length);
        System.arraycopy(transaction, 0, preimage, prefix.length + 1, transaction.length);
        return "0x" + HexUtils.bytesToHex(CryptoUtils.sha3_256(preimage));
    }

    /**
     * Returns the raw transaction component of this signed transaction.
     *
     * <p>The raw transaction contains all the transaction parameters including
     * sender, sequence number, payload, gas parameters, expiration, and chain ID.</p>
     *
     * @return the raw transaction
     */
    public RawTransaction getRawTransaction() {
        return rawTransaction;
    }

    /**
     * Returns the account authenticator for this signed transaction.
     *
     * <p>The authenticator contains the cryptographic signatures and public key
     * information needed to verify the transaction's authenticity. This method
     * converts the internal transaction authenticator back to the standard
     * AccountAuthenticator interface for compatibility.</p>
     *
     * <p>For multi-agent and fee-payer transactions this is the sender's authenticator; use
     * {@link #getTransactionAuthenticator()} for the secondary and fee-payer signers.</p>
     *
     * @return the account authenticator containing signatures and public keys
     * @throws IllegalStateException if the internal authenticator type is unknown
     */
    public AccountAuthenticator getAuthenticator() {
        // Convert back to AccountAuthenticator for compatibility
        if (authenticator instanceof TransactionAuthenticatorEd25519 ed25519Auth) {
            return new Ed25519Authenticator(ed25519Auth.getPublicKey(), ed25519Auth.getSignature());
        } else if (authenticator instanceof TransactionAuthenticatorMultiEd25519 multiAuth) {
            return new MultiEd25519Authenticator(multiAuth.getPublicKeys(), multiAuth.getSignature(), multiAuth.getThreshold());
        } else if (authenticator instanceof TransactionAuthenticatorSingleSender singleSenderAuth) {
            // Return the inner AccountAuthenticator (e.g., MultiKeyAuthenticator)
            return singleSenderAuth.getSenderAuthenticator();
        } else if (authenticator instanceof TransactionAuthenticatorMultiAgent multiAgentAuth) {
            return multiAgentAuth.getSender();
        } else if (authenticator instanceof TransactionAuthenticatorFeePayer feePayerAuth) {
            return feePayerAuth.getSender();
        } else {
            throw new IllegalStateException("Unknown authenticator type: " + authenticator.getClass().getName());
        }
    }

    /**
     * Returns the TransactionAuthenticator exactly as serialized, e.g.
     * {@link TransactionAuthenticatorFeePayer} or {@link TransactionAuthenticatorSingleSender}.
     */
    public Serializable getTransactionAuthenticator() {
        return authenticator;
    }

    @Override
    public String toString() {
        return "SignedTransaction{" +
                "rawTransaction=" + rawTransaction +
                ", authenticator=" + authenticator +
                '}';
    }
} 