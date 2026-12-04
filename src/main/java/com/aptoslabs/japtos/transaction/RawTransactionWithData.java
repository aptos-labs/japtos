package com.aptoslabs.japtos.transaction;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.utils.CryptoUtils;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * The message signed by every signer of a multi-agent or fee-payer transaction, matching
 * aptos-core's {@code RawTransactionWithData} enum:
 * <ul>
 *   <li>variant 0 {@code MultiAgent { raw_txn, secondary_signer_addresses }}</li>
 *   <li>variant 1 {@code MultiAgentWithFeePayer { raw_txn, secondary_signer_addresses, fee_payer_address }}</li>
 * </ul>
 *
 * <p>The sender, every secondary signer and the fee payer all sign the same
 * {@link #signingMessage()}: {@code sha3_256("APTOS::RawTransactionWithData") || BCS(this)}.
 * Use {@link com.aptoslabs.japtos.account.Account#signTransactionWithAuthenticator(RawTransactionWithData)}
 * to sign and {@link SignedTransaction#multiAgent(RawTransactionWithData, com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator, List)}
 * or {@link SignedTransaction#feePayer(RawTransactionWithData, com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator, List, com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator)}
 * to assemble the signed transaction.</p>
 *
 * <p>Example (fee payer, no secondary signers):</p>
 * <pre>{@code
 * RawTransactionWithData data = RawTransactionWithData.feePayer(rawTx, List.of(), feePayer.getAccountAddress());
 * AccountAuthenticator senderAuth = sender.signTransactionWithAuthenticator(data);
 * AccountAuthenticator feePayerAuth = feePayer.signTransactionWithAuthenticator(data);
 * SignedTransaction signed = SignedTransaction.feePayer(data, senderAuth, List.of(), feePayerAuth);
 * }</pre>
 */
public final class RawTransactionWithData implements Serializable {
    /** Domain-separation salt for {@code RawTransactionWithData} signing messages. */
    public static final String SIGNING_SALT = "APTOS::RawTransactionWithData";
    /** BCS variant index of {@code MultiAgent}. */
    public static final int VARIANT_MULTI_AGENT = 0;
    /** BCS variant index of {@code MultiAgentWithFeePayer}. */
    public static final int VARIANT_MULTI_AGENT_WITH_FEE_PAYER = 1;

    private final int variant;
    private final RawTransaction rawTransaction;
    private final List<AccountAddress> secondarySignerAddresses;
    private final AccountAddress feePayerAddress;

    private RawTransactionWithData(int variant, RawTransaction rawTransaction,
                                   List<AccountAddress> secondarySignerAddresses, AccountAddress feePayerAddress) {
        this.variant = variant;
        this.rawTransaction = Objects.requireNonNull(rawTransaction, "rawTransaction");
        this.secondarySignerAddresses = List.copyOf(
                Objects.requireNonNull(secondarySignerAddresses, "secondarySignerAddresses"));
        this.feePayerAddress = feePayerAddress;
    }

    /**
     * Creates a {@code MultiAgent} message (variant 0).
     *
     * @param rawTransaction           the raw transaction
     * @param secondarySignerAddresses the secondary signers' addresses, in signing order
     */
    public static RawTransactionWithData multiAgent(RawTransaction rawTransaction,
                                                    List<AccountAddress> secondarySignerAddresses) {
        return new RawTransactionWithData(VARIANT_MULTI_AGENT, rawTransaction, secondarySignerAddresses, null);
    }

    /**
     * Creates a {@code MultiAgentWithFeePayer} message (variant 1).
     *
     * @param rawTransaction           the raw transaction
     * @param secondarySignerAddresses the secondary signers' addresses (may be empty)
     * @param feePayerAddress          the fee payer's address
     */
    public static RawTransactionWithData feePayer(RawTransaction rawTransaction,
                                                  List<AccountAddress> secondarySignerAddresses,
                                                  AccountAddress feePayerAddress) {
        return new RawTransactionWithData(VARIANT_MULTI_AGENT_WITH_FEE_PAYER, rawTransaction,
                secondarySignerAddresses, Objects.requireNonNull(feePayerAddress, "feePayerAddress"));
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(variant);
        rawTransaction.serialize(serializer);
        serializer.serializeU32AsUleb128(secondarySignerAddresses.size());
        for (AccountAddress address : secondarySignerAddresses) {
            serializer.serializeAccountAddress(address);
        }
        if (variant == VARIANT_MULTI_AGENT_WITH_FEE_PAYER) {
            serializer.serializeAccountAddress(feePayerAddress);
        }
    }

    /**
     * Returns the message every signer signs:
     * {@code sha3_256("APTOS::RawTransactionWithData") || BCS(RawTransactionWithData)}.
     */
    public byte[] signingMessage() {
        return CryptoUtils.signingMessage(SIGNING_SALT, bcsToBytes());
    }

    /** Returns {@link #VARIANT_MULTI_AGENT} or {@link #VARIANT_MULTI_AGENT_WITH_FEE_PAYER}. */
    public int getVariant() {
        return variant;
    }

    /** Returns whether this is a {@code MultiAgentWithFeePayer} message. */
    public boolean hasFeePayer() {
        return variant == VARIANT_MULTI_AGENT_WITH_FEE_PAYER;
    }

    public RawTransaction getRawTransaction() {
        return rawTransaction;
    }

    public List<AccountAddress> getSecondarySignerAddresses() {
        return secondarySignerAddresses;
    }

    /** Returns the fee payer address, or {@code null} for a {@code MultiAgent} message. */
    public AccountAddress getFeePayerAddress() {
        return feePayerAddress;
    }
}
