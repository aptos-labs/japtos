package com.aptoslabs.japtos.transaction;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.utils.Logger;
import com.aptoslabs.japtos.types.TransactionPayload;

import java.io.IOException;
import java.util.List;

/**
 * Represents a raw transaction with a fee payer (sponsor) for gas fees.
 * This transaction type allows a third party to pay for the transaction's gas fees.
 */
public class RawTransactionWithFeePayer implements Serializable {
    private final RawTransaction rawTransaction;
    private final List<AccountAddress> secondarySignerAddresses;
    private final AccountAddress feePayerAddress;

    public RawTransactionWithFeePayer(RawTransaction rawTransaction, AccountAddress feePayerAddress) {
        this(rawTransaction, List.of(), feePayerAddress);
    }

    /**
     * Creates a sponsored transaction with secondary signers.
     *
     * @param rawTransaction           the raw transaction
     * @param secondarySignerAddresses the secondary signers' addresses, as signed (may be empty)
     * @param feePayerAddress          the fee payer's address
     */
    public RawTransactionWithFeePayer(RawTransaction rawTransaction,
                                      List<AccountAddress> secondarySignerAddresses,
                                      AccountAddress feePayerAddress) {
        this.rawTransaction = rawTransaction;
        this.secondarySignerAddresses = List.copyOf(secondarySignerAddresses);
        this.feePayerAddress = feePayerAddress;
    }

    public RawTransaction getRawTransaction() {
        return rawTransaction;
    }

    public List<AccountAddress> getSecondarySignerAddresses() {
        return secondarySignerAddresses;
    }

    public AccountAddress getFeePayerAddress() {
        return feePayerAddress;
    }

    public AccountAddress getSender() {
        return rawTransaction.getSender();
    }

    public long getSequenceNumber() {
        return rawTransaction.getSequenceNumber();
    }

    public TransactionPayload getPayload() {
        return rawTransaction.getPayload();
    }

    public long getMaxGasAmount() {
        return rawTransaction.getMaxGasAmount();
    }

    public long getGasUnitPrice() {
        return rawTransaction.getGasUnitPrice();
    }

    public long getExpirationTimestampSecs() {
        return rawTransaction.getExpirationTimestampSecs();
    }

    public long getChainId() {
        return rawTransaction.getChainId();
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        // Serialize as SimpleTransaction, or as MultiAgentTransaction if there are secondary signers
        // (matches TypeScript SDK format)
        // 1. Serialize the raw transaction
        rawTransaction.serialize(serializer);
        if (!secondarySignerAddresses.isEmpty()) {
            serializer.serializeU32AsUleb128(secondarySignerAddresses.size());
            for (AccountAddress address : secondarySignerAddresses) {
                serializer.serializeAccountAddress(address);
            }
        }
        // 2. Serialize boolean indicating fee payer is present
        serializer.serializeBool(true);
        // 3. Serialize the fee payer address
        serializer.serializeAccountAddress(feePayerAddress);
    }

    public byte[] bcsToBytes() {
        try {
            Serializer serializer = new Serializer();
            serialize(serializer);
            return serializer.toByteArray();
        } catch (IOException e) {
            Logger.error("Serialization failed for RawTransactionWithFeePayer", e);
            throw new RuntimeException("Serialization failed", e);
        }
    }
}

