package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * TransactionAuthenticator {@code FeePayer} (variant 3): sender, secondary signers and fee payer,
 * each of which signed the {@code RawTransactionWithData::MultiAgentWithFeePayer} message.
 */
public class TransactionAuthenticatorFeePayer implements Serializable {
    public static final int VARIANT_FEE_PAYER = 3;

    private final AccountAuthenticator sender;
    private final List<AccountAddress> secondarySignerAddresses;
    private final List<AccountAuthenticator> secondarySigners;
    private final AccountAddress feePayerAddress;
    private final AccountAuthenticator feePayerSigner;

    public TransactionAuthenticatorFeePayer(AccountAuthenticator sender,
                                            List<AccountAddress> secondarySignerAddresses,
                                            List<AccountAuthenticator> secondarySigners,
                                            AccountAddress feePayerAddress,
                                            AccountAuthenticator feePayerSigner) {
        this.sender = Objects.requireNonNull(sender, "sender");
        this.secondarySignerAddresses = List.copyOf(secondarySignerAddresses);
        this.secondarySigners = List.copyOf(secondarySigners);
        this.feePayerAddress = Objects.requireNonNull(feePayerAddress, "feePayerAddress");
        this.feePayerSigner = Objects.requireNonNull(feePayerSigner, "feePayerSigner");
        if (this.secondarySignerAddresses.size() != this.secondarySigners.size()) {
            throw new IllegalArgumentException("Got " + this.secondarySignerAddresses.size()
                    + " secondary signer addresses but " + this.secondarySigners.size() + " secondary signers");
        }
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(VARIANT_FEE_PAYER);
        sender.serialize(serializer);
        TransactionAuthenticatorMultiAgent.serializeSecondaries(serializer, secondarySignerAddresses, secondarySigners);
        serializer.serializeAccountAddress(feePayerAddress);
        feePayerSigner.serialize(serializer);
    }

    public AccountAuthenticator getSender() {
        return sender;
    }

    public List<AccountAddress> getSecondarySignerAddresses() {
        return secondarySignerAddresses;
    }

    public List<AccountAuthenticator> getSecondarySigners() {
        return secondarySigners;
    }

    public AccountAddress getFeePayerAddress() {
        return feePayerAddress;
    }

    public AccountAuthenticator getFeePayerSigner() {
        return feePayerSigner;
    }
}
