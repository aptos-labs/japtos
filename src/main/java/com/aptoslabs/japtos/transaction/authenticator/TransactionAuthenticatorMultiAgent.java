package com.aptoslabs.japtos.transaction.authenticator;

import com.aptoslabs.japtos.bcs.Serializable;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * TransactionAuthenticator {@code MultiAgent} (variant 2): a sender plus secondary signers,
 * each of which signed the {@code RawTransactionWithData::MultiAgent} message.
 */
public class TransactionAuthenticatorMultiAgent implements Serializable {
    public static final int VARIANT_MULTI_AGENT = 2;

    private final AccountAuthenticator sender;
    private final List<AccountAddress> secondarySignerAddresses;
    private final List<AccountAuthenticator> secondarySigners;

    public TransactionAuthenticatorMultiAgent(AccountAuthenticator sender,
                                              List<AccountAddress> secondarySignerAddresses,
                                              List<AccountAuthenticator> secondarySigners) {
        this.sender = Objects.requireNonNull(sender, "sender");
        this.secondarySignerAddresses = List.copyOf(secondarySignerAddresses);
        this.secondarySigners = List.copyOf(secondarySigners);
        if (this.secondarySignerAddresses.size() != this.secondarySigners.size()) {
            throw new IllegalArgumentException("Got " + this.secondarySignerAddresses.size()
                    + " secondary signer addresses but " + this.secondarySigners.size() + " secondary signers");
        }
    }

    @Override
    public void serialize(Serializer serializer) throws IOException {
        serializer.serializeU32AsUleb128(VARIANT_MULTI_AGENT);
        sender.serialize(serializer);
        serializeSecondaries(serializer, secondarySignerAddresses, secondarySigners);
    }

    static void serializeSecondaries(Serializer serializer, List<AccountAddress> addresses,
                                     List<AccountAuthenticator> signers) throws IOException {
        serializer.serializeU32AsUleb128(addresses.size());
        for (AccountAddress address : addresses) {
            serializer.serializeAccountAddress(address);
        }
        serializer.serializeU32AsUleb128(signers.size());
        for (AccountAuthenticator signer : signers) {
            signer.serialize(serializer);
        }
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
}
