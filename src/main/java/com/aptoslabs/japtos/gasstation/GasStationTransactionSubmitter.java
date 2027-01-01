package com.aptoslabs.japtos.gasstation;

import com.aptoslabs.japtos.client.HttpClient;
import com.aptoslabs.japtos.client.HttpClientImpl;
import com.aptoslabs.japtos.client.dto.PendingTransaction;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.transaction.RawTransactionWithFeePayer;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.TransactionSubmitter;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.TransactionAuthenticatorFeePayer;
import com.aptoslabs.japtos.transaction.authenticator.TransactionAuthenticatorMultiAgent;
import okhttp3.OkHttpClient;

import java.time.Duration;
import java.util.List;

/**
 * Implementation of TransactionSubmitter that uses the Gas Station API.
 * This allows transactions to be sponsored by a gas station fee payer.
 */
public class GasStationTransactionSubmitter implements TransactionSubmitter {
    private final GasStationClient client;
    private final AccountAddress feePayerAddress;

    /**
     * Constructs a GasStationTransactionSubmitter with a GasStationClient.
     *
     * @param client          the gas station client to use
     * @param feePayerAddress the address of the fee payer (gas sponsor)
     */
    public GasStationTransactionSubmitter(GasStationClient client, AccountAddress feePayerAddress) {
        this.client = client;
        this.feePayerAddress = feePayerAddress;
    }

    /**
     * Constructs a GasStationTransactionSubmitter with GasStationClientOptions.
     *
     * @param options         the options for creating the gas station client
     * @param feePayerAddress the address of the fee payer (gas sponsor)
     */
    public GasStationTransactionSubmitter(GasStationClientOptions options, AccountAddress feePayerAddress) {
        this.client = new GasStationClient(options);
        this.feePayerAddress = feePayerAddress;
    }

    /**
     * Constructs a GasStationTransactionSubmitter from the plugin settings of an
     * {@link com.aptoslabs.japtos.api.AptosConfig}.
     *
     * @param settings   the gas station settings
     * @param httpClient the HTTP client to use, or null for one with the settings' timeout
     */
    public GasStationTransactionSubmitter(GasStationSettings settings, HttpClient httpClient) {
        this(new GasStationClient(
                new GasStationClientOptions.Builder()
                        .apiKey(settings.getApiKey())
                        .baseUrl(settings.getEndpoint())
                        .maxRetries(settings.getMaxRetries())
                        .build(),
                httpClient != null ? httpClient : new HttpClientImpl(new OkHttpClient.Builder()
                        .connectTimeout(Duration.ofMillis(settings.getTimeoutMillis()))
                        .readTimeout(Duration.ofMillis(settings.getTimeoutMillis()))
                        .writeTimeout(Duration.ofMillis(settings.getTimeoutMillis()))
                        .callTimeout(Duration.ofMillis(settings.getTimeoutMillis()))
                        .build())), settings.getFeePayerAddress());
    }

    /**
     * Submits a signed transaction to the gas station for sponsorship.
     * The gas station will sponsor the transaction fees.
     *
     * <p>Every signer must have signed the {@code RawTransactionWithData.feePayer} message with this submitter's
     * fee payer address. To include secondary signers, pass a transaction from
     * {@link SignedTransaction#multiAgent}.</p>
     *
     * @param signedTransaction the signed transaction to submit
     * @return a pending transaction response containing the transaction hash
     * @throws IllegalStateException    if no fee payer address is configured
     * @throws IllegalArgumentException if the transaction names a different fee payer
     * @throws Exception                if the submission fails
     */
    @Override
    public PendingTransaction submitTransaction(SignedTransaction signedTransaction) throws Exception {
        List<AccountAddress> secondarySignerAddresses = List.of();
        List<AccountAuthenticator> secondarySigners = List.of();
        AccountAddress feePayer = feePayerAddress;
        if (signedTransaction.getTransactionAuthenticator() instanceof TransactionAuthenticatorMultiAgent multiAgent) {
            secondarySignerAddresses = multiAgent.getSecondarySignerAddresses();
            secondarySigners = multiAgent.getSecondarySigners();
        } else if (signedTransaction.getTransactionAuthenticator() instanceof TransactionAuthenticatorFeePayer signed) {
            secondarySignerAddresses = signed.getSecondarySignerAddresses();
            secondarySigners = signed.getSecondarySigners();
            if (feePayer != null && !feePayer.equals(signed.getFeePayerAddress())) {
                throw new IllegalArgumentException("The transaction was signed for fee payer "
                        + signed.getFeePayerAddress() + " but the gas station's is " + feePayer);
            }
            feePayer = signed.getFeePayerAddress();
        }
        if (feePayer == null) {
            throw new IllegalStateException("The gas station's fee payer address is not configured; "
                    + "set GasStationSettings.Builder.feePayerAddress");
        }

        // Wrap the transaction with fee payer information for serialization
        RawTransactionWithFeePayer txWithFeePayer = new RawTransactionWithFeePayer(
                signedTransaction.getRawTransaction(),
                secondarySignerAddresses,
                feePayer
        );

        // Submit the fee payer transaction
        GasStationClient.GasStationResponse response = client.signAndSubmitTransaction(
                txWithFeePayer,
                signedTransaction.getAuthenticator(),  // get the sender authenticator
                secondarySigners,
                null   // no recaptcha token
        );

        // Build PendingTransaction response from the gas station response
        PendingTransaction pendingTransaction = new PendingTransaction(response.getTransactionHash());

        return pendingTransaction;
    }

    /**
     * Gets the underlying GasStationClient.
     *
     * @return the gas station client
     */
    public GasStationClient getClient() {
        return client;
    }
}
