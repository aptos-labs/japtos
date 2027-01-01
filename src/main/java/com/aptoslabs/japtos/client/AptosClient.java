package com.aptoslabs.japtos.client;

import com.aptoslabs.japtos.api.AptosConfig;
import com.aptoslabs.japtos.client.dto.*;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.Constants;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.TransactionSubmitter;
import com.aptoslabs.japtos.utils.Logger;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;

import java.io.IOException;
import java.math.BigInteger;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Main client for interacting with the Aptos blockchain.
 *
 * <p>This class provides a comprehensive interface for interacting with Aptos nodes,
 * including transaction submission, account information retrieval, and blockchain
 * state queries. It handles HTTP communication with Aptos fullnodes and indexers.</p>
 *
 * <p>The client supports both synchronous and asynchronous operations, with proper
 * error handling and response parsing. It uses BCS (Binary Canonical Serialization)
 * for transaction submission and JSON for most other operations.</p>
 *
 * <p>Designed by Aptos Labs.</p>
 *
 * @author @rrigoni
 * @since 1.0.0
 */
public class AptosClient {
    private static final Duration DEFAULT_WAIT_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration MAX_REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration FINAL_REQUEST_TIMEOUT = Duration.ofSeconds(1);
    private static final long INITIAL_POLL_DELAY_MS = 200;
    private static final long MAX_POLL_DELAY_MS = 2000;
    private static final int SUBMIT_LOOKUPS = 3;
    private static final long SUBMIT_LOOKUP_DELAY_MS = 500;

    private final AptosConfig config;
    private final Gson gson;
    private final TransactionSubmitter transactionSubmitter;

    /**
     * Constructs a new AptosClient with the specified configuration.
     *
     * @param config the configuration containing network settings and HTTP client
     */
    public AptosClient(AptosConfig config) {
        this.config = config;
        this.gson = new GsonBuilder().create();
        this.transactionSubmitter = config.getTransactionSubmitter();
        String networkInfo = config.getNetwork() != null ? config.getNetwork().name() : "CUSTOM";
        Logger.info("Japtos SDK v%s initialized [%s] - Support: %s", Constants.VERSION, networkInfo, Constants.GITHUB_REPO);
    }

    /**
     * Constructs a new AptosClient with the specified network.
     *
     * @param network the network to connect to (e.g., MAINNET, DEVNET, TESTNET, LOCALNET)
     */
    public AptosClient(AptosConfig.Network network) {
        this(AptosConfig.builder().network(network).build());
    }

    /**
     * Constructs a new AptosClient with a custom fullnode URL.
     *
     * @param fullnodeUrl the custom fullnode endpoint URL
     */
    public AptosClient(String fullnodeUrl) {
        this(AptosConfig.builder().fullnode(fullnodeUrl).build());
    }

    /**
     * Retrieves account information for the specified address.
     *
     * @param address the account address to query
     * @return the account information including sequence number and authentication key
     * @throws Exception if the account lookup fails or the address is invalid
     */
    public AccountInfo getAccount(AccountAddress address) throws Exception {
        String url = config.getFullnode() + "/v1/accounts/" + address.toString();
        Map<String, String> headers = getDefaultHeaders();

        HttpResponse response = config.getClient().get(url, headers);

        if (!response.isSuccessful()) {
            throw new AptosClientException("Failed to get account: " + response.getStatusCode() + " " + response.getBody());
        }

        return gson.fromJson(response.getBody(), AccountInfo.class);
    }

    /**
     * Retrieves current ledger information from the blockchain.
     *
     * @return the ledger information including chain ID, ledger version, and timestamp
     * @throws Exception if the ledger info request fails
     */
    public LedgerInfo getLedgerInfo() throws Exception {
        String url = config.getFullnode() + "/v1";
        Map<String, String> headers = getDefaultHeaders();

        HttpResponse response = config.getClient().get(url, headers);

        if (!response.isSuccessful()) {
            throw new AptosClientException("Failed to get ledger info: " + response.getStatusCode() + " " + response.getBody());
        }

        return gson.fromJson(response.getBody(), LedgerInfo.class);
    }

    /**
     * Submits a signed transaction to the Aptos blockchain.
     * If a pluggable TransactionSubmitter is configured, it will be used.
     * Otherwise, the transaction is submitted to the default fullnode endpoint.
     *
     * <p>The transaction is sent once. If the outcome is unknown (connection error, timeout or 5xx), it is
     * looked up by its hash: when the node has it, the submission succeeded and is returned as such. Otherwise
     * the exception carries the hash in {@link AptosClientException#getTransactionHash()}. The transaction may
     * still be committed, so check that hash before sending a replacement.</p>
     *
     * @param signedTransaction the complete signed transaction to submit
     * @return a pending transaction object containing the transaction hash
     * @throws Exception if the transaction submission fails
     */
    public PendingTransaction submitTransaction(SignedTransaction signedTransaction) throws Exception {
        // If a custom transaction submitter is configured (e.g., gas station), use it
        if (transactionSubmitter != null) {
            return transactionSubmitter.submitTransaction(signedTransaction);
        }

        // Otherwise, use the default submission to the fullnode
        String url = config.getFullnode() + "/v1/transactions";
        Map<String, String> headers = getDefaultHeaders();
        headers.put("Content-Type", "application/x.aptos.signed_transaction+bcs");

        byte[] transactionBytes = signedTransaction.bcsToBytes();

        String hash = signedTransaction.getTransactionHash();

        HttpResponse response;
        try {
            response = config.getClient().post(url, headers, transactionBytes);
        } catch (IOException e) {
            return findSubmitted(hash, e.toString(), e);
        }
        if (response.getStatusCode() >= 500 || response.getStatusCode() == 408) {
            return findSubmitted(hash, response.getStatusCode() + " " + response.getBody(), null);
        }
        if (!response.isSuccessful()) {
            throw new AptosClientException("Failed to submit transaction: " + response.getStatusCode() + " "
                    + response.getBody(), null, hash);
        }
        try {
            PendingTransaction pending = gson.fromJson(response.getBody(), PendingTransaction.class);
            if (pending != null && pending.getHash() != null) {
                return pending;
            }
            return findSubmitted(hash, "no transaction hash in the response", null);
        } catch (JsonParseException e) {
            return findSubmitted(hash, "unreadable response", e);
        }
    }

    /**
     * Resolves a submission whose outcome is unknown by looking up the transaction's hash.
     */
    private PendingTransaction findSubmitted(String hash, String reason, Exception cause) throws InterruptedException {
        Logger.warn("Submission of %s had no clear outcome (%s), looking it up", hash, reason);
        String url = config.getFullnode() + "/v1/transactions/by_hash/" + hash;
        for (int i = 0; i < SUBMIT_LOOKUPS && !Thread.currentThread().isInterrupted(); i++) {
            if (i > 0) {
                Thread.sleep(SUBMIT_LOOKUP_DELAY_MS);
            }
            try {
                HttpResponse response = config.getClient().get(url, getDefaultHeaders(), MAX_REQUEST_TIMEOUT);
                if (response.isSuccessful()) {
                    PendingTransaction found = gson.fromJson(response.getBody(), PendingTransaction.class);
                    if (found != null && hash.equals(found.getHash())) {
                        return found;
                    }
                }
            } catch (InterruptedException e) {
                throw e;
            } catch (Exception e) {
                Logger.debug("Lookup of %s failed: %s", hash, e.getMessage());
            }
        }
        throw new AptosClientException("Failed to submit transaction: " + reason + ". The outcome is unknown and "
                + "transaction " + hash + " was not found; it may still be committed, so check it before resubmitting.",
                cause, hash);
    }

    /**
     * Waits up to 30 seconds for a transaction to be committed to the blockchain.
     *
     * @param hash the transaction hash to wait for
     * @return the committed transaction details
     * @throws Exception if the transaction fails or times out
     * @see #waitForTransaction(String, Duration)
     */
    public Transaction waitForTransaction(String hash) throws Exception {
        return waitForTransaction(hash, DEFAULT_WAIT_TIMEOUT);
    }

    /**
     * Waits for a transaction to be committed to the blockchain.
     *
     * <p>A node that does not know the transaction yet (404), is rate limiting (429) or has a temporary problem
     * (408, 5xx, connection errors) is asked again until {@code timeout} has passed. The timeout includes the time
     * spent in requests; one last check, of at most a second, is made when it expires.</p>
     *
     * @param hash    the transaction hash to wait for
     * @param timeout how long to wait
     * @return the committed transaction details
     * @throws AptosClientException if the transaction failed, the node rejected the request, or the timeout
     *                              passed. {@link AptosClientException#getTransactionHash()} returns {@code hash}
     * @throws Exception            if the thread is interrupted or the HTTP client fails in another way
     */
    public Transaction waitForTransaction(String hash, Duration timeout) throws Exception {
        String url = config.getFullnode() + "/v1/transactions/by_hash/" + hash;
        long deadline = System.nanoTime() + timeout.toNanos();
        long delay = INITIAL_POLL_DELAY_MS;
        String lastError = null;
        Exception lastCause = null;

        while (true) {
            Duration remaining = Duration.ofNanos(deadline - System.nanoTime());
            boolean last = remaining.isNegative() || remaining.isZero();
            Duration requestTimeout = last ? FINAL_REQUEST_TIMEOUT
                    : remaining.compareTo(MAX_REQUEST_TIMEOUT) < 0 ? remaining : MAX_REQUEST_TIMEOUT;
            try {
                HttpResponse response = config.getClient().get(url, getDefaultHeaders(), requestTimeout);
                Logger.debug("Transaction %s: HTTP %d %s", hash, response.getStatusCode(), response.getBody());
                int status = response.getStatusCode();
                if (response.isSuccessful()) {
                    Transaction transaction = gson.fromJson(response.getBody(), Transaction.class);
                    if (transaction != null && !"pending_transaction".equals(transaction.getType())) {
                        if (!transaction.isSuccess()) {
                            throw new AptosClientException("Transaction failed with VM status: "
                                    + transaction.getVmStatus() + " (" + hash + ")", null, hash);
                        }
                        Logger.info("Transaction committed successfully");
                        return transaction;
                    }
                    lastError = "transaction is pending";
                } else if (status == 404 || status == 408 || status == 429 || status >= 500) {
                    lastError = status + " " + response.getBody();
                } else {
                    throw new AptosClientException("Failed to wait for transaction " + hash + ": " + status + " "
                            + response.getBody(), null, hash);
                }
                lastCause = null;
            } catch (IOException e) {
                if (Thread.currentThread().isInterrupted()) {
                    throw e;
                }
                lastError = e.toString();
                lastCause = e;
            }

            if (last) {
                throw new AptosClientException("Transaction timeout: " + hash + " was not committed within "
                        + timeout.toMillis() + " ms. Last result: " + lastError, lastCause, hash);
            }
            long remainingMs = Math.max(0, (deadline - System.nanoTime()) / 1_000_000 + 1);
            Thread.sleep(Math.min(delay, remainingMs));
            delay = Math.min(delay * 3 / 2, MAX_POLL_DELAY_MS);
        }
    }

    /**
     * Retrieves a transaction by its hash.
     *
     * @param hash the transaction hash to lookup
     * @return the transaction details
     * @throws Exception if the transaction lookup fails or hash is invalid
     */
    public Transaction getTransactionByHash(String hash) throws Exception {
        String url = config.getFullnode() + "/v1/transactions/by_hash/" + hash;
        Map<String, String> headers = getDefaultHeaders();

        HttpResponse response = config.getClient().get(url, headers);

        if (!response.isSuccessful()) {
            throw new AptosClientException("Failed to get transaction: " + response.getStatusCode() + " " + response.getBody());
        }

        return gson.fromJson(response.getBody(), Transaction.class);
    }

    /**
     * Creates default headers for API requests to Aptos nodes.
     *
     * @return a map containing standard headers for HTTP requests
     */
    private Map<String, String> getDefaultHeaders() {
        Map<String, String> headers = new HashMap<>();
        headers.put("Accept", "application/json");
        headers.put("User-Agent", "aptos-java-japtos/1.0.0");
        return headers;
    }

    /**
     * Gets the current Aptos configuration.
     *
     * @return the configuration object containing network settings
     */
    public AptosConfig getConfig() {
        return config;
    }

    /**
     * Retrieves the APT coin balance for the specified account.
     *
     * @param accountAddress the account address to query for APT balance
     * @return the APT balance in octas (smallest unit of APT)
     * @throws Exception if the balance lookup fails
     */
    public long getAccountCoinAmount(AccountAddress accountAddress) throws Exception {
        return getAccountCoinAmount(accountAddress, "0x1::aptos_coin::AptosCoin");
    }

    /**
     * Retrieves the balance of a specific token for the specified account.
     *
     * @param accountAddress the account address to query
     * @param assetType      the asset type identifier (e.g., "0x1::aptos_coin::AptosCoin")
     * @return the token balance in the smallest unit (octas for APT)
     * @throws AptosClientException if the balance does not fit in a {@code long}; see {@link #getAccountBalance}
     * @throws Exception            if the balance lookup fails
     */
    public long getAccountCoinAmount(AccountAddress accountAddress, String assetType) throws Exception {
        BigInteger balance = getAccountBalance(accountAddress, assetType);
        if (balance.bitLength() > 63) {
            throw new AptosClientException(
                    "Balance " + balance + " does not fit in a long; use getAccountBalance");
        }
        return balance.longValue();
    }

    /**
     * Retrieves the balance of a specific token for the specified account, whatever its size.
     *
     * @param accountAddress the account address to query
     * @param assetType      the asset type identifier (e.g., "0x1::aptos_coin::AptosCoin")
     * @return the token balance in the smallest unit (octas for APT)
     * @throws Exception if the balance lookup fails
     */
    public BigInteger getAccountBalance(AccountAddress accountAddress, String assetType) throws Exception {
        String url = config.getFullnode() + "/v1/accounts/" + accountAddress.toString() + "/balance/" + assetType;

        HttpResponse response = config.getClient().get(url, getDefaultHeaders());

        if (!response.isSuccessful()) {
            throw new AptosClientException("Failed to get account balance: " + response.getStatusCode() + " " + response.getBody());
        }
        try {
            return new BigInteger(String.valueOf(response.getBody()).trim());
        } catch (NumberFormatException e) {
            throw new AptosClientException("Unexpected balance response: " + response.getBody(), e);
        }
    }

    /**
     * Retrieves the next sequence number for an account.
     *
     * @param address the account address to get the sequence number for
     * @return the next sequence number for transactions
     * @throws Exception if the account lookup fails
     */
    public long getNextSequenceNumber(AccountAddress address) throws Exception {
        AccountInfo accountInfo = getAccount(address);
        return accountInfo.getSequenceNumber();
    }

    /**
     * Custom exception for AptosClient operations.
     *
     * <p>This exception is thrown when operations fail due to network issues,
     * invalid responses, or other client-related errors.</p>
     */
    public static class AptosClientException extends RuntimeException {
        private final String transactionHash;

        /**
         * Constructs a new AptosClientException with the specified message.
         *
         * @param message the detail message explaining the error
         */
        public AptosClientException(String message) {
            this(message, null, null);
        }

        /**
         * Constructs a new AptosClientException with the specified message and cause.
         *
         * @param message the detail message explaining the error
         * @param cause   the underlying cause of the exception
         */
        public AptosClientException(String message, Throwable cause) {
            this(message, cause, null);
        }

        /**
         * Constructs a new AptosClientException about a transaction.
         *
         * @param message         the detail message explaining the error
         * @param cause           the underlying cause of the exception, or null
         * @param transactionHash the hash of the transaction
         */
        public AptosClientException(String message, Throwable cause, String transactionHash) {
            super(message, cause);
            this.transactionHash = transactionHash;
        }

        /**
         * Returns the hash of the transaction that was being submitted or waited for, or null if the error is
         * not about a transaction.
         */
        public String getTransactionHash() {
            return transactionHash;
        }
    }
}


