package com.aptoslabs.japtos.gasstation;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.plugin.PluginSettings;

/**
 * Settings for the Gas Station plugin.
 * This provides type-safe configuration for gas-sponsored transactions.
 *
 * <p>An {@link com.aptoslabs.japtos.api.AptosConfig} with these settings submits every transaction through the
 * gas station, unless it also has an explicit transaction submitter.</p>
 * 
 * <p>Example usage:</p>
 * <pre>{@code
 * GasStationSettings settings = GasStationSettings.builder()
 *     .apiKey("your-api-key")
 *     .endpoint("https://api.testnet.aptoslabs.com/gs/v1")
 *     .feePayerAddress(feePayerAddress)
 *     .build();
 * 
 * AptosConfig config = AptosConfig.builder()
 *     .network(Network.TESTNET)
 *     .plugin(settings)
 *     .build();
 * 
 * // Later retrieve settings
 * Optional<GasStationSettings> gsSettings = config.getPluginSettings("gas-station", GasStationSettings.class);
 * }</pre>
 */
public class GasStationSettings implements PluginSettings {
    
    public static final String PLUGIN_NAME = "gas-station";
    
    private final String apiKey;
    private final String endpoint;
    private final AccountAddress feePayerAddress;
    private final int timeoutMillis;
    private final int maxRetries;
    
    private GasStationSettings(Builder builder) {
        this.apiKey = builder.apiKey;
        this.endpoint = builder.endpoint;
        this.feePayerAddress = builder.feePayerAddress;
        this.timeoutMillis = builder.timeoutMillis;
        this.maxRetries = builder.maxRetries;
    }
    
    public static Builder builder() {
        return new Builder();
    }
    
    @Override
    public String getPluginName() {
        return PLUGIN_NAME;
    }
    
    public String getApiKey() {
        return apiKey;
    }
    
    public String getEndpoint() {
        return endpoint;
    }

    /**
     * Returns the gas station's fee payer address, or null if it was not set.
     */
    public AccountAddress getFeePayerAddress() {
        return feePayerAddress;
    }
    
    public int getTimeoutMillis() {
        return timeoutMillis;
    }
    
    public int getMaxRetries() {
        return maxRetries;
    }
    
    public static class Builder {
        private String apiKey;
        private String endpoint;
        private AccountAddress feePayerAddress;
        private int timeoutMillis = 30000; // 30 seconds default
        private int maxRetries = 3; // 3 retries default
        
        public Builder apiKey(String apiKey) {
            this.apiKey = apiKey;
            return this;
        }
        
        /**
         * Sets the gas station's base URL, for example {@code https://api.testnet.aptoslabs.com/gs/v1}.
         * {@code /api/transaction/signAndSubmit} is appended to it.
         */
        public Builder endpoint(String endpoint) {
            this.endpoint = endpoint;
            return this;
        }
        
        /**
         * Sets the address of the account that pays the gas fees. Senders sign it, so it is needed to submit
         * any transaction that does not name its fee payer itself.
         */
        public Builder feePayerAddress(AccountAddress feePayerAddress) {
            this.feePayerAddress = feePayerAddress;
            return this;
        }

        /**
         * Sets the longest time a request may take. Not used if the
         * {@link com.aptoslabs.japtos.api.AptosConfig} has its own HTTP client.
         */
        public Builder timeoutMillis(int timeoutMillis) {
            this.timeoutMillis = timeoutMillis;
            return this;
        }
        
        /**
         * Sets how often to repeat a request that the gas station refused with HTTP 429. Other failures are
         * never repeated, because the transaction may have been submitted.
         */
        public Builder maxRetries(int maxRetries) {
            this.maxRetries = maxRetries;
            return this;
        }
        
        public GasStationSettings build() {
            if (apiKey == null || apiKey.isEmpty()) {
                throw new IllegalArgumentException("API key is required");
            }
            if (endpoint == null || endpoint.isEmpty()) {
                throw new IllegalArgumentException("Endpoint is required");
            }
            return new GasStationSettings(this);
        }
    }
}

