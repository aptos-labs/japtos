package com.aptoslabs.japtos.gasstation;

import com.aptoslabs.japtos.api.AptosConfig;

/**
 * Configuration options for the GasStationClient.
 */
public class GasStationClientOptions {
    private final AptosConfig.Network network;
    private final String apiKey;
    private final String baseUrl;
    private final String env;
    private final int maxRetries;

    public GasStationClientOptions(Builder builder) {
        this.network = builder.network != null ? builder.network : AptosConfig.Network.MAINNET;
        this.apiKey = builder.apiKey;
        this.baseUrl = builder.baseUrl;
        this.env = builder.env != null ? builder.env : "prod";
        this.maxRetries = builder.maxRetries;
    }

    public AptosConfig.Network getNetwork() {
        return network;
    }

    public String getApiKey() {
        return apiKey;
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    public String getEnv() {
        return env;
    }

    /**
     * Returns how often a request refused with HTTP 429 is repeated.
     */
    public int getMaxRetries() {
        return maxRetries;
    }

    /**
     * Builder for GasStationClientOptions
     */
    public static class Builder {
        private AptosConfig.Network network;
        private String apiKey;
        private String baseUrl;
        private String env;
        private int maxRetries = 0;

        public Builder network(AptosConfig.Network network) {
            this.network = network;
            return this;
        }

        public Builder apiKey(String apiKey) {
            this.apiKey = apiKey;
            return this;
        }

        public Builder baseUrl(String baseUrl) {
            this.baseUrl = baseUrl;
            return this;
        }

        public Builder env(String env) {
            this.env = env;
            return this;
        }

        /**
         * Sets how often to repeat a request that the gas station refused with HTTP 429 (default 0). Other
         * failures are never repeated, because the transaction may have been submitted.
         */
        public Builder maxRetries(int maxRetries) {
            if (maxRetries < 0) {
                throw new IllegalArgumentException("maxRetries cannot be negative");
            }
            this.maxRetries = maxRetries;
            return this;
        }

        public GasStationClientOptions build() {
            if (apiKey == null || apiKey.isEmpty()) {
                throw new IllegalArgumentException("API key is required");
            }
            return new GasStationClientOptions(this);
        }
    }
}
