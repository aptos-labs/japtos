package com.aptoslabs.japtos.utils;

import com.aptoslabs.japtos.api.AptosConfig;
import com.aptoslabs.japtos.transaction.RawTransaction;

/**
 * Configuration for Aptos network tests
 */
public class TestConfig {

    public static final AptosConfig.Network DEFAULT_NETWORK = resolveNetwork();

    private static AptosConfig.Network resolveNetwork() {
        String prop = System.getProperty("APTOS_NETWORK");
        if (prop != null) {
            try {
                return AptosConfig.Network.valueOf(prop.trim().toUpperCase());
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException(
                    "Invalid APTOS_NETWORK value: '" + prop + "'. Must be one of: MAINNET, TESTNET, DEVNET, LOCALNET", e);
            }
        }
        return AptosConfig.Network.TESTNET;
    }

    // Test amounts (1 APT = 100_000_000 octas).
    // Must exceed DEFAULT_MAX_GAS * DEFAULT_GAS_PRICE (2_000_000 * 100 = 200_000_000 octas = 2.0 APT).
    public static final String FUND_AMOUNT = "1000000000"; // 10 APT
    public static final long TRANSFER_AMOUNT = 1000000L;   // 0.01 APT
    public static final long SMALL_TRANSFER = 1000000L;    // 0.01 APT

    // Gas settings
    public static final long DEFAULT_MAX_GAS = RawTransaction.DEFAULT_MAX_GAS;
    public static final long DEFAULT_GAS_PRICE = RawTransaction.DEFAULT_GAS_PRICE;
    public static final long HIGH_GAS_LIMIT = 2_000_000L;
    public static final long LOW_GAS_LIMIT = 100_000L;

    // Timeouts
    public static final int FUNDING_DELAY_MS = 10000;

    // Aptos framework address
    public static final String APTOS_FRAMEWORK_ADDRESS = "0x0000000000000000000000000000000000000000000000000000000000000001";
} 