package com.aptoslabs.japtos.api;

import com.aptoslabs.japtos.api.AptosConfig.Network;
import com.aptoslabs.japtos.testutil.RecordingHttpClient;
import com.aptoslabs.japtos.utils.LogLevel;
import com.aptoslabs.japtos.utils.Logger;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class NetworkChainIdTest {

    @Test
    @DisplayName("Mainnet and testnet have fixed chain IDs")
    void fixed() {
        assertEquals(1, Network.MAINNET.getChainId());
        assertEquals(2, Network.TESTNET.getChainId());
    }

    @Test
    @DisplayName("The devnet chain ID comes from the ledger info and is never guessed")
    void devnet() {
        RecordingHttpClient http = new RecordingHttpClient()
                .enqueue(503, "down").enqueue(200, "{}").enqueue(200, "{\"chain_id\":177,\"epoch\":\"1\"}");
        assertThrows(IllegalStateException.class, () -> Network.DEVNET.getChainId(http));
        assertThrows(IllegalStateException.class, () -> Network.DEVNET.getChainId(http));
        assertEquals(177, Network.DEVNET.getChainId(http));
        assertEquals("https://fullnode.devnet.aptoslabs.com/v1", http.lastRequest().url);
        assertEquals(177, Network.DEVNET.getChainId()); // remembered
    }

    @Test
    @DisplayName("The localnet fallback is not remembered")
    void localnet() {
        RecordingHttpClient http = new RecordingHttpClient().enqueue(500, "down").enqueue(200, "{\"chain_id\":9}")
                .enqueue(200, "{\"chain_id\":4}");
        assertEquals(4, Network.LOCALNET.getChainId(http));
        assertEquals(9, Network.LOCALNET.getChainId(http));
        assertEquals(4, Network.LOCALNET.getChainId(http));
    }

    @Test
    @DisplayName("Building a config changes the log level only if one was given")
    void logLevelIsKept() {
        LogLevel before = Logger.getLogLevel();
        try {
            Logger.setLogLevel(LogLevel.ERROR);
            AptosConfig.builder().network(Network.MAINNET).build();
            assertEquals(LogLevel.ERROR, Logger.getLogLevel());
            AptosConfig.builder().network(Network.MAINNET).logLevel(LogLevel.WARN).build();
            assertEquals(LogLevel.WARN, Logger.getLogLevel());
        } finally {
            Logger.setLogLevel(before);
        }
    }
}
