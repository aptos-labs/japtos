package com.aptoslabs.japtos.gasstation;

import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.account.MultiEd25519Account;
import com.aptoslabs.japtos.api.AptosConfig;
import com.aptoslabs.japtos.client.AptosClient;
import com.aptoslabs.japtos.client.dto.PendingTransaction;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.testutil.RecordingHttpClient;
import com.aptoslabs.japtos.testutil.TsSdkVectors;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.RawTransactionWithData;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.HexUtils;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** {@link GasStationSettings} route transactions through the gas station, with every signer. */
class GasStationPluginTest {

    private static final String SUCCESS = "{\"transactionHash\":\"0xfeed\"}";

    private final Ed25519Account k0 = account(1);
    private final Ed25519Account k1 = account(2);
    private final Ed25519Account k2 = account(3);
    private final MultiEd25519Account secondary = MultiEd25519Account.from(
            List.of(k1), List.of(k0.getPublicKey(), k1.getPublicKey(), k2.getPublicKey()), 1);
    private final MultiEd25519Account feePayer = MultiEd25519Account.from(
            List.of(k0, k2), List.of(k0.getPublicKey(), k1.getPublicKey(), k2.getPublicKey()), 2);
    private final Ed25519Account sender = account(9);
    private final RawTransaction raw = new RawTransaction(sender.getAccountAddress(), 7L, new EntryFunctionPayload(
            new ModuleId(AccountAddress.fromHex("0x" + "0".repeat(63) + "1"), new Identifier("aptos_account")),
            new Identifier("transfer"), List.of(), List.of(
            new TransactionArgument.AccountAddress(AccountAddress.fromHex("0x" + "0".repeat(61) + "b0b")),
            new TransactionArgument.U64(1000L))), 200000L, 100L, 1700000000L, 4L);

    private static Ed25519Account account(int fill) {
        return Ed25519Account.fromPrivateKeyHex(String.format("%02x", fill).repeat(32));
    }

    private static GasStationSettings.Builder settings(String endpoint) {
        return GasStationSettings.builder().apiKey("secret").endpoint(endpoint);
    }

    private static AptosClient client(GasStationSettings settings, RecordingHttpClient http) {
        AptosConfig.AptosConfigBuilder builder = AptosConfig.builder().fullnode("http://fullnode").plugin(settings);
        return new AptosClient((http == null ? builder : builder.client(http)).build());
    }

    private SignedTransaction simple() {
        RawTransactionWithData data = RawTransactionWithData.feePayer(raw, List.of(), feePayer.getAccountAddress());
        return new SignedTransaction(raw, sender.signWithAuthenticator(data.signingMessage()));
    }

    private static String bytes(JsonArray array) {
        byte[] bytes = new byte[array.size()];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) array.get(i).getAsInt();
        }
        return HexUtils.bytesToHex(bytes);
    }

    @Test
    @DisplayName("Transactions of a config with GasStationSettings go to the gas station")
    void pluginIsUsed() throws Exception {
        RecordingHttpClient http = new RecordingHttpClient().enqueue(200, SUCCESS);
        GasStationSettings settings = settings("https://gs.example/gs/v1/")
                .feePayerAddress(feePayer.getAccountAddress()).build();
        PendingTransaction pending = client(settings, http).submitTransaction(simple());

        assertEquals("0xfeed", pending.getHash());
        RecordingHttpClient.Request request = http.lastRequest();
        assertEquals("https://gs.example/gs/v1/api/transaction/signAndSubmit", request.url);
        assertEquals("Bearer secret", request.headers.get("Authorization"));
        JsonObject body = JsonParser.parseString(new String(request.byteBody, StandardCharsets.UTF_8)).getAsJsonObject();
        assertEquals(HexUtils.bytesToHex(raw.bcsToBytes()) + "01"
                        + HexUtils.bytesToHex(feePayer.getAccountAddress().toBytes()),
                bytes(body.getAsJsonArray("transactionBytes")));
        assertFalse(body.has("additionalSignersAuth"));
    }

    @Test
    @DisplayName("Secondary signers are sent in the TypeScript SDK's MultiAgentTransaction layout")
    void secondarySigners() throws Exception {
        RawTransactionWithData data = RawTransactionWithData.feePayer(
                raw, List.of(secondary.getAccountAddress()), feePayer.getAccountAddress());
        byte[] message = data.signingMessage();
        SignedTransaction multiAgent = SignedTransaction.multiAgent(raw, sender.signWithAuthenticator(message),
                List.of(secondary.getAccountAddress()), List.of(secondary.signWithAuthenticator(message)));
        SignedTransaction withFeePayer = SignedTransaction.feePayer(data, sender.signWithAuthenticator(message),
                List.of(secondary.signWithAuthenticator(message)), feePayer.signWithAuthenticator(message));

        for (SignedTransaction transaction : List.of(multiAgent, withFeePayer)) {
            RecordingHttpClient http = new RecordingHttpClient().enqueue(200, SUCCESS);
            client(settings("https://gs.example").feePayerAddress(feePayer.getAccountAddress()).build(), http)
                    .submitTransaction(transaction);
            JsonObject body = JsonParser.parseString(
                    new String(http.lastRequest().byteBody, StandardCharsets.UTF_8)).getAsJsonObject();
            assertEquals(TsSdkVectors.get("fee_payer", "submit_bytes"), bytes(body.getAsJsonArray("transactionBytes")));
            JsonArray additional = body.getAsJsonArray("additionalSignersAuth");
            assertEquals(1, additional.size());
            assertEquals(HexUtils.bytesToHex(secondary.signWithAuthenticator(message).bcsToBytes()),
                    bytes(additional.get(0).getAsJsonArray()));
        }
    }

    @Test
    @DisplayName("A missing or different fee payer is an error, and nothing is sent")
    void feePayerChecks() {
        RecordingHttpClient http = new RecordingHttpClient();
        assertThrows(IllegalStateException.class,
                () -> client(settings("https://gs.example").build(), http).submitTransaction(simple()));

        RawTransactionWithData data = RawTransactionWithData.feePayer(raw, List.of(), feePayer.getAccountAddress());
        byte[] message = data.signingMessage();
        SignedTransaction signed = SignedTransaction.feePayer(data, sender.signWithAuthenticator(message),
                List.of(), feePayer.signWithAuthenticator(message));
        assertThrows(IllegalArgumentException.class, () -> client(settings("https://gs.example")
                .feePayerAddress(k0.getAccountAddress()).build(), http).submitTransaction(signed));
        assertEquals(0, http.requestCount());
    }

    @Test
    @DisplayName("An explicit submitter takes precedence over the settings")
    void explicitSubmitter() {
        AptosConfig config = AptosConfig.builder().fullnode("http://fullnode")
                .plugin(settings("https://gs.example").build())
                .transactionSubmitter(transaction -> new PendingTransaction("0x1")).build();
        assertFalse(config.getTransactionSubmitter() instanceof GasStationTransactionSubmitter);
    }

    @Test
    @DisplayName("maxRetries repeats a rate-limited request, but never one that may have been processed")
    void retries() throws Exception {
        GasStationSettings settings = settings("https://gs.example")
                .feePayerAddress(feePayer.getAccountAddress()).maxRetries(1).build();
        RecordingHttpClient recovered = new RecordingHttpClient().enqueue(429, "slow down").enqueue(200, SUCCESS);
        assertEquals("0xfeed", client(settings, recovered).submitTransaction(simple()).getHash());

        RecordingHttpClient limited = new RecordingHttpClient().enqueue(429, "1").enqueue(429, "2").enqueue(200, SUCCESS);
        assertThrows(GasStationClient.GasStationClientException.class,
                () -> client(settings, limited).submitTransaction(simple()));
        assertEquals(2, limited.requestCount());

        RecordingHttpClient failing = new RecordingHttpClient().enqueue(503, "down").enqueue(200, SUCCESS);
        assertThrows(GasStationClient.GasStationClientException.class,
                () -> client(settings, failing).submitTransaction(simple()));
        assertEquals(1, failing.requestCount());
    }

    @Test
    @DisplayName("timeoutMillis limits the request")
    void timeout() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));
            server.start();
            GasStationSettings settings = settings(server.url("/gs").toString())
                    .feePayerAddress(feePayer.getAccountAddress()).timeoutMillis(300).build();
            long start = System.nanoTime();
            assertThrows(IOException.class, () -> client(settings, null).submitTransaction(simple()));
            assertTrue(System.nanoTime() - start < 5_000_000_000L);
        }
    }
}
