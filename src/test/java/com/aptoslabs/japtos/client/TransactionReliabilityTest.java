package com.aptoslabs.japtos.client;

import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.client.AptosClient.AptosClientException;
import com.aptoslabs.japtos.client.dto.Transaction;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.testutil.TsSdkVectors;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.SocketPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Submitting, waiting and balances against a node that misbehaves. */
@Timeout(30)
class TransactionReliabilityTest {

    private static final String COMMITTED =
            "{\"hash\":\"0xh\",\"success\":true,\"vm_status\":\"Executed successfully\",\"type\":\"user_transaction\"}";
    private static final String PENDING = "{\"hash\":\"0xh\",\"type\":\"pending_transaction\"}";
    private static final AccountAddress ONE = AccountAddress.fromHex("0x" + "0".repeat(63) + "1");

    private MockWebServer server;
    private AptosClient client;

    @BeforeEach
    void setUp() throws Exception {
        server = new MockWebServer();
        server.start();
        String url = server.url("").toString();
        client = new AptosClient(url.substring(0, url.length() - 1));
    }

    @AfterEach
    void tearDown() throws Exception {
        server.shutdown();
    }

    private static MockResponse response(int status, String body) {
        return new MockResponse().setResponseCode(status).setBody(body);
    }

    /** The {@code ed25519_sender} vector transaction. */
    private static SignedTransaction signed() throws Exception {
        Ed25519Account account = Ed25519Account.fromPrivateKeyHex("09".repeat(32));
        RawTransaction raw = new RawTransaction(account.getAccountAddress(), 7L, new EntryFunctionPayload(
                new ModuleId(ONE, new Identifier("aptos_account")), new Identifier("transfer"), List.of(), List.of(
                new TransactionArgument.AccountAddress(AccountAddress.fromHex("0x" + "0".repeat(61) + "b0b")),
                new TransactionArgument.U64(1000L))), 200000L, 100L, 1700000000L, 4L);
        return new SignedTransaction(raw, account.signTransactionWithAuthenticator(raw));
    }

    @ParameterizedTest
    @ValueSource(ints = {404, 408, 429, 500, 503})
    @DisplayName("waitForTransaction keeps polling after a temporary error")
    void waitRetries(int status) throws Exception {
        // OkHttp itself repeats a request once after a 408 or a 503 with Retry-After.
        server.enqueue(response(status, "temporary"));
        server.enqueue(response(200, PENDING));
        server.enqueue(response(200, COMMITTED));
        Transaction transaction = client.waitForTransaction("0xh");
        assertTrue(transaction.isSuccess());
        assertEquals(3, server.getRequestCount());
        assertEquals("/v1/transactions/by_hash/0xh", server.takeRequest().getPath());
    }

    @Test
    @DisplayName("waitForTransaction survives dropped connections")
    void waitRetriesConnectionErrors() throws Exception {
        server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY).setBody(COMMITTED));
        server.enqueue(response(200, COMMITTED));
        assertTrue(client.waitForTransaction("0xh").isSuccess());
    }

    @Test
    @DisplayName("waitForTransaction reports other 4xx errors at once")
    void waitRejected() {
        server.enqueue(response(400, "invalid hash"));
        AptosClientException e = assertThrows(AptosClientException.class, () -> client.waitForTransaction("bad"));
        assertTrue(e.getMessage().contains("400 invalid hash"), e.getMessage());
        assertEquals("bad", e.getTransactionHash());
        assertEquals(1, server.getRequestCount());
    }

    @Test
    @DisplayName("waitForTransaction stops at the timeout and reports the hash and last error")
    void waitTimeout() {
        for (int i = 0; i < 20; i++) {
            server.enqueue(response(i < 1 ? 404 : 503, "busy"));
        }
        long start = System.nanoTime();
        AptosClientException e = assertThrows(AptosClientException.class,
                () -> client.waitForTransaction("0xh", Duration.ofMillis(700)));
        long elapsed = (System.nanoTime() - start) / 1_000_000;
        assertTrue(elapsed >= 700 && elapsed < 3000, "took " + elapsed + " ms");
        assertEquals("0xh", e.getTransactionHash());
        assertTrue(e.getMessage().contains("0xh") && e.getMessage().contains("503 busy"), e.getMessage());
        assertTrue(server.getRequestCount() > 2);
    }

    @Test
    @DisplayName("The timeout also limits a request that hangs")
    void waitTimeoutDuringRequest() {
        for (int i = 0; i < 5; i++) {
            server.enqueue(new MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE));
        }
        long start = System.nanoTime();
        AptosClientException e = assertThrows(AptosClientException.class,
                () -> client.waitForTransaction("0xh", Duration.ofMillis(500)));
        long elapsed = (System.nanoTime() - start) / 1_000_000;
        assertTrue(elapsed < 4000, "took " + elapsed + " ms");
        assertNotNull(e.getCause());
    }

    @Test
    @DisplayName("waitForTransaction stops when the thread is interrupted")
    void waitInterrupted() {
        server.enqueue(response(404, "missing"));
        Thread.currentThread().interrupt();
        Exception e = assertThrows(Exception.class, () -> client.waitForTransaction("0xh"));
        assertFalse(e instanceof AptosClientException, e.toString());
        Thread.interrupted();
    }

    @Test
    @DisplayName("getTransactionHash matches the TypeScript SDK")
    void transactionHash() throws Exception {
        assertEquals(TsSdkVectors.get("ed25519_sender", "hash"), signed().getTransactionHash());
    }

    @Test
    @DisplayName("A submission with an unknown outcome succeeds if the node has the transaction")
    void submitAmbiguousFound() throws Exception {
        SignedTransaction signed = signed();
        String hash = signed.getTransactionHash();
        server.enqueue(response(502, "bad gateway"));
        server.enqueue(response(404, "not yet"));
        server.enqueue(response(200, "{\"hash\":\"" + hash + "\",\"type\":\"pending_transaction\"}"));
        assertEquals(hash, client.submitTransaction(signed).getHash());
        assertEquals("POST", server.takeRequest().getMethod());
        for (int i = 0; i < 2; i++) {
            assertEquals("GET /v1/transactions/by_hash/" + hash + " HTTP/1.1", server.takeRequest().getRequestLine());
        }
    }

    @Test
    @DisplayName("A dropped connection during submission is looked up, not reported as a failure")
    void submitConnectionLost() throws Exception {
        SignedTransaction signed = signed();
        String hash = signed.getTransactionHash();
        server.enqueue(response(202, "{\"hash\":\"" + hash + "\"}")
                .setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY));
        server.enqueue(response(200, "{\"hash\":\"" + hash + "\",\"type\":\"user_transaction\"}"));
        assertEquals(hash, client.submitTransaction(signed).getHash());
    }

    @Test
    @DisplayName("If the transaction is not found, the exception carries its hash and nothing is resent")
    void submitAmbiguousNotFound() throws Exception {
        SignedTransaction signed = signed();
        server.enqueue(response(503, "overloaded"));
        for (int i = 0; i < 3; i++) {
            server.enqueue(response(404, "not found"));
        }
        AptosClientException e = assertThrows(AptosClientException.class, () -> client.submitTransaction(signed));
        assertEquals(signed.getTransactionHash(), e.getTransactionHash());
        assertTrue(e.getMessage().contains("503 overloaded"), e.getMessage());
        int posts = 0;
        for (int i = server.getRequestCount(); i > 0; i--) {
            posts += "POST".equals(server.takeRequest().getMethod()) ? 1 : 0;
        }
        assertEquals(1, posts);
    }

    @Test
    @DisplayName("A rejected submission fails without a lookup")
    void submitRejected() throws Exception {
        server.enqueue(response(400, "SEQUENCE_NUMBER_TOO_OLD"));
        SignedTransaction signed = signed();
        AptosClientException e = assertThrows(AptosClientException.class, () -> client.submitTransaction(signed));
        assertTrue(e.getMessage().contains("SEQUENCE_NUMBER_TOO_OLD"));
        assertEquals(1, server.getRequestCount());
    }

    @Test
    @DisplayName("Balances above Long.MAX_VALUE are available as BigInteger")
    void largeBalance() throws Exception {
        String balance = "9223372036854775808"; // 2^63
        server.enqueue(response(200, balance));
        server.enqueue(response(200, balance));
        server.enqueue(response(200, "9223372036854775807"));
        assertEquals(new BigInteger(balance), client.getAccountBalance(ONE, "0xa"));
        AptosClientException e = assertThrows(AptosClientException.class,
                () -> client.getAccountCoinAmount(ONE, "0xa"));
        assertTrue(e.getMessage().contains(balance));
        assertEquals(Long.MAX_VALUE, client.getAccountCoinAmount(ONE, "0xa"));
    }
}
