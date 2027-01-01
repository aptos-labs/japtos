package com.aptoslabs.japtos.testutil;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * Vectors generated with the Aptos TypeScript SDK ({@code @aptos-labs/ts-sdk}).
 *
 * <p>Inputs: Ed25519 private keys {@code 0x01..01}, {@code 0x02..02}, {@code 0x03..03} form the
 * MultiEd25519 key set ({@code sender_2_of_3}: signers 2 and 0; {@code sender_1_of_3_index_1}: signer 1),
 * and {@code 0x09..09} is the plain Ed25519 sender. The transaction is
 * {@code 0x1::aptos_account::transfer(0xb0b, 1000)} with sequence number 7, max gas 200000, gas price 100,
 * expiry 1700000000 and chain ID 4.</p>
 */
public final class TsSdkVectors {
    private TsSdkVectors() {
    }

    public static JsonObject load() {
        try (Reader reader = new InputStreamReader(Objects.requireNonNull(
                TsSdkVectors.class.getResourceAsStream("/multi-ed25519/ts_sdk_vectors.json")), StandardCharsets.UTF_8)) {
            return JsonParser.parseReader(reader).getAsJsonObject();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static String get(String vector, String field) {
        return load().getAsJsonObject(vector).get(field).getAsString();
    }
}
