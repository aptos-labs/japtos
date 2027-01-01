package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.account.SingleKeyAccount;
import com.aptoslabs.japtos.testutil.TsSdkVectors;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

/** SingleKey addresses match the TypeScript SDK, and Ed25519 private keys accept AIP-80 strings. */
class KeyAddressTest {

    private static final String HEX = "01".repeat(32);

    @Test
    @DisplayName("A keyless public key has the SingleKey address")
    void keylessAddress() throws Exception {
        byte[] commitment = new byte[32];
        Arrays.fill(commitment, (byte) 5);
        KeylessPublicKey key = new KeylessPublicKey("https://accounts.google.com", commitment);
        assertEquals(TsSdkVectors.get("single_key", "keyless_bcs"), key.toHexString());
        String expected = TsSdkVectors.get("single_key", "keyless_address");
        assertEquals(expected, key.accountAddress().toString());
        assertEquals(expected, key.authKey().toString());
        assertEquals(expected, new AnyPublicKey(key).accountAddress().toString());
    }

    @Test
    @DisplayName("AnyPublicKey(Ed25519) has the SingleKey address, as SingleKeyAccount does")
    void anyEd25519Address() {
        Ed25519PrivateKey key = Ed25519PrivateKey.fromHex(HEX);
        AnyPublicKey any = new AnyPublicKey(key.publicKey());
        assertEquals(TsSdkVectors.get("single_key", "any_ed25519_address"), any.accountAddress().toString());
        assertEquals(SingleKeyAccount.fromPrivateKey(key).getAccountAddress(), any.accountAddress());
    }

    @Test
    @DisplayName("AIP-80 strings are accepted wherever an Ed25519 private key is imported from hex")
    void aip80() {
        Ed25519PrivateKey key = Ed25519PrivateKey.fromHex(HEX);
        String aip80 = "ed25519-priv-0x" + HEX;
        assertEquals(aip80, key.toAIP80String());
        assertEquals(key, Ed25519PrivateKey.fromHex(aip80));
        assertEquals(key, Ed25519PrivateKey.fromHex(aip80, true));
        assertEquals(key, Ed25519PrivateKey.fromHex("0x" + HEX));
        assertEquals(key, Ed25519Account.fromPrivateKeyHex(aip80).getPrivateKey());
        assertEquals(key, SingleKeyAccount.fromPrivateKeyHex(aip80).getPrivateKey());
        assertThrows(IllegalArgumentException.class, () -> Ed25519PrivateKey.fromHex("0x" + HEX, true));
    }

    @ParameterizedTest
    @ValueSource(strings = {"secp256k1-priv-0x", "ml-dsa-44-priv-0x", "slh-dsa-sha2-128s-priv-0x", "ed25519-pub-0x"})
    @DisplayName("AIP-80 strings of other key types are rejected")
    void aip80WrongType(String prefix) {
        assertThrows(IllegalArgumentException.class, () -> Ed25519PrivateKey.fromHex(prefix + HEX));
    }

    @Test
    @DisplayName("legacy = false is never silently turned into a legacy account")
    void legacyFlag() {
        Ed25519PrivateKey key = Ed25519PrivateKey.fromHex(HEX);
        assertThrows(IllegalArgumentException.class,
                () -> Account.generate(new Account.GenerateEd25519AccountArgs(false)));
        assertThrows(IllegalArgumentException.class, () -> Account.fromPrivateKey(
                new Account.CreateEd25519AccountFromPrivateKeyArgs(key, null, false)));
        assertNotNull(Account.generate(new Account.GenerateEd25519AccountArgs(true)));
        assertInstanceOf(SingleKeyAccount.class, Account.fromPrivateKey(
                new Account.CreateAccountFromPrivateKeyArgs(key, null, false)));
        SingleKeyAccount generated = SingleKeyAccount.generateSingleKey();
        assertEquals(generated.getAnyPublicKey().accountAddress(), generated.getAccountAddress());
    }
}
