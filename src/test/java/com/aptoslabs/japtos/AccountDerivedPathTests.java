package com.aptoslabs.japtos;

import com.aptoslabs.japtos.utils.Logger;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Test class for validating Account.fromDerivationPath functionality.
 *
 * <p>This test class validates that the BIP44 derivation path implementation
 * correctly derives Ed25519 accounts from mnemonic seed phrases according
 * to the Aptos standard (coin type 637).</p>
 *
 * <p>The test uses a known mnemonic and validates against pre-computed
 * public and private keys derived using the TypeScript SDK to ensure
 * compatibility across implementations.</p>
 */
class AccountDerivedPathTests {

    /**
     * Test mnemonic phrase used for derivation validation.
     * This mnemonic was used with the TypeScript SDK to generate the expected keys.
     */
    private static final String TEST_MNEMONIC = "defense balance boat index fatal book remain champion cushion city escape huge";

    /**
     * Expected public key derived from the test mnemonic at path m/44'/637'/0'/0'/0'.
     * This value was generated using the TypeScript SDK for validation.
     */
    private static final String EXPECTED_PUBLIC_KEY = "0x82b5212477e1ce276ea404f4d1143b88b0716a36faea88de942e2d816bbd5bb2";

    /**
     * Expected private key derived from the test mnemonic at path m/44'/637'/0'/0'/0'.
     * This value was generated using the TypeScript SDK for validation.
     * Note: The prefix "ed25519-priv-" is TypeScript SDK specific and not used in Java.
     */
    private static final String EXPECTED_PRIVATE_KEY = "0xb769d8ddc5973c5c92b785e155243b94af32267284161fcd85b63a0a47384c8c";

    /**
     * Standard BIP44 derivation path for the first Aptos account.
     * Format: m/44'/637'/account'/change'/address_index'
     * - 44' = BIP44 purpose
     * - 637' = Aptos coin type
     * - 0' = First account
     * - 0' = First change index
     * - 0' = First address index
     */
    private static final String DERIVATION_PATH = "m/44'/637'/0'/0'/0'";

    @Test
    @DisplayName("Derive account from mnemonic and path - should match TypeScript SDK results")
    void testFromDerivationPath() {
        Logger.info("=== Testing Account.fromDerivationPath ===");
        Logger.info("Mnemonic: " + TEST_MNEMONIC);
        Logger.info("Path: " + DERIVATION_PATH);

        // Derive account using our Java implementation
        Ed25519Account account = Account.fromDerivationPath(DERIVATION_PATH, TEST_MNEMONIC);

        assertNotNull(account, "Derived account should not be null");
        assertNotNull(account.getPublicKey(), "Public key should not be null");
        assertNotNull(account.getPrivateKey(), "Private key should not be null");
        assertNotNull(account.getAccountAddress(), "Account address should not be null");

        // Validate the derived keys match the expected values from TypeScript SDK
        String actualPublicKey = account.getPublicKey().toString();
        String actualPrivateKey = account.getPrivateKeyHex();

        Logger.info("Expected public key:  " + EXPECTED_PUBLIC_KEY);
        Logger.info("Actual public key:    " + actualPublicKey);
        Logger.info("Expected private key: " + EXPECTED_PRIVATE_KEY);
        Logger.info("Actual private key:   " + actualPrivateKey);
        Logger.info("Account address:      " + account.getAccountAddress());

        assertEquals(EXPECTED_PUBLIC_KEY, actualPublicKey,
                "Public key should match the TypeScript SDK derived value");
        assertEquals(EXPECTED_PRIVATE_KEY, actualPrivateKey,
                "Private key should match the TypeScript SDK derived value");

        // Verify the account properties
        assertEquals(Account.SigningScheme.ED25519, account.getSigningScheme(),
                "Should use ED25519 signing scheme");

        // Verify public key derivation consistency
        Ed25519PublicKey derivedPublicKey = account.getPrivateKey().publicKey();
        assertEquals(account.getPublicKey().toString(), derivedPublicKey.toString(),
                "Public key derived from private key should match account public key");

        Logger.info("✓ All validations passed!");
    }

    @Test
    @DisplayName("Test direct Ed25519PrivateKey.fromDerivationPath")
    void testPrivateKeyFromDerivationPath() {
        Logger.info("=== Testing Ed25519PrivateKey.fromDerivationPath ===");

        // Test direct private key derivation
        Ed25519PrivateKey privateKey = Ed25519PrivateKey.fromDerivationPath(DERIVATION_PATH, TEST_MNEMONIC);

        assertNotNull(privateKey, "Derived private key should not be null");
        assertEquals(EXPECTED_PRIVATE_KEY, "0x" + privateKey.toHexString(),
                "Private key should match expected value");

        // Verify public key derivation
        Ed25519PublicKey publicKey = privateKey.publicKey();
        assertEquals(EXPECTED_PUBLIC_KEY, publicKey.toString(),
                "Derived public key should match expected value");

        Logger.info("Private key: " + privateKey);
        Logger.info("Public key:  " + publicKey);
        Logger.info("✓ Direct private key derivation test passed!");
    }

    @Test
    @DisplayName("Test multiple derivation paths")
    void testMultipleDerivationPaths() {
        Logger.info("=== Testing Multiple Derivation Paths ===");

        // Test different account indices
        String[] paths = {
                "m/44'/637'/0'/0'/0'",  // First account, first address
                "m/44'/637'/0'/0'/1'",  // First account, second address
                "m/44'/637'/1'/0'/0'",  // Second account, first address
        };

        Ed25519Account[] accounts = new Ed25519Account[paths.length];

        for (int i = 0; i < paths.length; i++) {
            accounts[i] = Account.fromDerivationPath(paths[i], TEST_MNEMONIC);
            assertNotNull(accounts[i], "Account " + i + " should not be null");

            Logger.info("Path " + paths[i] + ":");
            Logger.info("  Public key: " + accounts[i].getPublicKey().toString());
            Logger.info("  Address:    " + accounts[i].getAccountAddress());
        }

        // Verify all accounts are different
        for (int i = 0; i < accounts.length; i++) {
            for (int j = i + 1; j < accounts.length; j++) {
                assertNotEquals(accounts[i].getPublicKey().toString(),
                        accounts[j].getPublicKey().toString(),
                        "Accounts " + i + " and " + j + " should have different public keys");
                assertNotEquals(accounts[i].getAccountAddress().toString(),
                        accounts[j].getAccountAddress().toString(),
                        "Accounts " + i + " and " + j + " should have different addresses");
            }
        }

        Logger.info("✓ Multiple derivation paths test passed!");
    }

    @Test
    @DisplayName("Test invalid derivation paths")
    void testInvalidDerivationPaths() {
        Logger.info("=== Testing Invalid Derivation Paths ===");

        String[] invalidPaths = {
                null,                    // Null path
                "m/44'/637'/0'/0'/0",    // Missing hardened marker on last component
                "m/44'/637'/0'/0/0",     // Missing hardened marker on last two components
                "m/44'/636'/0'/0'/0'",   // Wrong coin type
                "m/44/637'/0'/0'/0'",    // Missing hardened marker on purpose
                "m/44'/637'/-1'/0'/0'",  // Negative segment
                "m/44'/637'/+1'/0'/0'",  // Signed segment
                "m/44'/637'/0h/0'/0'",   // Non-apostrophe hardened marker
                "m/44'/637'/2147483648'/0'/0'", // Index >= 2^31
                "m/44'/637'",           // Too short
                "invalid/path",         // Completely invalid
                "",                     // Empty path
        };

        for (String invalidPath : invalidPaths) {
            Logger.info("Testing invalid path: " + invalidPath);

            Exception exception = assertThrows(IllegalArgumentException.class, () -> {
                Account.fromDerivationPath(invalidPath, TEST_MNEMONIC);
            }, "Should throw IllegalArgumentException for invalid path: " + invalidPath);

            Logger.info("  ✓ Correctly rejected: " + exception.getMessage());
        }

        Logger.info("✓ Invalid path validation test passed!");
    }

    @Test
    @DisplayName("Test deterministic derivation")
    void testDeterministicDerivation() {
        Logger.info("=== Testing Deterministic Derivation ===");

        // Derive the same account multiple times and verify consistency
        Ed25519Account account1 = Account.fromDerivationPath(DERIVATION_PATH, TEST_MNEMONIC);
        Ed25519Account account2 = Account.fromDerivationPath(DERIVATION_PATH, TEST_MNEMONIC);
        Ed25519Account account3 = Account.fromDerivationPath(DERIVATION_PATH, TEST_MNEMONIC);

        // All accounts should be identical
        assertEquals(account1.getPrivateKeyHex(), account2.getPrivateKeyHex(),
                "Private keys should be identical for same path and mnemonic");
        assertEquals(account1.getPublicKey().toString(), account2.getPublicKey().toString(),
                "Public keys should be identical for same path and mnemonic");
        assertEquals(account1.getAccountAddress().toString(), account2.getAccountAddress().toString(),
                "Account addresses should be identical for same path and mnemonic");

        assertEquals(account1.getPrivateKeyHex(), account3.getPrivateKeyHex(),
                "Private keys should be identical for same path and mnemonic (third derivation)");
        assertEquals(account1.getPublicKey().toString(), account3.getPublicKey().toString(),
                "Public keys should be identical for same path and mnemonic (third derivation)");
        assertEquals(account1.getAccountAddress().toString(), account3.getAccountAddress().toString(),
                "Account addresses should be identical for same path and mnemonic (third derivation)");

        Logger.info("Derived account consistently:");
        Logger.info("  Public key: " + account1.getPublicKey().toString());
        Logger.info("  Address:    " + account1.getAccountAddress());
        Logger.info("✓ Deterministic derivation test passed!");
    }
}
