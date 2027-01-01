package com.aptoslabs.japtos.utils;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** BIP-39 generation, validation and the recovery path for wallets made from invalid phrases. */
class MnemonicTest {

    private static final String PATH = "m/44'/637'/0'/0'/0'";
    private static final String VALID = "abandon ".repeat(11) + "about";

    @ParameterizedTest
    @CsvSource({
            // Official vectors: https://github.com/trezor/python-mnemonic/blob/master/vectors.json
            "00000000000000000000000000000000, abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f, legal winner thank year wave sausage worth useful legal winner thank yellow",
            "ffffffffffffffffffffffffffffffff, zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff, zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"})
    @DisplayName("entropyToMnemonic(byte[]) matches the BIP-39 vectors")
    void officialVectors(String entropy, String mnemonic) {
        assertEquals(mnemonic, Bip39Utils.entropyToMnemonic(HexUtils.hexToBytes(entropy)));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 8, 15, 17, 33, 36})
    @DisplayName("entropyToMnemonic(byte[]) rejects other entropy lengths")
    void invalidEntropy(int length) {
        assertThrows(IllegalArgumentException.class, () -> Bip39Utils.entropyToMnemonic(new byte[length]));
    }

    @Test
    @DisplayName("generateMnemonic returns distinct valid phrases of every strength")
    void generate() {
        for (int words = 12; words <= 24; words += 3) {
            String mnemonic = Bip39Utils.generateMnemonic(words * 32 / 3);
            assertEquals(words, mnemonic.split(" ").length);
            assertTrue(Bip39Utils.isValidMnemonic(mnemonic), mnemonic);
        }
        Set<String> phrases = new HashSet<>();
        for (int i = 0; i < 100; i++) {
            String mnemonic = Bip39Utils.generateMnemonic();
            assertEquals(12, mnemonic.split(" ").length);
            phrases.add(mnemonic);
        }
        assertEquals(100, phrases.size());
        for (int strength : new int[]{0, 64, 127, 129, 288}) {
            assertThrows(IllegalArgumentException.class, () -> Bip39Utils.generateMnemonic(strength));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "abandn abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", // typo
            "abandon about", "not a phrase", ""})
    @DisplayName("Ed25519 derivation rejects invalid phrases")
    void rejectsInvalid(String phrase) {
        assertThrows(IllegalArgumentException.class, () -> Ed25519Account.fromDerivationPath(PATH, phrase));
        assertThrows(IllegalArgumentException.class, () -> Account.fromDerivationPath(PATH, phrase));
        assertThrows(IllegalArgumentException.class, () -> Bip44Utils.derivePrivateKey(PATH, phrase));
    }

    @Test
    @DisplayName("Ed25519 derivation accepts a wrong checksum, with the same key as version 2.1.0")
    void acceptsWrongChecksum() {
        String phrase = "abandon ".repeat(11) + "abandon";
        String key = "cc87f52613a6bb7f5affc75d4d7ef180ba28b82a398820c6474823d00ab307da";
        assertFalse(Bip39Utils.isValidMnemonic(phrase));
        assertEquals(key, Ed25519Account.fromDerivationPath(PATH, phrase).getPrivateKey().toHexString());
        assertEquals(key, Account.fromDerivationPath(PATH, phrase).getPrivateKey().toHexString());
        assertEquals(key, HexUtils.bytesToHex(Bip44Utils.derivePrivateKey(PATH, phrase)));
    }

    @ParameterizedTest
    @CsvSource(quoteCharacter = '"', value = {
            // Keys derived by version 2.1.0 from invalid phrases
            "\"  Not  a real BIP-39 phrase \", a84bc7663deb7cf149c2b35ff9eeb7f7eed90f531b4c758be306355454248af9",
            "\"\u00e9t\u00e9 caf\u00e9\", 1c7d80d8774c7517194d6330e230519f4a0b7c71de5adc5210592d7a17cb4eb3",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon, cc87f52613a6bb7f5affc75d4d7ef180ba28b82a398820c6474823d00ab307da"})
    @DisplayName("The unchecked method still recovers wallets made from invalid phrases")
    void uncheckedRecovery(String phrase, String key) {
        assertEquals(key, Ed25519Account.fromDerivationPathUnchecked(PATH, phrase).getPrivateKey().toHexString());
    }

    @Test
    @DisplayName("Messy but valid phrases, including full-width characters, give the same key")
    void normalization() {
        byte[] expected = Bip44Utils.derivePrivateKey(PATH, VALID);
        assertArrayEquals(expected, Bip44Utils.derivePrivateKey(PATH, "  " + VALID.toUpperCase().replace(" ", " \t ")));
        assertArrayEquals(expected, Bip44Utils.derivePrivateKeyUnchecked(PATH, VALID));
        StringBuilder fullWidth = new StringBuilder();
        for (char c : VALID.toCharArray()) {
            fullWidth.append(c == ' ' ? '\u3000' : (char) (c + 0xFEE0));
        }
        assertArrayEquals(expected, Bip44Utils.derivePrivateKey(PATH, fullWidth.toString()));
    }

    @Test
    @DisplayName("mnemonicToSeed hashes the NFKD form, as BIP-39 requires")
    void seedUsesNfkd() {
        // PBKDF2-HMAC-SHA512(NFKD, "mnemonic", 2048), computed with Python's hashlib
        String expected = "1e0cb2b3e70de13f81ac9ff79b2104ea215c30addcf5c852d3822d099618e2ed"
                + "fbdf3c254326b672d0822ee8999a859817d25514eb4b4cdccf56360e5d8a116f";
        byte[] seed = Bip44Utils.mnemonicToSeed("\u00e9t\u00e9");
        assertEquals(expected, HexUtils.bytesToHex(seed));
        assertEquals(32, Bip44Utils.derivePrivateKeyFromSeed(PATH, seed).length);
        assertFalse(Arrays.equals(seed, new byte[64]));
        assertThrows(IllegalArgumentException.class, () -> Bip44Utils.derivePrivateKeyFromSeed("m/0", seed));
    }

    @Test
    @SuppressWarnings("deprecation")
    @DisplayName("The deprecated text version keeps its output")
    void deprecatedTextVersion() {
        assertEquals("defense balance boat index fatal book remain champion cushion city escape huge",
                Bip39Utils.entropyToMnemonic("9b4c9e83-a06e-4704-bc5f-b6a55d0dbb89"));
    }
}
