package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.account.Account;
import com.aptoslabs.japtos.account.Ed25519Account;
import com.aptoslabs.japtos.account.MlDsa44Account;
import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializer;
import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.MultiKeyAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.SingleKeyAuthenticator;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.Bip44Utils;
import com.aptoslabs.japtos.utils.CryptoUtils;
import com.aptoslabs.japtos.utils.HexUtils;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for FIPS 204 ML-DSA-44 post-quantum signatures.
 *
 * <p>On-chain wire constants: private key seed 32 bytes, public key 1,312 bytes, signature 2,420
 * bytes, AnyPublicKey variant 6, AnySignature variant 5, SingleKey AccountAuthenticator variant 2,
 * SingleSender TransactionAuthenticator variant 4.</p>
 */
class MlDsa44Test {
    private static final String SEED_32 =
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    private static final String EXPECTED_AUTH_KEY =
            "044c40b6eb07f92061b21e81ccad59af7431cc5c16f9d87cc4f4a38bf8831373";
    private static final String TEST_MNEMONIC =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    private static JsonObject vectorsRoot;
    private static String expectedPubHex;
    private static String expectedDeterministicSigHex;

    @BeforeAll
    static void loadVectors() throws Exception {
        try (InputStream in = MlDsa44Test.class.getResourceAsStream("/ml-dsa-44/ml_dsa_44_vectors.json")) {
            assertNotNull(in, "Missing fixture /ml-dsa-44/ml_dsa_44_vectors.json");
            vectorsRoot = JsonParser.parseString(new String(in.readAllBytes(), StandardCharsets.UTF_8))
                    .getAsJsonObject();
        }
        expectedPubHex = vectorsRoot.getAsJsonObject("seed_vector").get("public_key_hex").getAsString();
        expectedDeterministicSigHex = vectorsRoot.getAsJsonObject("signature_vector")
                .get("deterministic_signature_hex").getAsString();
    }

    private static MlDsa44PrivateKey fixedKey() {
        return MlDsa44PrivateKey.fromHex(SEED_32);
    }

    private static String sha256Hex(byte[] input) throws Exception {
        return HexUtils.bytesToHex(MessageDigest.getInstance("SHA-256").digest(input));
    }

    private static RawTransaction sampleRawTransaction(AccountAddress sender) {
        EntryFunctionPayload payload = new EntryFunctionPayload(
                new ModuleId(
                        AccountAddress.fromHex("0x0000000000000000000000000000000000000000000000000000000000000001"),
                        new Identifier("coin")),
                new Identifier("transfer"),
                List.of(),
                List.of(new TransactionArgument.U64(1L)));
        return new RawTransaction(sender, 0L, payload, 100000L, 100L, 1700000000L, 4L);
    }

    @Test
    @DisplayName("Keygen from 32-byte seed matches aptos-core ML-DSA-44 public key")
    void keygenVector() {
        assertEquals("ml-dsa-44", vectorsRoot.get("scheme").getAsString());
        MlDsa44PrivateKey priv = fixedKey();
        assertEquals(MlDsa44PrivateKey.LENGTH, priv.toBytes().length);
        assertEquals(SEED_32, priv.toHexString());
        assertEquals(expectedPubHex, priv.publicKey().toHexString());
        assertEquals("0x" + expectedPubHex, priv.publicKey().toString());
        assertEquals(MlDsa44PublicKey.LENGTH, priv.publicKey().toBytes().length);
        assertEquals(priv.publicKey(), MlDsa44PublicKey.fromHex("0x" + expectedPubHex));
        assertEquals(priv.publicKey(), MlDsa44PublicKey.fromHex(expectedPubHex));
    }

    @Test
    @DisplayName("Public sign() is hedged (randomized) while deterministic vector reproduces byte-for-byte")
    void hedgedAndDeterministicSigning() {
        JsonObject sigVec = vectorsRoot.getAsJsonObject("signature_vector");
        byte[] message = sigVec.get("message_utf8").getAsString().getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(HexUtils.hexToBytes(sigVec.get("message_hex").getAsString()), message);

        MlDsa44PrivateKey priv = fixedKey();
        MlDsa44PublicKey pub = priv.publicKey();

        // 1. Official aptos-core deterministic vector verifies and reproduces byte-for-byte.
        MlDsa44Signature vectorSig = MlDsa44Signature.fromHex(expectedDeterministicSigHex);
        assertEquals(MlDsa44Signature.LENGTH, vectorSig.toBytes().length);
        assertTrue(pub.verifySignature(message, vectorSig));
        assertEquals(expectedDeterministicSigHex, priv.signDeterministic(message).toHexString());

        // 2. Public sign() MUST be hedged: repeated signatures differ and both verify.
        MlDsa44Signature hedged1 = priv.sign(message);
        MlDsa44Signature hedged2 = priv.sign(message);
        assertEquals(MlDsa44Signature.LENGTH, hedged1.toBytes().length);
        assertEquals(MlDsa44Signature.LENGTH, hedged2.toBytes().length);
        assertTrue(pub.verifySignature(message, hedged1));
        assertTrue(pub.verifySignature(message, hedged2));
        assertNotEquals(hedged1, hedged2, "Public ML-DSA-44 signing must be hedged (randomized)");
        assertNotEquals(vectorSig, hedged1, "Public ML-DSA-44 signing must not be deterministic");

        // 3. Negative verification cases.
        assertFalse(pub.verifySignature("wrong message".getBytes(StandardCharsets.UTF_8), hedged1));
        assertFalse(pub.verifySignature(null, hedged1));
        assertFalse(pub.verifySignature(message, null));
        assertFalse(pub.verifySignature(message, Signature.fromBytes(new byte[Signature.LENGTH])));
    }

    @Test
    @DisplayName("Simulation dummy signature is 2,420 zero bytes, BCS-encodes cleanly, and fails verification")
    void simulationDummySignature() throws IOException {
        MlDsa44Signature dummy = MlDsa44Signature.getSimulationSignature();
        assertEquals(MlDsa44Signature.LENGTH, dummy.toBytes().length);
        assertArrayEquals(new byte[MlDsa44Signature.LENGTH], dummy.toBytes());

        byte[] dummyBcs = dummy.bcsToBytes();
        assertEquals(2 + MlDsa44Signature.LENGTH, dummyBcs.length);
        assertEquals((byte) 0xf4, dummyBcs[0]);
        assertEquals((byte) 0x12, dummyBcs[1]);
        assertEquals(dummy, MlDsa44Signature.deserialize(new Deserializer(dummyBcs)));

        AnySignature anyDummy = new AnySignature(dummy);
        assertEquals(AnySignature.VARIANT_ML_DSA_44, anyDummy.getVariant());
        byte[] anyDummyBcs = anyDummy.bcsToBytes();
        assertEquals(1 + 2 + MlDsa44Signature.LENGTH, anyDummyBcs.length);
        assertEquals(AnySignature.VARIANT_ML_DSA_44, anyDummyBcs[0]);
        assertEquals(anyDummy, AnySignature.deserialize(new Deserializer(anyDummyBcs)));

        MlDsa44PublicKey pub = fixedKey().publicKey();
        assertFalse(pub.verifySignature("hello aptos".getBytes(StandardCharsets.UTF_8), dummy));

        SingleKeyAuthenticator simAuth = new SingleKeyAuthenticator(pub, dummy);
        assertArrayEquals(pub.authKey().toBytes(), simAuth.getAuthenticationKey());
    }

    @Test
    @DisplayName("Invalid lengths and null inputs throw IllegalArgumentException")
    void invalidLengthsAndNullsThrow() {
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromBytes(new byte[1311]));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromBytes(new byte[1313]));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromBytes(null));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PublicKey.fromHex(null));

        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromBytes(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromBytes(new byte[33]));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromBytes(null));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromHex(null));
        assertThrows(IllegalArgumentException.class, () -> fixedKey().sign(null));

        assertThrows(IllegalArgumentException.class, () -> MlDsa44Signature.fromBytes(new byte[2419]));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44Signature.fromBytes(new byte[2421]));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44Signature.fromBytes(null));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44Signature.fromHex(null));
    }

    @Test
    @DisplayName("AIP-80 formatting, redacted toString, and strict/non-strict parsing")
    void aip80RoundTripAndStrictMode() {
        MlDsa44PrivateKey priv = fixedKey();
        String aip80 = priv.toAIP80String();
        assertEquals(vectorsRoot.getAsJsonObject("seed_vector").get("aip80_private_key").getAsString(), aip80);
        assertEquals("ml-dsa-44-priv-0x" + SEED_32, aip80);
        assertEquals("MlDsa44PrivateKey{<redacted>}", priv.toString());
        assertFalse(priv.toString().contains(SEED_32));
        assertFalse(priv.toString().contains(aip80));

        assertEquals(priv, MlDsa44PrivateKey.fromHex(aip80));
        assertEquals(priv, MlDsa44PrivateKey.fromHex("  " + aip80 + "  "));
        assertEquals(priv, MlDsa44PrivateKey.fromHex(aip80, true));
        assertEquals(priv, MlDsa44PrivateKey.fromHex("0x" + SEED_32));
        assertEquals(priv, MlDsa44PrivateKey.fromHex(SEED_32));

        // Strict mode rejects raw hex, 0x-only hex, missing 0x, uppercase 0X, whitespace, and wrong scheme prefix.
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromHex(SEED_32, true));
        assertThrows(IllegalArgumentException.class, () -> MlDsa44PrivateKey.fromHex("0x" + SEED_32, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex("ml-dsa-44-priv-" + SEED_32, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex("ml-dsa-44-priv-0X" + SEED_32, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex(" " + aip80, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex(aip80 + " ", true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex("  " + aip80 + "  ", true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex("ed25519-priv-0x" + SEED_32, true));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromHex("slh-dsa-sha2-128s-priv-0x" + SEED_32, true));
    }

    @Test
    @DisplayName("BCS serialize/deserialize round-trips for public key, private key, and signature")
    void bcsRoundTrips() throws IOException {
        MlDsa44PrivateKey priv = MlDsa44PrivateKey.generate();
        byte[] pkBytes = priv.publicKey().bcsToBytes();
        // ULEB128(1312) is 2 bytes (0xa0 0x0a) + 1312 public key bytes
        assertEquals(2 + MlDsa44PublicKey.LENGTH, pkBytes.length);
        assertEquals((byte) 0xa0, pkBytes[0]);
        assertEquals((byte) 0x0a, pkBytes[1]);
        assertEquals(priv.publicKey(), MlDsa44PublicKey.deserialize(new Deserializer(pkBytes)));

        byte[] skBytes = priv.bcsToBytes();
        // ULEB128(32) is 1 byte (0x20) + 32 seed bytes
        assertEquals(1 + MlDsa44PrivateKey.LENGTH, skBytes.length);
        assertEquals((byte) 0x20, skBytes[0]);
        assertEquals(priv, MlDsa44PrivateKey.deserialize(new Deserializer(skBytes)));

        MlDsa44Signature sig = priv.sign("hello aptos".getBytes(StandardCharsets.UTF_8));
        byte[] sigBytes = sig.bcsToBytes();
        // ULEB128(2420) is 2 bytes (0xf4 0x12) + 2420 signature bytes
        assertEquals(2 + MlDsa44Signature.LENGTH, sigBytes.length);
        assertEquals((byte) 0xf4, sigBytes[0]);
        assertEquals((byte) 0x12, sigBytes[1]);
        assertEquals(sig, MlDsa44Signature.deserialize(new Deserializer(sigBytes)));

        // Wrong lengths during BCS deserialization must throw IOException (not IllegalArgumentException).
        Serializer wrongPk = new Serializer();
        wrongPk.serializeBytes(new byte[32]);
        assertThrows(IOException.class,
                () -> MlDsa44PublicKey.deserialize(new Deserializer(wrongPk.toByteArray())));

        Serializer wrongAnyPk = new Serializer();
        wrongAnyPk.serializeU32AsUleb128(AnyPublicKey.VARIANT_ML_DSA_44);
        wrongAnyPk.serializeBytes(new byte[32]);
        assertThrows(IOException.class,
                () -> AnyPublicKey.deserialize(new Deserializer(wrongAnyPk.toByteArray())));

        Serializer wrongSk = new Serializer();
        wrongSk.serializeBytes(new byte[31]);
        assertThrows(IOException.class,
                () -> MlDsa44PrivateKey.deserialize(new Deserializer(wrongSk.toByteArray())));

        Serializer wrongSig = new Serializer();
        wrongSig.serializeBytes(new byte[64]);
        assertThrows(IOException.class,
                () -> MlDsa44Signature.deserialize(new Deserializer(wrongSig.toByteArray())));

        Serializer wrongAnyMlDsaSig = new Serializer();
        wrongAnyMlDsaSig.serializeU32AsUleb128(AnySignature.VARIANT_ML_DSA_44);
        wrongAnyMlDsaSig.serializeBytes(new byte[64]);
        assertThrows(IOException.class,
                () -> AnySignature.deserialize(new Deserializer(wrongAnyMlDsaSig.toByteArray())));

        // Oversized ULEB128 length prefix must throw IOException immediately without allocating.
        byte[] hugeLength = new byte[]{(byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, 0x07};
        assertThrows(IOException.class,
                () -> MlDsa44PublicKey.deserialize(new Deserializer(hugeLength)));
        assertThrows(IOException.class,
                () -> MlDsa44PrivateKey.deserialize(new Deserializer(hugeLength)));
        assertThrows(IOException.class,
                () -> MlDsa44Signature.deserialize(new Deserializer(hugeLength)));
    }

    @Test
    @DisplayName("AnyPublicKey variant 6 and AnySignature variant 5 serialize/deserialize")
    void anyPublicKeyAndAnySignatureVariants() throws IOException {
        MlDsa44PrivateKey priv = fixedKey();
        AnyPublicKey anyPk = new AnyPublicKey(priv.publicKey());
        assertEquals(AnyPublicKey.VARIANT_ML_DSA_44, anyPk.getVariant());
        assertEquals(6, AnyPublicKey.VARIANT_ML_DSA_44);
        assertEquals("06a00a" + expectedPubHex, anyPk.bcsToHex());
        assertEquals(1315, anyPk.bcsToBytes().length);

        AnyPublicKey decodedPk = AnyPublicKey.deserialize(new Deserializer(anyPk.bcsToBytes()));
        assertEquals(AnyPublicKey.VARIANT_ML_DSA_44, decodedPk.getVariant());
        assertEquals(priv.publicKey(), decodedPk.getPublicKey());
        assertEquals(anyPk, decodedPk);
        assertEquals(anyPk.hashCode(), decodedPk.hashCode());
        assertNotEquals(anyPk, new AnyPublicKey(Ed25519PrivateKey.generate().publicKey()));

        byte[] msg = "hello aptos".getBytes(StandardCharsets.UTF_8);
        MlDsa44Signature sig = priv.sign(msg);
        assertTrue(anyPk.verifySignature(msg, sig));

        AnySignature anySig = new AnySignature(sig);
        assertEquals(AnySignature.VARIANT_ML_DSA_44, anySig.getVariant());
        assertEquals(5, AnySignature.VARIANT_ML_DSA_44);
        byte[] sigWire = anySig.bcsToBytes();
        assertEquals(2423, sigWire.length);
        assertEquals(AnySignature.VARIANT_ML_DSA_44, sigWire[0]);
        assertEquals((byte) 0xf4, sigWire[1]);
        assertEquals((byte) 0x12, sigWire[2]);

        AnySignature decodedSig = AnySignature.deserialize(new Deserializer(sigWire));
        assertEquals(anySig, decodedSig);
        assertEquals(anySig.hashCode(), decodedSig.hashCode());
        String anySigStr = anySig.toString();
        assertTrue(anySigStr.contains("variant=5"));
        assertTrue(anySigStr.contains("length=2420"));
        assertTrue(anySigStr.length() < 128, "AnySignature.toString() should be shortened, got length " + anySigStr.length());
        assertFalse(anySigStr.contains(sig.toHexString()));
    }

    @Test
    @DisplayName("SingleKey authKey and accountAddress match aptos-core derivation")
    void authKeyAndAddressDerivation() {
        MlDsa44PublicKey pub = fixedKey().publicKey();
        assertEquals(EXPECTED_AUTH_KEY, pub.authKey().toHexString());
        assertEquals(EXPECTED_AUTH_KEY, pub.accountAddress().toHexString());
        assertEquals(pub.authKey(), new AnyPublicKey(pub).authKey());
        assertEquals(pub.accountAddress(), new AnyPublicKey(pub).accountAddress());
    }

    @Test
    @DisplayName("HD derivation matches all 3 mnemonic vectors and all 6 SLIP-0010 raw-seed vectors")
    void hdDerivationVectors() throws Exception {
        assertEquals("ML-DSA-44 seed", MlDsa44PrivateKey.SLIP_0010_SEED);
        assertEquals(Bip44Utils.ML_DSA_44_SEED, MlDsa44PrivateKey.SLIP_0010_SEED);

        // 6 SLIP-0010 raw-seed chain vectors (seed = 0x000102030405060708090a0b0c0d0e0f, key = "ML-DSA-44 seed")
        byte[] rawSeed = HexUtils.hexToBytes("000102030405060708090a0b0c0d0e0f");
        String[][] rawVectors = {
                {"m", "ac756033129f91856e7e6c5d02a250082b4bc06ca9c1fc0cbd2a4daf4b355c41"},
                {"m/0'", "6d00b54eedfac86da354a5573b962bffe5bd03ff5fcf08b1d1fca2f86a515902"},
                {"m/0'/1'", "d64f0f29c286773b984229e6b03e4485eea1b16ff4aaa9caedeab673028ca934"},
                {"m/0'/1'/2'", "873dd58e4fd6dbe62cf9ac035d6f721d441c6b83c9402d9aa0d3e3327e631fa3"},
                {"m/0'/1'/2'/2'", "592f13d4784e1065b2e8e14086e89f0e8ce296656be2f6d0b61ff6bb28bfdcd1"},
                {"m/0'/1'/2'/2'/1000000000'", "17f5ffd1d7d7bbd29e75401709f1628b2af6f269682350ed76fc3106a646b9e0"},
        };
        for (String[] v : rawVectors) {
            assertEquals(v[1], MlDsa44PrivateKey.fromDerivationPathInner(v[0], rawSeed).toHexString(),
                    "raw-seed vector path " + v[0]);
        }

        // 3 BIP-39 mnemonic vectors (mnemonic, path, seed_hex, pk_sha256, bcs_any_pk_sha256, address)
        String[][] mnemonicVectors = {
                {
                        "shoot island position soft burden budget tooth cruel issue economy destroy above",
                        "m/44'/637'/0'/0'/0'",
                        "2454d3a649286787b769583573cc7f309b18434f8766ce73496f252cb4fbd29f",
                        "f89ca2792432a15e84c85c5b54207a0e539ab04a9101689988ad485d48ec884a",
                        "897b5d661be224fdd6f44292d2220a57cad8802fdf0c778cd3278fd07ec42ef6",
                        "0x615700dfe38d7d9d81e8a7e812039a33fcbd5348d09c6bbcda4459c68d74764a"
                },
                {
                        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                        "m/44'/637'/0'/0'/0'",
                        "404486de6ad340c90f048b8d6fcf6ba9745acfde5fb36e02217ccbbd39341903",
                        "ed70463421cfd235a6bad1338a64de1dc45c8d0d68da053a3f6a7490c659a1c7",
                        "d31b349ee9647fc47991a3419f08043420dfbf3b4c8214c8190d26db589f341c",
                        "0x61077e18ad8425a66da02390aaba0ad8e45e557c7b62c3819cac395c75f5ac47"
                },
                {
                        "shoot island position soft burden budget tooth cruel issue economy destroy above",
                        "m/44'/637'/1'/0'/0'",
                        "ee1b24bc3da63f79e522f792419fcebd2a236a0c88e4800e197ef2c1a24d2666",
                        "fe94622a7c13625520ecdd1d3f1465b0dd54ac32cac152f99e9a0722aacbe665",
                        "4c8df1075010d9aec0c86993863fb0c2086c20f6623d0cb82db29d8386fe5d91",
                        "0x21b683818bf0dd39444ed9155643026c960c9ff334c3bc55e86a55be61937dac"
                }
        };
        for (String[] mv : mnemonicVectors) {
            MlDsa44Account direct = MlDsa44Account.createFromDerivationPath(mv[1], mv[0]);
            Account viaFactory = Account.fromDerivationPath(mv[1], mv[0], Account.SigningScheme.ML_DSA_44);
            assertInstanceOf(MlDsa44Account.class, viaFactory);
            for (MlDsa44Account acct : List.of(direct, (MlDsa44Account) viaFactory)) {
                assertEquals(mv[2], acct.getPrivateKey().toHexString(), "seed for " + mv[1]);
                assertEquals(mv[3], sha256Hex(acct.getPublicKey().toBytes()), "pk sha256 for " + mv[1]);
                assertEquals(mv[4], sha256Hex(new AnyPublicKey(acct.getPublicKey()).bcsToBytes()),
                        "bcs any pk sha256 for " + mv[1]);
                assertEquals(mv[5], acct.getAccountAddress().toString(), "address for " + mv[1]);
            }
        }

        // Strict hardened 5-segment path validation.
        assertEquals(
                MlDsa44PrivateKey.LENGTH,
                MlDsa44PrivateKey.fromDerivationPath("m/44'/637'/2147483647'/0'/0'", TEST_MNEMONIC)
                        .toBytes().length);

        for (String badPath : List.of(
                "",
                "m",
                "m/0'",
                "m/44'/637'/0'/0'",
                "m/44'/637'/0'/0'/0",
                "m/44'/637'/0'/0/0'",
                "m/44'/636'/0'/0'/0'",
                "m/44'/638'/0'/0'/0'",
                "m/44/637/0/0/0",
                "m/44'/637'/0'/0'/0'/0'",
                "m/44'/637'/-1'/0'/0'",
                "m/44'/637'/+1'/0'/0'",
                "m/44'/637'/0h/0'/0'",
                "m/44'/637'/00'/0'/0'",
                "m/44'/637'/01'/0'/0'",
                "m/44'/637'/0'/00'/0'",
                "m/44'/637'/0'/0'/00'",
                "m/44'/637'/2147483648'/0'/0'",
                "m/44'/637'/999999999999'/0'/0'")) {
            assertFalse(Bip44Utils.isValidHardenedPath(badPath),
                    "isValidHardenedPath should reject " + badPath);
            assertThrows(IllegalArgumentException.class,
                    () -> MlDsa44PrivateKey.fromDerivationPath(badPath, TEST_MNEMONIC),
                    "fromDerivationPath should reject " + badPath);
            assertThrows(IllegalArgumentException.class,
                    () -> Bip44Utils.deriveMlDsa44PrivateKey(badPath, TEST_MNEMONIC),
                    "deriveMlDsa44PrivateKey should reject " + badPath);
        }
        assertFalse(Bip44Utils.isValidGenericHardenedPath("m/00'"));
        assertFalse(Bip44Utils.isValidGenericHardenedPath("m/0'/01'"));
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44PrivateKey.fromDerivationPath(null, TEST_MNEMONIC));
        assertThrows(IllegalArgumentException.class,
                () -> Bip44Utils.deriveMlDsa44PrivateKeyFromSeed("invalid", rawSeed));
        assertThrows(IllegalArgumentException.class,
                () -> Bip44Utils.deriveMlDsa44PrivateKeyFromSeed("m/00'", rawSeed));
        assertThrows(IllegalArgumentException.class,
                () -> Bip44Utils.deriveMlDsa44PrivateKeyFromSeed("m/0'/01'", rawSeed));
        assertThrows(IllegalArgumentException.class,
                () -> Bip44Utils.deriveMlDsa44PrivateKeyFromSeed("m/2147483648'", rawSeed));
        assertThrows(IllegalArgumentException.class,
                () -> Bip44Utils.deriveMlDsa44PrivateKeyFromSeed("m", null));
        assertThrows(IllegalArgumentException.class,
                () -> Bip44Utils.deriveMlDsa44PrivateKeyFromSeed("m", new byte[0]));
    }

    @Test
    @DisplayName("ML-DSA-44 derivation normalizes valid BIP-39 mnemonics and rejects invalid ones without leaking phrases")
    void mlDsa44Bip39MnemonicValidation() {
        String path = "m/44'/637'/0'/0'/0'";
        String validMnemonic = "shoot island position soft burden budget tooth cruel issue economy destroy above";
        String messyMnemonic = "  SHOOT   ISLAND\tposition\nsoft burden budget tooth cruel issue economy destroy ABOVE  ";

        MlDsa44PrivateKey canonical = MlDsa44PrivateKey.fromDerivationPath(path, validMnemonic);
        MlDsa44PrivateKey normalized = MlDsa44PrivateKey.fromDerivationPath(path, messyMnemonic);
        assertEquals(canonical, normalized);

        String invalidChecksumMnemonic =
                "shoot island position soft burden budget tooth cruel issue economy destroy abandon";
        List<String> invalidMnemonics = Arrays.asList(
                null,
                "",
                "   ",
                invalidChecksumMnemonic,
                "shoot island position soft burden budget tooth cruel issue economy destroy notaword",
                "shoot island position soft burden budget tooth cruel issue economy destroy",
                "shoot island position soft burden budget tooth cruel issue economy destroy above abandon",
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art abandon"
        );

        for (String badMnemonic : invalidMnemonics) {
            IllegalArgumentException privEx = assertThrows(IllegalArgumentException.class,
                    () -> MlDsa44PrivateKey.fromDerivationPath(path, badMnemonic));
            assertEquals("Invalid BIP-39 mnemonic phrase", privEx.getMessage());

            IllegalArgumentException utilsEx = assertThrows(IllegalArgumentException.class,
                    () -> Bip44Utils.deriveMlDsa44PrivateKey(path, badMnemonic));
            assertEquals("Invalid BIP-39 mnemonic phrase", utilsEx.getMessage());

            IllegalArgumentException acctEx = assertThrows(IllegalArgumentException.class,
                    () -> MlDsa44Account.createFromDerivationPath(path, badMnemonic));
            assertEquals("Invalid BIP-39 mnemonic phrase", acctEx.getMessage());

            IllegalArgumentException factoryEx = assertThrows(IllegalArgumentException.class,
                    () -> Account.fromDerivationPath(path, badMnemonic, Account.SigningScheme.ML_DSA_44));
            assertEquals("Invalid BIP-39 mnemonic phrase", factoryEx.getMessage());

            for (IllegalArgumentException ex : List.of(privEx, utilsEx, acctEx, factoryEx)) {
                assertFalse(ex.getMessage().contains("shoot"));
                assertFalse(ex.getMessage().contains("notaword"));
                assertFalse(ex.getMessage().contains("abandon"));
            }
        }
    }

    @Test
    @DisplayName("SingleKeyAuthenticator, MlDsa44Account, and SignedTransaction wire format")
    void accountSingleKeyAuthenticatorAndSignedTransaction() throws Exception {
        MlDsa44Account account = MlDsa44Account.fromPrivateKey(fixedKey());
        assertEquals(EXPECTED_AUTH_KEY, account.getAccountAddress().toHexString());
        assertEquals(Account.SigningScheme.ML_DSA_44, account.getSigningScheme());
        assertEquals(fixedKey(), account.getPrivateKey());
        assertEquals("0x" + SEED_32, account.getPrivateKeyHex());
        assertEquals(fixedKey().toAIP80String(), account.getPrivateKeyAIP80String());
        assertEquals(fixedKey().publicKey().toString(), account.getPublicKeyHex());
        assertTrue(account.toString().contains("MlDsa44Account"));

        // fromPrivateKeyHex + custom rotated address
        assertEquals(account.getAccountAddress(),
                MlDsa44Account.fromPrivateKeyHex(fixedKey().toAIP80String()).getAccountAddress());
        AccountAddress rotated = AccountAddress.fromHex(
                "0x0000000000000000000000000000000000000000000000000000000000000042");
        MlDsa44Account rotatedAccount = MlDsa44Account.fromPrivateKey(fixedKey(), rotated);
        assertEquals(rotated, rotatedAccount.getAccountAddress());
        assertThrows(IllegalArgumentException.class,
                () -> MlDsa44Account.fromPrivateKey((MlDsa44PrivateKey) null));

        // Message signing and SingleKeyAuthenticator round-trip
        byte[] msg = "hello aptos".getBytes(StandardCharsets.UTF_8);
        AccountAuthenticator auth = account.signWithAuthenticator(msg);
        assertInstanceOf(SingleKeyAuthenticator.class, auth);
        SingleKeyAuthenticator singleAuth = (SingleKeyAuthenticator) auth;
        assertArrayEquals(account.getPublicKey().authKey().toBytes(), singleAuth.getAuthenticationKey());
        assertArrayEquals(account.getPublicKey().toBytes(), singleAuth.getPublicKey());
        assertEquals(MlDsa44Signature.LENGTH, singleAuth.getSignature().length);
        assertEquals(account.getPublicKey(), singleAuth.getPublicKeyObject());
        assertTrue(account.verifySignature(msg, singleAuth.getSignatureObject()));
        assertTrue(singleAuth.toString().contains("SingleKeyAuthenticator"));

        byte[] authBytes = singleAuth.bcsToBytes();
        assertEquals(SingleKeyAuthenticator.VARIANT_SINGLE_KEY, authBytes[0]);
        assertEquals(AnyPublicKey.VARIANT_ML_DSA_44, authBytes[1]);
        SingleKeyAuthenticator decodedAuth = SingleKeyAuthenticator.deserialize(new Deserializer(authBytes));
        assertEquals(singleAuth, decodedAuth);
        assertEquals(singleAuth.hashCode(), decodedAuth.hashCode());
        assertEquals(account.getPublicKey(), decodedAuth.getPublicKeyObject());
        assertEquals(singleAuth.getSignatureObject(), decodedAuth.getSignatureObject());

        // SingleKeyAuthenticator accepts pre-wrapped AnyPublicKey and rejects mismatched schemes
        SingleKeyAuthenticator wrappedAuth = new SingleKeyAuthenticator(
                new AnyPublicKey(account.getPublicKey()), singleAuth.getSignatureObject());
        assertArrayEquals(authBytes, wrappedAuth.bcsToBytes());

        Ed25519PrivateKey edPriv = Ed25519PrivateKey.generate();
        Ed25519PublicKey edPub = edPriv.publicKey();
        Signature edSig = edPriv.sign(msg);
        SlhDsaSha2128sPrivateKey slhPriv = SlhDsaSha2128sPrivateKey.generate();
        SlhDsaSha2128sSignature slhSig = SlhDsaSha2128sSignature.fromBytes(new byte[SlhDsaSha2128sSignature.LENGTH]);

        assertThrows(IllegalArgumentException.class,
                () -> new SingleKeyAuthenticator(edPub, singleAuth.getSignatureObject()));
        assertThrows(IllegalArgumentException.class,
                () -> new SingleKeyAuthenticator(account.getPublicKey(), edSig));
        assertThrows(IllegalArgumentException.class,
                () -> new SingleKeyAuthenticator(account.getPublicKey(), slhSig));
        assertThrows(IllegalArgumentException.class,
                () -> new SingleKeyAuthenticator(slhPriv.publicKey(), singleAuth.getSignatureObject()));

        Serializer mismatchedWire = new Serializer();
        mismatchedWire.serializeU32AsUleb128(SingleKeyAuthenticator.VARIANT_SINGLE_KEY);
        new AnyPublicKey(account.getPublicKey()).serialize(mismatchedWire);
        new AnySignature(edSig).serialize(mismatchedWire);
        assertThrows(IOException.class,
                () -> SingleKeyAuthenticator.deserialize(new Deserializer(mismatchedWire.toByteArray())));

        // Transaction flow: SignedTransaction wraps SingleKey in SingleSender (variant 4).
        RawTransaction raw = sampleRawTransaction(account.getAccountAddress());
        AccountAuthenticator txnAuth = account.signTransactionWithAuthenticator(raw);
        SignedTransaction signed = new SignedTransaction(raw, txnAuth);
        byte[] signedBytes = signed.bcsToBytes();
        byte[] rawBytes = raw.bcsToBytes();
        assertEquals(4, signedBytes[rawBytes.length]); // TransactionAuthenticator SingleSender
        assertEquals(2, signedBytes[rawBytes.length + 1]); // AccountAuthenticator SingleKey
        assertEquals(6, signedBytes[rawBytes.length + 2]); // AnyPublicKey ML-DSA-44
        assertInstanceOf(SingleKeyAuthenticator.class, signed.getAuthenticator());

        byte[] prefixHash = CryptoUtils.sha3_256("APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8));
        byte[] signingMessage = new byte[prefixHash.length + rawBytes.length];
        System.arraycopy(prefixHash, 0, signingMessage, 0, prefixHash.length);
        System.arraycopy(rawBytes, 0, signingMessage, prefixHash.length, rawBytes.length);
        assertTrue(account.verifySignature(signingMessage, ((SingleKeyAuthenticator) txnAuth).getSignatureObject()));
    }

    @Test
    @DisplayName("Account scheme-aware factories support ML-DSA-44")
    void accountFactoryMethods() {
        Account generated = Account.generate(Account.SigningScheme.ML_DSA_44);
        assertInstanceOf(MlDsa44Account.class, generated);
        byte[] msg = "hello aptos".getBytes(StandardCharsets.UTF_8);
        assertTrue(generated.verifySignature(msg, generated.sign(msg)));

        MlDsa44Account fromKey = Account.fromPrivateKey(fixedKey());
        assertEquals(EXPECTED_AUTH_KEY, fromKey.getAccountAddress().toHexString());
        AccountAddress custom = AccountAddress.fromHex(
                "0x0000000000000000000000000000000000000000000000000000000000000007");
        assertEquals(custom, Account.fromPrivateKey(fixedKey(), custom).getAccountAddress());

        String path = "m/44'/637'/0'/0'/0'";
        Account derived = Account.fromDerivationPath(path, TEST_MNEMONIC, Account.SigningScheme.ML_DSA_44);
        assertInstanceOf(MlDsa44Account.class, derived);
        assertEquals(
                MlDsa44Account.createFromDerivationPath(path, TEST_MNEMONIC).getAccountAddress(),
                derived.getAccountAddress());
        assertNotEquals(
                derived.getAccountAddress(),
                MlDsa44Account.createFromDerivationPath("m/44'/637'/0'/0'/1'", TEST_MNEMONIC)
                        .getAccountAddress());
    }

    @Test
    @DisplayName("MultiKeyAuthenticator serializes ML-DSA-44 public keys and signatures with variants 6 and 5")
    void multiKeyAuthenticatorSupportsMlDsa44() throws IOException {
        MlDsa44Account mlDsaAccount = MlDsa44Account.fromPrivateKey(fixedKey());
        Ed25519Account edAccount = Ed25519Account.generate();
        byte[] msg = "multikey ml-dsa-44".getBytes(StandardCharsets.UTF_8);

        MultiKeyAuthenticator auth = new MultiKeyAuthenticator(
                List.of(edAccount.getPublicKey(), mlDsaAccount.getPublicKey()),
                List.of(mlDsaAccount.sign(msg)),
                1,
                List.of(1));

        Serializer serializer = new Serializer();
        auth.serialize(serializer);
        byte[] bytes = serializer.toByteArray();

        Deserializer d = new Deserializer(bytes);
        assertEquals(3, d.deserializeUleb128AsU32());
        assertEquals(2, d.deserializeUleb128AsU32());
        assertEquals(AnyPublicKey.VARIANT_ED25519, d.deserializeUleb128AsU32());
        assertEquals(Ed25519PublicKey.LENGTH, d.deserializeBytes().length);
        AnyPublicKey decodedPk = AnyPublicKey.deserialize(d);
        assertEquals(AnyPublicKey.VARIANT_ML_DSA_44, decodedPk.getVariant());
        assertEquals(mlDsaAccount.getPublicKey(), decodedPk.getPublicKey());
        assertEquals((byte) 1, d.deserializeU8());
        assertEquals(1, d.deserializeUleb128AsU32());
        AnySignature decodedSig = AnySignature.deserialize(d);
        assertEquals(AnySignature.VARIANT_ML_DSA_44, decodedSig.getVariant());
        assertTrue(mlDsaAccount.verifySignature(msg, decodedSig.getSignature()));
        assertArrayEquals(new byte[]{0x40}, d.deserializeBytes());
        assertEquals(0, d.remaining());
    }

    @Test
    @DisplayName("equals and hashCode contracts for ML-DSA-44 key and signature types")
    void equalsAndHashCode() {
        MlDsa44PrivateKey privA = fixedKey();
        MlDsa44PrivateKey privB = MlDsa44PrivateKey.fromHex(SEED_32);
        MlDsa44PrivateKey privC = MlDsa44PrivateKey.generate();
        assertEquals(privA, privA);
        assertEquals(privA, privB);
        assertEquals(privA.hashCode(), privB.hashCode());
        assertNotEquals(privA, privC);
        assertNotEquals(privA, null);
        assertNotEquals(privA, "other");

        MlDsa44PublicKey pubA = privA.publicKey();
        MlDsa44PublicKey pubB = privB.publicKey();
        MlDsa44PublicKey pubC = privC.publicKey();
        assertEquals(pubA, pubA);
        assertEquals(pubA, pubB);
        assertEquals(pubA.hashCode(), pubB.hashCode());
        assertNotEquals(pubA, pubC);
        assertNotEquals(pubA, null);
        assertNotEquals(pubA, "other");

        byte[] msg = "eq".getBytes(StandardCharsets.UTF_8);
        MlDsa44Signature sigA = privA.signDeterministic(msg);
        MlDsa44Signature sigB = privB.signDeterministic(msg);
        assertEquals(sigA, sigB);
        assertEquals(sigA.hashCode(), sigB.hashCode());
    }
}
