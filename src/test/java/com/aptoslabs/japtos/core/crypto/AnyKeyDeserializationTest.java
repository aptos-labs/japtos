package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.bcs.Deserializer;
import com.aptoslabs.japtos.bcs.Serializer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.*;

/**
 * BCS round-trip tests for {@link Ed25519PublicKey}, {@link AnyPublicKey} and {@link AnySignature}.
 */
class AnyKeyDeserializationTest {

    private static final Ed25519PrivateKey ED_KEY =
            Ed25519PrivateKey.fromHex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f");

    private static byte[] bcs(com.aptoslabs.japtos.bcs.Serializable value) {
        return value.bcsToBytes();
    }

    @Test
    @DisplayName("Ed25519PublicKey serialize/deserialize round-trips (length-prefixed)")
    void ed25519PublicKeyRoundTrip() throws IOException {
        Ed25519PublicKey pk = ED_KEY.publicKey();
        Serializer s = new Serializer();
        pk.serialize(s);
        byte[] bytes = s.toByteArray();
        assertEquals(33, bytes.length);
        assertEquals(0x20, bytes[0]);

        Deserializer d = new Deserializer(bytes);
        assertEquals(pk, Ed25519PublicKey.deserialize(d));
        assertEquals(0, d.remaining());
    }

    @Test
    @DisplayName("Ed25519PublicKey.deserialize rejects a wrong length prefix")
    void ed25519PublicKeyWrongLength() throws IOException {
        Serializer s = new Serializer();
        s.serializeBytes(new byte[31]);
        assertThrows(IOException.class, () -> Ed25519PublicKey.deserialize(new Deserializer(s.toByteArray())));
    }

    @Test
    @DisplayName("AnyPublicKey(Ed25519) round-trips and matches the aptos-core encoding")
    void anyPublicKeyEd25519RoundTrip() throws IOException {
        AnyPublicKey any = new AnyPublicKey(ED_KEY.publicKey());
        byte[] bytes = bcs(any);
        // aptos-core: AnyPublicKey::Ed25519 = 0x00 || 0x20 || pk
        assertEquals("0020" + "2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d",
                com.aptoslabs.japtos.utils.HexUtils.bytesToHex(bytes));

        Deserializer d = new Deserializer(bytes);
        AnyPublicKey decoded = AnyPublicKey.deserialize(d);
        assertEquals(0, d.remaining());
        assertEquals(any, decoded);
        assertEquals(AnyPublicKey.VARIANT_ED25519, decoded.getVariant());
        assertInstanceOf(Ed25519PublicKey.class, decoded.getPublicKey());
        assertArrayEquals(bytes, bcs(decoded));
    }

    @Test
    @DisplayName("AnyPublicKey(Keyless), AnyPublicKey(SLH-DSA), and AnyPublicKey(ML-DSA-44) round-trip")
    void anyPublicKeyOtherRoundTrips() throws IOException {
        byte[] commitment = new byte[32];
        for (int i = 0; i < commitment.length; i++) {
            commitment[i] = (byte) i;
        }
        AnyPublicKey keyless = new AnyPublicKey(new KeylessPublicKey("https://accounts.google.com", commitment));
        AnyPublicKey decodedKeyless = AnyPublicKey.deserialize(new Deserializer(bcs(keyless)));
        assertEquals(AnyPublicKey.VARIANT_KEYLESS, decodedKeyless.getVariant());
        assertArrayEquals(bcs(keyless), bcs(decodedKeyless));

        AnyPublicKey slh = new AnyPublicKey(SlhDsaSha2128sPublicKey.fromHex(
                "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c"));
        AnyPublicKey decodedSlh = AnyPublicKey.deserialize(new Deserializer(bcs(slh)));
        assertEquals(slh, decodedSlh);
        assertArrayEquals(bcs(slh), bcs(decodedSlh));

        AnyPublicKey mlDsa = new AnyPublicKey(MlDsa44PrivateKey.generate().publicKey());
        AnyPublicKey decodedMlDsa = AnyPublicKey.deserialize(new Deserializer(bcs(mlDsa)));
        assertEquals(AnyPublicKey.VARIANT_ML_DSA_44, decodedMlDsa.getVariant());
        assertEquals(mlDsa, decodedMlDsa);
        assertArrayEquals(bcs(mlDsa), bcs(decodedMlDsa));
    }

    @Test
    @DisplayName("AnySignature(Ed25519) and AnySignature(ML-DSA-44) round-trip")
    void anySignatureEd25519RoundTrip() throws IOException {
        AnySignature sig = new AnySignature(ED_KEY.sign("hello".getBytes()));
        byte[] bytes = bcs(sig);
        Deserializer d = new Deserializer(bytes);
        AnySignature decoded = AnySignature.deserialize(d);
        assertEquals(0, d.remaining());
        assertEquals(sig, decoded);
        assertArrayEquals(bytes, bcs(decoded));

        AnySignature mlDsaSig = new AnySignature(MlDsa44PrivateKey.generate().sign("hello".getBytes()));
        byte[] mlDsaBytes = bcs(mlDsaSig);
        Deserializer d2 = new Deserializer(mlDsaBytes);
        AnySignature decodedMlDsa = AnySignature.deserialize(d2);
        assertEquals(0, d2.remaining());
        assertEquals(AnySignature.VARIANT_ML_DSA_44, decodedMlDsa.getVariant());
        assertEquals(mlDsaSig, decodedMlDsa);
        assertArrayEquals(mlDsaBytes, bcs(decodedMlDsa));
    }

    @ParameterizedTest(name = "AnyPublicKey variant {0} -> {1}")
    @CsvSource({"1, Secp256k1Ecdsa", "2, Secp256r1Ecdsa", "4, FederatedKeyless", "9, Unknown variant"})
    @DisplayName("AnyPublicKey.deserialize fails clearly on unsupported variants")
    void anyPublicKeyUnsupportedVariants(int variant, String expected) throws IOException {
        Serializer s = new Serializer();
        s.serializeU32AsUleb128(variant);
        s.serializeBytes(new byte[33]);
        IOException ex = assertThrows(IOException.class,
                () -> AnyPublicKey.deserialize(new Deserializer(s.toByteArray())));
        assertTrue(ex.getMessage().contains(expected), ex.getMessage());
    }

    @ParameterizedTest(name = "AnySignature variant {0} -> {1}")
    @CsvSource({"1, Secp256k1Ecdsa", "2, WebAuthn", "3, Keyless", "9, Unknown variant"})
    @DisplayName("AnySignature.deserialize fails clearly on unsupported variants")
    void anySignatureUnsupportedVariants(int variant, String expected) throws IOException {
        Serializer s = new Serializer();
        s.serializeU32AsUleb128(variant);
        s.serializeBytes(new byte[64]);
        IOException ex = assertThrows(IOException.class,
                () -> AnySignature.deserialize(new Deserializer(s.toByteArray())));
        assertTrue(ex.getMessage().contains(expected), ex.getMessage());
    }
}
