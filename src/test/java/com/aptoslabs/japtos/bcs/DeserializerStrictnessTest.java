package com.aptoslabs.japtos.bcs;

import com.aptoslabs.japtos.core.crypto.KeylessPublicKey;
import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.*;

/** Malformed BCS is rejected with an IOException, and valid edge cases are accepted. */
class DeserializerStrictnessTest {

    private static Deserializer of(String hex) {
        return new Deserializer(HexUtils.hexToBytes(hex));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ffffffff07", "8080808004", "ffffffff0f", "05", "0201"})
    @DisplayName("A length above the remaining input is an IOException, without allocating it")
    void lengthBeyondInput(String hex) {
        assertThrows(IOException.class, () -> of(hex).deserializeBytes());
        assertThrows(IOException.class, () -> KeylessPublicKey.fromHexString(hex));
    }

    @ParameterizedTest
    @ValueSource(strings = {"8000", "818000", "ffffffff7f", "8080808010", "808080808001", "80"})
    @DisplayName("Non-canonical, overflowing and truncated ULEB128 values are rejected")
    void badUleb(String hex) {
        assertThrows(IOException.class, () -> of(hex).deserializeUleb128AsU32());
    }

    @Test
    @DisplayName("The full u32 range round-trips through ULEB128")
    void ulebRange() throws IOException {
        for (int value : new int[]{0, 127, 128, 16384, Integer.MAX_VALUE, Integer.MIN_VALUE, -1}) {
            Serializer serializer = new Serializer();
            serializer.serializeU32AsUleb128(value);
            assertEquals(value, new Deserializer(serializer.toByteArray()).deserializeUleb128AsU32());
        }
        Serializer max = new Serializer();
        max.serializeU32AsUleb128(-1);
        assertEquals("ffffffff0f", HexUtils.bytesToHex(max.toByteArray()));
    }

    @Test
    @DisplayName("Bools other than 0 and 1 are rejected")
    void badBool() throws IOException {
        assertFalse(of("00").deserializeBool());
        assertTrue(of("01").deserializeBool());
        assertThrows(IOException.class, () -> of("02").deserializeBool());
    }

    @Test
    @DisplayName("Empty strings and vectors at the end of the input are accepted")
    void emptyAtEnd() throws IOException {
        assertEquals(0, of("00").deserializeBytes().length);
        Serializer serializer = new Serializer();
        serializer.serializeString("");
        assertEquals("", new Deserializer(serializer.toByteArray()).deserializeString());
        assertEquals(0, of("").deserializeFixedBytes(0).length);
    }

    @Test
    @DisplayName("Strings must be valid UTF-8")
    void invalidUtf8() throws IOException {
        assertThrows(IOException.class, () -> of("02c328").deserializeString());
        assertEquals("\u00e9", of("02c3a9").deserializeString());
    }

    @Test
    @DisplayName("Trailing bytes after a keyless public key are rejected")
    void trailingBytes() throws Exception {
        String hex = new KeylessPublicKey("iss", new byte[32]).toHexString();
        assertEquals(hex, KeylessPublicKey.fromHexString(hex).toHexString());
        assertThrows(IOException.class, () -> KeylessPublicKey.fromHexString(hex + "deadbeef"));
    }

    @Test
    @DisplayName("assertFinished reports unread input")
    void assertFinished() throws IOException {
        Deserializer deserializer = of("0102");
        deserializer.deserializeU8();
        assertThrows(IOException.class, deserializer::assertFinished);
        deserializer.deserializeU8();
        assertDoesNotThrow(deserializer::assertFinished);
    }
}
