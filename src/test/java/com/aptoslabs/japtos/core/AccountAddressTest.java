package com.aptoslabs.japtos.core;

import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link AccountAddress}.
 */
class AccountAddressTest {

    private static final String ONE =
            "0000000000000000000000000000000000000000000000000000000000000001";

    @Test
    @DisplayName("fromHex accepts an 0x-prefixed 32-byte address and round-trips")
    void fromHexRoundTrip() {
        AccountAddress a = AccountAddress.fromHex("0x" + ONE);
        assertEquals(ONE, a.toHexString());
        assertEquals("0x" + ONE, a.toString());
        assertArrayEquals(HexUtils.hexToBytes(ONE), a.toBytes());
    }

    @Test
    @DisplayName("zero() is all-zero and reports isZero")
    void zeroAddress() {
        AccountAddress zero = AccountAddress.zero();
        assertTrue(zero.isZero());
        assertEquals(32, zero.toBytes().length);

        AccountAddress one = AccountAddress.fromHex("0x" + ONE);
        assertFalse(one.isZero());
    }

    @Test
    @DisplayName("fromBytes enforces a 32-byte length")
    void fromBytesLengthValidation() {
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromBytes(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromBytes(new byte[33]));
        assertDoesNotThrow(() -> AccountAddress.fromBytes(new byte[32]));
    }

    @Test
    @DisplayName("fromPublicKey treats the input as a raw 32-byte address")
    void fromPublicKey() {
        byte[] raw = new byte[32];
        raw[0] = 0x42;
        AccountAddress addr = AccountAddress.fromPublicKey(raw);
        assertArrayEquals(raw, addr.toBytes());
    }

    @Test
    @DisplayName("toBytes returns a defensive copy")
    void toBytesIsDefensiveCopy() {
        AccountAddress addr = AccountAddress.fromHex("0x" + ONE);
        byte[] bytes = addr.toBytes();
        bytes[0] = (byte) 0xff;
        assertEquals(ONE, addr.toHexString(), "mutating the returned array must not change the address");
    }

    @Test
    @DisplayName("equals and hashCode are value-based")
    void equalsAndHashCode() {
        AccountAddress a = AccountAddress.fromHex("0x" + ONE);
        AccountAddress b = AccountAddress.fromHex(ONE);
        AccountAddress c = AccountAddress.zero();

        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertNotEquals(a, c);
        assertNotEquals(a, "not an address");
        assertEquals(a, a);
    }

    @Test
    @DisplayName("fromHex accepts the short form of special addresses 0x0-0xf (AIP-40)")
    void fromHexShortSpecial() {
        assertEquals(AccountAddress.fromHex("0x" + ONE), AccountAddress.fromHex("0x1"));
        assertEquals(AccountAddress.zero(), AccountAddress.fromHex("0x0"));
        assertEquals("0x" + "0".repeat(63) + "f", AccountAddress.fromHex("0xF").toString());
        assertEquals(AccountAddress.fromHex("0x1"), AccountAddress.fromHex("1"));
        assertTrue(AccountAddress.fromHex("0xa").isSpecial());
    }

    @Test
    @DisplayName("fromHex rejects short non-special addresses with a pointer to fromHexRelaxed")
    void fromHexRejectsShortNonSpecial() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> AccountAddress.fromHex("0xb0b"));
        assertTrue(e.getMessage().contains("fromHexRelaxed"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHex("0x01"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHex("0x10"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHex("0x"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHex("0x" + ONE + "00"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHex("0xg"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHex(null));
    }

    @Test
    @DisplayName("fromHexRelaxed left-pads any 1-64 character address")
    void fromHexRelaxed() {
        assertEquals("0x" + "0".repeat(61) + "b0b", AccountAddress.fromHexRelaxed("0xb0b").toString());
        assertEquals("0x" + "0".repeat(62) + "10", AccountAddress.fromHexRelaxed("10").toString());
        assertEquals(AccountAddress.fromHex("0x1"), AccountAddress.fromHexRelaxed("0x01"));
        assertEquals(AccountAddress.fromHex("0x" + ONE), AccountAddress.fromHexRelaxed("0x" + ONE));
        assertFalse(AccountAddress.fromHexRelaxed("0xb0b").isSpecial());
        assertFalse(AccountAddress.fromHexRelaxed("0x10").isSpecial());
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHexRelaxed("0x"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHexRelaxed("0x" + ONE + "0"));
        assertThrows(IllegalArgumentException.class, () -> AccountAddress.fromHexRelaxed("0xzz"));
    }

    @Test
    @DisplayName("an upper-case 0X prefix is accepted like 0x")
    void upperCasePrefix() {
        assertEquals(AccountAddress.fromHex("0x1"), AccountAddress.fromHex("0X1"));
        assertEquals(AccountAddress.fromHexRelaxed("0xabc"), AccountAddress.fromHexRelaxed("0Xabc"));
    }
}
