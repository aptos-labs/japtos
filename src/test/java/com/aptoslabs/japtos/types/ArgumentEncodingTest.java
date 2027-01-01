package com.aptoslabs.japtos.types;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.Transaction;
import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Argument values must reach the chain unchanged, or be rejected. */
class ArgumentEncodingTest {

    private static final AccountAddress ONE = AccountAddress.fromHex("0x1");

    @Test
    @DisplayName("MoveOption rejects out-of-range u128 and u256 values instead of truncating them")
    void optionIntegerRange() throws Exception {
        BigInteger tooBig128 = BigInteger.ONE.shiftLeft(128);
        BigInteger tooBig256 = BigInteger.ONE.shiftLeft(256);
        assertThrows(IllegalArgumentException.class,
                () -> MoveOption.u128(tooBig128.add(BigInteger.valueOf(5))).serializeForEntryFunction());
        assertThrows(IllegalArgumentException.class,
                () -> MoveOption.u128(BigInteger.valueOf(-1)).serializeForEntryFunction());
        assertThrows(IllegalArgumentException.class, () -> MoveOption.u256(tooBig256).serializeForEntryFunction());
        assertThrows(IllegalArgumentException.class,
                () -> MoveOption.u256(BigInteger.valueOf(-1)).serializeForEntryFunction());
        assertEquals("01" + "ff".repeat(16), HexUtils.bytesToHex(
                MoveOption.u128(tooBig128.subtract(BigInteger.ONE)).serializeForEntryFunction()));
        assertEquals("01" + "ff".repeat(32), HexUtils.bytesToHex(
                MoveOption.u256(tooBig256.subtract(BigInteger.ONE)).serializeForEntryFunction()));
    }

    @Test
    @DisplayName("MoveOption supports every argument type, including vectors and nested options")
    void optionOfAnyArgument() throws Exception {
        assertEquals("01010100000000000000", HexUtils.bytesToHex(
                MoveOption.of(new TransactionArgument.U64Vector(List.of(1L))).serializeForEntryFunction()));
        assertEquals("010107", HexUtils.bytesToHex(
                MoveOption.of(MoveOption.u8((byte) 7)).serializeForEntryFunction()));
    }

    @Test
    @DisplayName("String arguments are UTF-8 whatever the platform default charset is")
    void stringCharset() throws Exception {
        Process child = new ProcessBuilder(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-Dfile.encoding=US-ASCII", "-cp", System.getProperty("java.class.path"),
                CharsetProbe.class.getName()).start();
        String out = new String(child.getInputStream().readAllBytes(), StandardCharsets.US_ASCII).trim();
        assertEquals(0, child.waitFor());
        assertEquals("US-ASCII 05c3a9e282ac true", out);
    }

    /** Runs in a child JVM, because the default charset is fixed at JVM start. */
    public static class CharsetProbe {
        public static void main(String[] args) throws Exception {
            String text = "\u00e9\u20ac";
            TransactionArgument.String argument = new TransactionArgument.String(text);
            System.out.println(Charset.defaultCharset() + " "
                    + HexUtils.bytesToHex(argument.serializeForEntryFunction()) + " "
                    + argument.getStringValue().equals(text));
        }
    }

    @Test
    @DisplayName("Type tags print in Move syntax, including nested type arguments")
    void typeTagStrings() {
        String one = ONE.toString();
        StructTag coin = new StructTag(ONE, new Identifier("aptos_coin"), new Identifier("AptosCoin"), List.of());
        StructTag store = new StructTag(ONE, new Identifier("m"), new Identifier("S"),
                List.of(new TypeTag.Struct(coin), new TypeTag.Vector(new TypeTag.U8()), new TypeTag.Address()));
        assertEquals(one + "::m::S<" + one + "::aptos_coin::AptosCoin, vector<u8>, address>", store.toString());
        assertEquals("[bool, u8, u16, u32, u64, u128, u256, address, signer]", List.of(
                new TypeTag.Bool(), new TypeTag.U8(), new TypeTag.U16(), new TypeTag.U32(), new TypeTag.U64(),
                new TypeTag.U128(), new TypeTag.U256(), new TypeTag.Address(), new TypeTag.Signer()).toString());
    }

    @ParameterizedTest
    @ValueSource(longs = {-1, 256, 258})
    @DisplayName("A chain ID outside the u8 range is rejected instead of truncated")
    void chainIdRange(long chainId) {
        ScriptPayload payload = new ScriptPayload(new byte[0], List.of(), List.of());
        assertThrows(IllegalArgumentException.class, () -> new RawTransaction(ONE, 0, payload, 1, 1, 1, chainId));
        assertThrows(IllegalArgumentException.class, () -> new RawTransaction(ONE, 0, payload, 1, chainId));
        assertThrows(IllegalArgumentException.class, () -> new Transaction(ONE, 0, payload, 1, 1, 1, chainId));
        assertEquals(255, new RawTransaction(ONE, 0, payload, 1, 255).getChainId());
    }
}
