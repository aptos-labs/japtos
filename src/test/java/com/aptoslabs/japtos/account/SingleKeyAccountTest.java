package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.Ed25519Authenticator;
import com.aptoslabs.japtos.transaction.authenticator.SingleKeyAuthenticator;
import com.aptoslabs.japtos.types.EntryFunctionPayload;
import com.aptoslabs.japtos.types.Identifier;
import com.aptoslabs.japtos.types.ModuleId;
import com.aptoslabs.japtos.types.TransactionArgument;
import com.aptoslabs.japtos.utils.HexUtils;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Golden tests for {@link SingleKeyAccount}: SingleKey (AccountAuthenticator variant 2) Ed25519
 * accounts as defined by aptos-core {@code types/src/transaction/authenticator.rs}.
 *
 * <p>Expected literals were computed outside the SDK (Python {@code hashlib.sha3_256} and
 * {@code cryptography} Ed25519) from the aptos-core layout; each test also recomputes them here
 * with {@link MessageDigest} rather than SDK helpers.</p>
 */
class SingleKeyAccountTest {

    /** Ed25519 key 0x40..0x5f shared with the aptos-core SLH-DSA signed-transaction vectors. */
    private static final String PRIV_HEX = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    private static final String PUB_HEX = "2543b92ff1095511476adc8369db6ddc933665a11978dda1404ee1066ca9559d";
    /** Legacy Ed25519 address sha3(pk || 0x00), from the shared vectors' {@code ed25519_address}. */
    private static final String LEGACY_ADDRESS = "0x066c508a9537b12e079b4993ba4efbfe95996ef927d4c2d4b3fd80a8900e1cf5";
    /** SingleKey address sha3(0x00 || 0x20 || pk || 0x02), computed independently. */
    private static final String SINGLE_KEY_ADDRESS = "0x562abac7454554542e7e6a6617307c3dd32714530dbb7fe1d5d8f78f6e6247b7";

    private static byte[] sha3(byte[]... parts) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA3-256");
        for (byte[] p : parts) {
            md.update(p);
        }
        return md.digest();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] p : parts) {
            out.writeBytes(p);
        }
        return out.toByteArray();
    }

    @Test
    @DisplayName("SingleKey Ed25519 address is sha3(0x00 || 0x20 || pk || 0x02)")
    void singleKeyAddress() throws Exception {
        SingleKeyAccount account = SingleKeyAccount.fromPrivateKeyHex(PRIV_HEX);
        assertEquals(PUB_HEX, account.getPublicKey().toHexString());

        byte[] pk = HexUtils.hexToBytes(PUB_HEX);
        // AnyPublicKey::Ed25519 = ULEB128(0) || ULEB128(32) || pk, then the SingleKey scheme byte 2.
        byte[] independent = sha3(new byte[]{0x00, 0x20}, pk, new byte[]{0x02});
        assertEquals(SINGLE_KEY_ADDRESS, "0x" + HexUtils.bytesToHex(independent));

        assertEquals(SINGLE_KEY_ADDRESS, account.getAccountAddress().toString());
        assertEquals(SINGLE_KEY_ADDRESS, account.getAuthenticationKey().accountAddress().toString());
        assertEquals("00" + "20" + PUB_HEX, account.getAnyPublicKey().bcsToHex());
        assertEquals(AnyPublicKey.VARIANT_ED25519, account.getAnyPublicKey().getVariant());

        // Same key via the Account factory with legacy = false.
        Account viaFactory = Account.fromPrivateKey(new Account.CreateAccountFromPrivateKeyArgs(
                Ed25519PrivateKey.fromHex(PRIV_HEX), null, false));
        assertEquals(SINGLE_KEY_ADDRESS, viaFactory.getAccountAddress().toString());
    }

    @Test
    @DisplayName("SingleKey address differs from the legacy Ed25519 address; legacy is still reachable")
    void legacyAddressStillAvailable() throws Exception {
        SingleKeyAccount account = SingleKeyAccount.fromPrivateKeyHex(PRIV_HEX);
        byte[] legacy = sha3(HexUtils.hexToBytes(PUB_HEX), new byte[]{0x00});
        assertEquals(LEGACY_ADDRESS, "0x" + HexUtils.bytesToHex(legacy));

        assertNotEquals(LEGACY_ADDRESS, account.getAccountAddress().toString());
        Ed25519Account legacyAccount = account.toLegacyEd25519Account();
        assertEquals(LEGACY_ADDRESS, legacyAccount.getAccountAddress().toString());
        assertEquals(LEGACY_ADDRESS, Ed25519Account.fromPrivateKeyHex(PRIV_HEX).getAccountAddress().toString());
        assertTrue(legacyAccount.signWithAuthenticator(new byte[]{1}) instanceof Ed25519Authenticator);
    }

    @Test
    @DisplayName("Explicit (rotated) address is kept")
    void rotatedAddress() {
        AccountAddress rotated = AccountAddress.fromHex("0x5");
        SingleKeyAccount account = SingleKeyAccount.fromPrivateKey(Ed25519PrivateKey.fromHex(PRIV_HEX), rotated);
        assertEquals(rotated, account.getAccountAddress());
    }

    @Test
    @DisplayName("SingleKey Ed25519 signed transaction matches independently derived bytes")
    void signedTransactionBytes() throws Exception {
        SingleKeyAccount account = SingleKeyAccount.fromPrivateKeyHex(PRIV_HEX);
        // 0x1::aptos_account::transfer(0xb0b, 1000), seq 0, max gas 200000, gas price 100,
        // expiration 1900000000, chain 4 (the aptos-core vector transaction, sent from this account).
        RawTransaction raw = new RawTransaction(
                account.getAccountAddress(),
                0L,
                new EntryFunctionPayload(
                        new ModuleId(AccountAddress.fromHex("0x1"), new Identifier("aptos_account")),
                        new Identifier("transfer"),
                        List.of(),
                        List.of(new TransactionArgument.AccountAddress(AccountAddress.fromHexRelaxed("0xb0b")),
                                new TransactionArgument.U64(1000L))),
                200000L, 100L, 1900000000L, 4L);

        // Independently derived RawTransaction BCS: the aptos-core vector bytes with this sender.
        String rawTail = "0000000000000000"
                + "0200000000000000000000000000000000000000000000000000000000000000010d6170746f735f"
                + "6163636f756e74087472616e736665720002200000000000000000000000000000000000000000"
                + "000000000000000000000b0b08e803000000000000400d030000000000640000000000000000b33f"
                + "710000000004";
        String rawHex = SINGLE_KEY_ADDRESS.substring(2) + rawTail;
        assertEquals(rawHex, raw.bcsToHex());
        byte[] signingMessage = concat(
                sha3("APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8)), HexUtils.hexToBytes(rawHex));
        assertArrayEquals(signingMessage, raw.signingMessage());

        // Ed25519 (RFC 8032) is deterministic; signature computed with Python `cryptography`.
        String sigHex = "a01179167e4bd1d2283c445c02e9c386d3742e12514fd838a9ececcd090827c4"
                + "7b63fe5cd7704580313147363e600b79686c15333e5abe3557d6ab28745f210b";
        assertEquals(sigHex, account.signTransaction(raw).toHexString());

        // AccountAuthenticator::SingleKey (2) { AnyPublicKey::Ed25519 (0) { pk }, AnySignature::Ed25519 (0) { sig } }
        String accountAuthHex = "02" + "00" + "20" + PUB_HEX + "00" + "40" + sigHex;
        AccountAuthenticator auth = account.signTransactionWithAuthenticator(raw);
        assertTrue(auth instanceof SingleKeyAuthenticator);
        assertEquals(accountAuthHex, auth.bcsToHex());
        assertArrayEquals(account.getAuthenticationKey().toBytes(), auth.getAuthenticationKey());

        // SignedTransaction = raw || TransactionAuthenticator::SingleSender (4) || AccountAuthenticator
        SignedTransaction signed = new SignedTransaction(raw, auth);
        assertEquals(rawHex + "04" + accountAuthHex, signed.bcsToHex());
        assertEquals("562abac7454554542e7e6a6617307c3dd32714530dbb7fe1d5d8f78f6e6247b7"
                        + "00000000000000000200000000000000000000000000000000000000000000000000000000000000"
                        + "010d6170746f735f6163636f756e74087472616e736665720002200000000000000000000000000000"
                        + "000000000000000000000000000000000b0b08e803000000000000400d030000000000640000000000"
                        + "000000b33f710000000004040200202543b92ff1095511476adc8369db6ddc933665a11978dda1404e"
                        + "e1066ca9559d0040a01179167e4bd1d2283c445c02e9c386d3742e12514fd838a9ececcd090827c47b"
                        + "63fe5cd7704580313147363e600b79686c15333e5abe3557d6ab28745f210b",
                signed.bcsToHex());
    }

    @Test
    @DisplayName("SingleKeyAccount works as a MultiKey signer")
    void multiKeySigner() throws Exception {
        SingleKeyAccount account = SingleKeyAccount.fromPrivateKeyHex(PRIV_HEX);
        MultiKeyAccount multi = MultiKeyAccount.fromPublicKeysAndSigners(
                List.of(account.getPublicKey()), List.of(account), 1);
        byte[] msg = "m".getBytes(StandardCharsets.UTF_8);
        assertNotNull(multi.signWithAuthenticator(msg));
    }

    @Test
    @DisplayName("fromPrivateKey rejects a null private key")
    void rejectsNullPrivateKey() {
        assertThrows(IllegalArgumentException.class, () -> SingleKeyAccount.fromPrivateKey((Ed25519PrivateKey) null));
        assertThrows(IllegalArgumentException.class, () -> SingleKeyAccount.fromPrivateKey((Ed25519PrivateKey) null, null));
    }
}
