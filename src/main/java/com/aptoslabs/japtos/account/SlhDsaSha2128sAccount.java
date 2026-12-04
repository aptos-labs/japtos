package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPrivateKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPublicKey;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sSignature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.SingleKeyAuthenticator;
import com.aptoslabs.japtos.utils.CryptoUtils;

import java.nio.charset.StandardCharsets;

/**
 * SingleKey account backed by an SLH-DSA-SHA2-128s (post-quantum, AIP-137)
 * key pair, mirroring {@code SingleKeyAccount} with
 * {@code SigningSchemeInput.SlhDsaSha2128s} in the TypeScript SDK.
 *
 * <p>The account address is the SingleKey authentication key of the
 * {@link com.aptoslabs.japtos.core.crypto.AnyPublicKey} wrapping (variant 5).
 * Signing produces a {@link SingleKeyAuthenticator}; when placed in a
 * {@link com.aptoslabs.japtos.transaction.SignedTransaction} it is wrapped in
 * TransactionAuthenticator SingleSender (variant 4).</p>
 *
 * <p>{@link #signTransaction(RawTransaction)} and
 * {@link #signTransactionWithAuthenticator(RawTransaction)} sign the single-sender
 * signing message {@code sha3_256("APTOS::RawTransaction") || BCS(RawTransaction)}.
 * They must not be used for fee-payer or multi-agent transactions, whose signing
 * message is {@code sha3_256("APTOS::RawTransactionWithData") || BCS(RawTransactionWithData)}.
 * As with {@link Ed25519Account}, sign those by building the message yourself (e.g. from
 * {@link com.aptoslabs.japtos.transaction.FeePayerRawTransaction#bcsToBytes()}) and
 * passing it to {@link #signWithAuthenticator(byte[])}.</p>
 *
 * <p>Usage requires the on-chain feature flag {@code SLH_DSA_SHA2_128S_SIGNATURE} (107).
 * SLH-DSA-SHA2-128s signing is slow (roughly 0.2&ndash;1&nbsp;s per signature on a typical
 * JVM) and signatures are 7,856 bytes.</p>
 */
public class SlhDsaSha2128sAccount extends Account {
    private final SlhDsaSha2128sPrivateKey privateKey;
    private final SlhDsaSha2128sPublicKey publicKey;
    private final AccountAddress accountAddress;

    SlhDsaSha2128sAccount(SlhDsaSha2128sPrivateKey privateKey, AccountAddress address) {
        if (privateKey == null) {
            throw new IllegalArgumentException("Private key cannot be null");
        }
        this.privateKey = privateKey;
        this.publicKey = privateKey.publicKey();
        this.accountAddress = address != null ? address : publicKey.accountAddress();
    }

    /** Generates a new SLH-DSA-SHA2-128s account with a random 48-byte seed triple. */
    public static SlhDsaSha2128sAccount create() {
        return new SlhDsaSha2128sAccount(SlhDsaSha2128sPrivateKey.generate(), null);
    }

    public static SlhDsaSha2128sAccount fromPrivateKey(SlhDsaSha2128sPrivateKey privateKey) {
        return new SlhDsaSha2128sAccount(privateKey, null);
    }

    public static SlhDsaSha2128sAccount fromPrivateKey(SlhDsaSha2128sPrivateKey privateKey, AccountAddress address) {
        return new SlhDsaSha2128sAccount(privateKey, address);
    }

    public static SlhDsaSha2128sAccount fromPrivateKeyHex(String privateKeyHex) {
        return fromPrivateKey(SlhDsaSha2128sPrivateKey.fromHex(privateKeyHex));
    }

    @Override
    public SlhDsaSha2128sPublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public AccountAddress getAccountAddress() {
        return accountAddress;
    }

    @Override
    public SigningScheme getSigningScheme() {
        return SigningScheme.SLH_DSA_SHA2_128S;
    }

    @Override
    public AccountAuthenticator signWithAuthenticator(byte[] message) {
        return new SingleKeyAuthenticator(publicKey, sign(message));
    }

    @Override
    public AccountAuthenticator signTransactionWithAuthenticator(RawTransaction transaction) throws Exception {
        return new SingleKeyAuthenticator(publicKey, signTransaction(transaction));
    }

    @Override
    public SlhDsaSha2128sSignature sign(byte[] message) {
        return privateKey.sign(message);
    }

    @Override
    public SlhDsaSha2128sSignature signTransaction(RawTransaction transaction) throws Exception {
        byte[] domain = "APTOS::RawTransaction".getBytes(StandardCharsets.UTF_8);
        byte[] prefixHash = CryptoUtils.sha3_256(domain);
        byte[] txnBytes = transaction.bcsToBytes();
        byte[] signingMessage = new byte[prefixHash.length + txnBytes.length];
        System.arraycopy(prefixHash, 0, signingMessage, 0, prefixHash.length);
        System.arraycopy(txnBytes, 0, signingMessage, prefixHash.length, txnBytes.length);
        return privateKey.sign(signingMessage);
    }

    public SlhDsaSha2128sPrivateKey getPrivateKey() {
        return privateKey;
    }

    /**
     * Returns the 48-byte private key seed material as raw {@code 0x}-prefixed hex,
     * matching {@link Ed25519Account#getPrivateKeyHex()}. Use
     * {@link #getPrivateKeyAIP80String()} for the AIP-80 form.
     */
    public String getPrivateKeyHex() {
        return "0x" + privateKey.toHexString();
    }

    /** Returns the private key in AIP-80 form ({@code slh-dsa-sha2-128s-priv-0x<hex>}). */
    public String getPrivateKeyAIP80String() {
        return privateKey.toAIP80String();
    }

    public String getPublicKeyHex() {
        return publicKey.toString();
    }

    @Override
    public String toString() {
        return "SlhDsaSha2128sAccount{address=" + accountAddress + ", publicKey=" + getPublicKeyHex() + '}';
    }
}
