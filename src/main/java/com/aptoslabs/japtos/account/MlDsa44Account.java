package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.crypto.MlDsa44PrivateKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44PublicKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44Signature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.SingleKeyAuthenticator;

/**
 * SingleKey account backed by an ML-DSA-44 (FIPS 204 post-quantum) key pair.
 *
 * <p>The account address is the SingleKey authentication key of the
 * {@link com.aptoslabs.japtos.core.crypto.AnyPublicKey} wrapping (variant 6).
 * Signing produces a {@link SingleKeyAuthenticator}; when placed in a
 * {@link com.aptoslabs.japtos.transaction.SignedTransaction} it is wrapped in
 * TransactionAuthenticator SingleSender (variant 4).</p>
 *
 * <p>{@link #signTransaction(RawTransaction)} and
 * {@link #signTransactionWithAuthenticator(RawTransaction)} sign the single-sender
 * signing message {@code sha3_256("APTOS::RawTransaction") || BCS(RawTransaction)}.
 * For fee-payer or multi-agent transactions, whose signing message is
 * {@code sha3_256("APTOS::RawTransactionWithData") || BCS(RawTransactionWithData)}, use
 * {@link #signTransactionWithAuthenticator(com.aptoslabs.japtos.transaction.RawTransactionWithData)}
 * and assemble the result with
 * {@link com.aptoslabs.japtos.transaction.SignedTransaction#feePayer(com.aptoslabs.japtos.transaction.RawTransactionWithData,
 * AccountAuthenticator, java.util.List, AccountAuthenticator)} or
 * {@link com.aptoslabs.japtos.transaction.SignedTransaction#multiAgent(com.aptoslabs.japtos.transaction.RawTransactionWithData,
 * AccountAuthenticator, java.util.List)}.</p>
 *
 * <p>Usage requires the on-chain feature flag {@code ML_DSA_44_SIGNATURE} (133).
 * Public keys are 1,312 bytes and signatures are 2,420 bytes (hedged FIPS 204 signing).</p>
 */
public class MlDsa44Account extends Account {
    private final MlDsa44PrivateKey privateKey;
    private final MlDsa44PublicKey publicKey;
    private final AccountAddress accountAddress;

    MlDsa44Account(MlDsa44PrivateKey privateKey, AccountAddress address) {
        if (privateKey == null) {
            throw new IllegalArgumentException("Private key cannot be null");
        }
        this.privateKey = privateKey;
        this.publicKey = privateKey.publicKey();
        this.accountAddress = address != null ? address : publicKey.accountAddress();
    }

    /** Generates a new ML-DSA-44 account with a random 32-byte seed. */
    public static MlDsa44Account create() {
        return new MlDsa44Account(MlDsa44PrivateKey.generate(), null);
    }

    public static MlDsa44Account fromPrivateKey(MlDsa44PrivateKey privateKey) {
        return new MlDsa44Account(privateKey, null);
    }

    public static MlDsa44Account fromPrivateKey(MlDsa44PrivateKey privateKey, AccountAddress address) {
        return new MlDsa44Account(privateKey, address);
    }

    public static MlDsa44Account fromPrivateKeyHex(String privateKeyHex) {
        return fromPrivateKey(MlDsa44PrivateKey.fromHex(privateKeyHex));
    }

    /**
     * Derives an ML-DSA-44 account from an Aptos BIP44 hardened derivation path
     * ({@code m/44'/637'/a'/c'/i'}) and a BIP-39 English mnemonic.
     *
     * <p>Validates the normalized mnemonic against the BIP-39 English wordlist and checksum.</p>
     */
    public static MlDsa44Account createFromDerivationPath(String path, String mnemonic) {
        return fromPrivateKey(MlDsa44PrivateKey.fromDerivationPath(path, mnemonic));
    }

    @Override
    public MlDsa44PublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public AccountAddress getAccountAddress() {
        return accountAddress;
    }

    @Override
    public SigningScheme getSigningScheme() {
        return SigningScheme.ML_DSA_44;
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
    public MlDsa44Signature sign(byte[] message) {
        return privateKey.sign(message);
    }

    @Override
    public MlDsa44Signature signTransaction(RawTransaction transaction) throws Exception {
        return privateKey.sign(transaction.signingMessage());
    }

    public MlDsa44PrivateKey getPrivateKey() {
        return privateKey;
    }

    /**
     * Returns the 32-byte private key seed material as raw {@code 0x}-prefixed hex,
     * matching {@link Ed25519Account#getPrivateKeyHex()}. Use
     * {@link #getPrivateKeyAIP80String()} for the AIP-80 form.
     */
    public String getPrivateKeyHex() {
        return "0x" + privateKey.toHexString();
    }

    /** Returns the private key in AIP-80 form ({@code ml-dsa-44-priv-0x<hex>}). */
    public String getPrivateKeyAIP80String() {
        return privateKey.toAIP80String();
    }

    public String getPublicKeyHex() {
        return publicKey.toString();
    }

    @Override
    public String toString() {
        return "MlDsa44Account{address=" + accountAddress + ", publicKey=" + getPublicKeyHex() + '}';
    }
}
