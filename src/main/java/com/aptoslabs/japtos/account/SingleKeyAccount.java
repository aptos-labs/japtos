package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.AnyPublicKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;
import com.aptoslabs.japtos.transaction.authenticator.SingleKeyAuthenticator;

/**
 * SingleKey account backed by an Ed25519 key pair, mirroring {@code SingleKeyAccount}
 * with an Ed25519 key in the TypeScript SDK (and {@code Account.fromPrivateKey({ legacy: false })}).
 *
 * <p>The public key is wrapped as {@link AnyPublicKey} variant 0 (Ed25519). The account
 * address is the SingleKey authentication key
 * {@code sha3_256(BCS(AnyPublicKey) || 0x02)} = {@code sha3_256(0x00 || 0x20 || pk || 0x02)}.
 * Signing produces a {@link SingleKeyAuthenticator} (AccountAuthenticator variant 2,
 * carrying {@code AnySignature} variant 0); in a
 * {@link com.aptoslabs.japtos.transaction.SignedTransaction} it is wrapped in
 * TransactionAuthenticator SingleSender (variant 4). This matches
 * {@link SlhDsaSha2128sAccount} and {@link MlDsa44Account}, which use the same scheme for
 * post-quantum keys.</p>
 *
 * <p><strong>Legacy Ed25519 accounts:</strong> the same Ed25519 key also controls a
 * different, legacy account at {@code sha3_256(pk || 0x00)} that uses the Ed25519
 * authenticator (variant 0). That is what {@link Ed25519Account} (and
 * {@link Account#fromPrivateKey(Account.CreateAccountFromPrivateKeyArgs)} with
 * {@code legacy = true}, the default) produces. Before this class was fixed it also
 * behaved like a legacy account; to keep using an account created that way, use
 * {@link Ed25519Account} or {@link #toLegacyEd25519Account()}.</p>
 */
public class SingleKeyAccount extends Account {
    private static final byte SINGLE_KEY_SCHEME = (byte) SingleKeyAuthenticator.VARIANT_SINGLE_KEY;

    private final Ed25519PrivateKey privateKey;
    private final Ed25519PublicKey publicKey;
    private final AnyPublicKey anyPublicKey;
    private final AccountAddress accountAddress;

    SingleKeyAccount(Ed25519PrivateKey privateKey, AccountAddress address) {
        if (privateKey == null) {
            throw new IllegalArgumentException("Private key cannot be null");
        }
        this.privateKey = privateKey;
        this.publicKey = privateKey.publicKey();
        this.anyPublicKey = new AnyPublicKey(publicKey);
        this.accountAddress = address != null ? address : authenticationKey(publicKey).accountAddress();
    }

    /**
     * Returns the SingleKey authentication key of an Ed25519 public key:
     * {@code sha3_256(BCS(AnyPublicKey::Ed25519(pk)) || 0x02)}.
     *
     * @param publicKey the Ed25519 public key
     * @return the SingleKey authentication key
     */
    public static AuthenticationKey authenticationKey(Ed25519PublicKey publicKey) {
        return AuthenticationKey.fromSchemeAndBytes(SINGLE_KEY_SCHEME, new AnyPublicKey(publicKey).bcsToBytes());
    }

    /**
     * Generate a SingleKeyAccount with a new random Ed25519 private key.
     *
     * @return a new SingleKeyAccount instance
     */
    public static SingleKeyAccount generateSingleKey() {
        return new SingleKeyAccount(Ed25519PrivateKey.generate(), null);
    }

    /**
     * Create a SingleKeyAccount from a private key
     *
     * @param privateKey the Ed25519 private key
     * @return a new SingleKeyAccount instance
     */
    public static SingleKeyAccount fromPrivateKey(Ed25519PrivateKey privateKey) {
        return new SingleKeyAccount(privateKey, null);
    }

    /**
     * Create a SingleKeyAccount from a private key and an optional (rotated) address.
     *
     * @param privateKey the Ed25519 private key
     * @param address    the account address, or null to derive the SingleKey address
     * @return a new SingleKeyAccount instance
     */
    public static SingleKeyAccount fromPrivateKey(Ed25519PrivateKey privateKey, AccountAddress address) {
        return new SingleKeyAccount(privateKey, address);
    }

    /**
     * Create a SingleKeyAccount from a private key hex string
     *
     * @param privateKeyHex the private key as a hex string
     * @return a new SingleKeyAccount instance
     */
    public static SingleKeyAccount fromPrivateKeyHex(String privateKeyHex) {
        Ed25519PrivateKey privateKey = Ed25519PrivateKey.fromHex(privateKeyHex);
        return fromPrivateKey(privateKey);
    }

    /**
     * Returns the legacy Ed25519 account controlled by the same key
     * (address {@code sha3_256(pk || 0x00)}, Ed25519 authenticator). Use this to keep
     * operating an account that was created with a SingleKeyAccount before it switched to
     * the SingleKey scheme.
     *
     * @return the legacy {@link Ed25519Account} for this key
     */
    public Ed25519Account toLegacyEd25519Account() {
        return Ed25519Account.fromPrivateKey(privateKey);
    }

    /**
     * Returns the raw Ed25519 public key. Use {@link #getAnyPublicKey()} for the
     * {@link AnyPublicKey} wrapping that defines the address.
     */
    @Override
    public Ed25519PublicKey getPublicKey() {
        return publicKey;
    }

    /** Returns the public key wrapped as {@link AnyPublicKey} variant 0 (Ed25519). */
    public AnyPublicKey getAnyPublicKey() {
        return anyPublicKey;
    }

    /** Returns the SingleKey authentication key of this account's public key. */
    public AuthenticationKey getAuthenticationKey() {
        return authenticationKey(publicKey);
    }

    @Override
    public AccountAddress getAccountAddress() {
        return accountAddress;
    }

    /** Returns {@link SigningScheme#ED25519}, the key's signature scheme (wrapped in SingleKey). */
    @Override
    public SigningScheme getSigningScheme() {
        return SigningScheme.ED25519;
    }

    @Override
    public AccountAuthenticator signWithAuthenticator(byte[] message) {
        return new SingleKeyAuthenticator(anyPublicKey, sign(message));
    }

    @Override
    public AccountAuthenticator signTransactionWithAuthenticator(RawTransaction transaction) throws Exception {
        return new SingleKeyAuthenticator(anyPublicKey, signTransaction(transaction));
    }

    @Override
    public Signature sign(byte[] message) {
        return privateKey.sign(message);
    }

    /**
     * Signs the transaction's single-sender signing message
     * {@code sha3_256("APTOS::RawTransaction") || BCS(RawTransaction)}.
     */
    @Override
    public Signature signTransaction(RawTransaction transaction) throws Exception {
        return privateKey.sign(transaction.signingMessage());
    }

    /**
     * Get the private key
     *
     * @return the Ed25519 private key
     */
    public Ed25519PrivateKey getPrivateKey() {
        return privateKey;
    }

    /**
     * Get private key as hex string
     *
     * @return the private key as a hex string
     */
    public String getPrivateKeyHex() {
        return "0x" + privateKey.toHexString();
    }

    /**
     * Get public key as hex string
     *
     * @return the public key as a hex string
     */
    public String getPublicKeyHex() {
        return publicKey.toString();
    }

    @Override
    public String toString() {
        return "SingleKeyAccount{" +
                "address=" + accountAddress +
                ", publicKey=" + getPublicKeyHex() +
                '}';
    }
}
