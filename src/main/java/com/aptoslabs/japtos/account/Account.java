package com.aptoslabs.japtos.account;

import com.aptoslabs.japtos.core.AccountAddress;
import com.aptoslabs.japtos.core.AuthenticationKey;
import com.aptoslabs.japtos.core.crypto.Ed25519PrivateKey;
import com.aptoslabs.japtos.core.crypto.MlDsa44PrivateKey;
import com.aptoslabs.japtos.core.crypto.PublicKey;
import com.aptoslabs.japtos.core.crypto.Signature;
import com.aptoslabs.japtos.core.crypto.SlhDsaSha2128sPrivateKey;
import com.aptoslabs.japtos.transaction.RawTransaction;
import com.aptoslabs.japtos.transaction.RawTransactionWithData;
import com.aptoslabs.japtos.transaction.SignedTransaction;
import com.aptoslabs.japtos.transaction.authenticator.AccountAuthenticator;

/**
 * Abstract base class representing a generic Aptos account.
 *
 * <p>This class provides the foundational interface for interacting with accounts
 * on the Aptos blockchain. Accounts are cryptographic entities that can hold
 * resources, execute transactions, and interact with smart contracts.</p>
 *
 * <p>The Account class supports multiple signing schemes including Ed25519,
 * Multi-Ed25519, and Multi-Key authentication. It provides both low-level
 * signing operations and higher-level transaction signing capabilities.</p>
 *
 * <p>Key features include:</p>
 * <ul>
 *   <li>Transaction signing and verification</li>
 *   <li>Message signing with cryptographic proof</li>
 *   <li>Account address derivation from public keys</li>
 *   <li>Multiple signing scheme support</li>
 *   <li>Factory methods for account creation</li>
 * </ul>
 *
 * <p>Example usage:</p>
 * <pre>{@code
 * // Generate a new Ed25519 account
 * Account account = Account.generate();
 *
 * // Create account from existing private key
 * Ed25519PrivateKey privateKey = // ... obtain private key
 * Account account = Account.fromPrivateKey(
 *     new CreateAccountFromPrivateKeyArgs(privateKey)
 * );
 *
 * // Sign a transaction
 * RawTransaction transaction = // ... create transaction
 * Signature signature = account.signTransaction(transaction);
 * }</pre>
 *
 * @see Ed25519Account
 * @see SingleKeyAccount
 * @see AccountAddress
 * @see PublicKey
 * @since 1.0.0
 */
public abstract class Account {

    /**
     * Generates a new Ed25519 account with a randomly generated private key.
     *
     * <p>This is the simplest way to create a new account for testing or
     * development purposes. The generated account uses the Ed25519 signature
     * scheme and creates a legacy-style authentication key by default.</p>
     *
     * @return a new Ed25519Account with a randomly generated private key
     * @see Ed25519Account#generate()
     */
    public static Ed25519Account generate() {
        return Ed25519Account.generate();
    }

    /**
     * Generates a new Ed25519 account with specific parameters.
     *
     * <p>This method allows customization of the account generation process,
     * such as specifying whether to use legacy authentication key derivation.</p>
     *
     * @param args the generation parameters
     * @return a new Ed25519Account configured according to the provided arguments
     * @see Ed25519Account#generate(GenerateEd25519AccountArgs)
     * @see GenerateEd25519AccountArgs
     */
    public static Ed25519Account generate(GenerateEd25519AccountArgs args) {
        return Ed25519Account.generate(args);
    }

    /**
     * Generates a new single-signer account for the specified signing scheme.
     *
     * @param scheme the signing scheme ({@link SigningScheme#ED25519}, {@link SigningScheme#SLH_DSA_SHA2_128S}, or {@link SigningScheme#ML_DSA_44})
     * @return a new Account using the requested signing scheme
     * @throws IllegalArgumentException if the scheme is null or does not support single-key generation
     */
    public static Account generate(SigningScheme scheme) {
        if (scheme == null) {
            throw new IllegalArgumentException("Signing scheme cannot be null");
        }
        return switch (scheme) {
            case ED25519 -> Ed25519Account.generate();
            case SLH_DSA_SHA2_128S -> SlhDsaSha2128sAccount.create();
            case ML_DSA_44 -> MlDsa44Account.create();
            default -> throw new IllegalArgumentException("Unsupported single-key signing scheme: " + scheme);
        };
    }

    /**
     * Creates an account from an existing private key.
     *
     * <p>This factory method creates the appropriate account type based on the
     * private key type and legacy flag. For Ed25519 private keys with legacy=true,
     * it returns an Ed25519Account (legacy address {@code sha3_256(pk || 0x00)}).
     * Otherwise, it returns a SingleKeyAccount, whose address is the SingleKey
     * authentication key {@code sha3_256(BCS(AnyPublicKey) || 0x02)} and which signs with
     * the SingleKey authenticator. The two addresses differ for the same key.</p>
     *
     * @param args the parameters including private key, optional address, and legacy flag
     * @return an Account instance of the appropriate type
     * @see CreateAccountFromPrivateKeyArgs
     * @see Ed25519Account
     * @see SingleKeyAccount
     */
    public static Account fromPrivateKey(CreateAccountFromPrivateKeyArgs args) {
        if (args.privateKey instanceof Ed25519PrivateKey && args.legacy) {
            return new Ed25519Account(args.privateKey, args.address);
        }
        return new SingleKeyAccount(args.privateKey, args.address);
    }

    /**
     * Creates an Ed25519 account from an existing Ed25519 private key.
     *
     * <p>This method specifically creates an Ed25519Account, which uses the
     * legacy Ed25519 authentication scheme. This is useful when you need
     * compatibility with older account formats or specific Ed25519 behavior.</p>
     *
     * @param args the parameters including Ed25519 private key and optional address
     * @return a new Ed25519Account instance
     * @see CreateEd25519AccountFromPrivateKeyArgs
     * @see Ed25519Account
     */
    public static Ed25519Account fromPrivateKey(CreateEd25519AccountFromPrivateKeyArgs args) {
        if (!args.legacy) {
            throw new IllegalArgumentException("Ed25519Account is always a legacy account; use"
                    + " SingleKeyAccount.fromPrivateKey or CreateAccountFromPrivateKeyArgs for legacy = false");
        }
        return new Ed25519Account(args.privateKey, args.address);
    }

    /**
     * Creates an SLH-DSA-SHA2-128s account from an existing SLH-DSA-SHA2-128s private key.
     *
     * @param privateKey the SLH-DSA-SHA2-128s private key
     * @return a new SlhDsaSha2128sAccount instance
     */
    public static SlhDsaSha2128sAccount fromPrivateKey(SlhDsaSha2128sPrivateKey privateKey) {
        return SlhDsaSha2128sAccount.fromPrivateKey(privateKey);
    }

    /**
     * Creates an SLH-DSA-SHA2-128s account from an existing private key and optional rotated address.
     *
     * @param privateKey the SLH-DSA-SHA2-128s private key
     * @param address    optional account address (if rotated); derived from the public key when null
     * @return a new SlhDsaSha2128sAccount instance
     */
    public static SlhDsaSha2128sAccount fromPrivateKey(SlhDsaSha2128sPrivateKey privateKey, AccountAddress address) {
        return SlhDsaSha2128sAccount.fromPrivateKey(privateKey, address);
    }

    /**
     * Creates an ML-DSA-44 account from an existing ML-DSA-44 private key.
     *
     * @param privateKey the ML-DSA-44 private key
     * @return a new MlDsa44Account instance
     */
    public static MlDsa44Account fromPrivateKey(MlDsa44PrivateKey privateKey) {
        return MlDsa44Account.fromPrivateKey(privateKey);
    }

    /**
     * Creates an ML-DSA-44 account from an existing private key and optional rotated address.
     *
     * @param privateKey the ML-DSA-44 private key
     * @param address    optional account address (if rotated); derived from the public key when null
     * @return a new MlDsa44Account instance
     */
    public static MlDsa44Account fromPrivateKey(MlDsa44PrivateKey privateKey, AccountAddress address) {
        return MlDsa44Account.fromPrivateKey(privateKey, address);
    }

    /**
     * Creates an account from a BIP44 derivation path and mnemonic seed phrase.
     *
     * <p>This method generates an Ed25519Account using hierarchical deterministic
     * key derivation based on the BIP44 standard. The path must follow the format:
     * m/44'/637'/account'/change'/address_index' where all components are hardened
     * (indicated by the apostrophe).</p>
     *
     * <p>Aptos uses coin type 637 as defined in SLIP-0044. The derivation path
     * components have the following meanings:</p>
     * <ul>
     *   <li><strong>44'</strong> - BIP44 purpose (constant)</li>
     *   <li><strong>637'</strong> - Aptos coin type (constant)</li>
     *   <li><strong>account'</strong> - Account index (0', 1', 2', ...)</li>
     *   <li><strong>change'</strong> - Change index (typically 0')</li>
     *   <li><strong>address_index'</strong> - Address index (0', 1', 2', ...)</li>
     * </ul>
     *
     * <p>Example usage:</p>
     * <pre>{@code
     * String mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
     * String path = "m/44'/637'/0'/0'/0'";
     * Account account = Account.fromDerivationPath(path, mnemonic);
     * }</pre>
     *
     * @param path     the BIP44 derivation path (e.g., "m/44'/637'/0'/0'/0'")
     * @param mnemonic the mnemonic seed phrase (12 or 24 words)
     * @return a new Ed25519Account derived from the path and mnemonic
     * @throws IllegalArgumentException if the path format is invalid, or the mnemonic has words that are not in
     *                                  the BIP-39 English wordlist or a wrong length (see
     *                                  {@link Ed25519Account#fromDerivationPathUnchecked}). A wrong checksum is accepted
     * @throws RuntimeException         if key derivation fails
     * @see Ed25519Account
     * @see <a href="https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki">BIP-44</a>
     * @see <a href="https://github.com/satoshilabs/slips/blob/master/slip-0044.md">SLIP-0044</a>
     */
    public static Ed25519Account fromDerivationPath(String path, String mnemonic) {
        return Ed25519Account.fromDerivationPath(path, mnemonic);
    }

    /**
     * Creates an account from a derivation path and mnemonic for the specified signing scheme.
     *
     * <p>The normalized mnemonic is validated against the BIP-39 English wordlist and checksum.</p>
     *
     * @param path     the hardened derivation path (e.g., {@code m/44'/637'/0'/0'/0'})
     * @param mnemonic the BIP39 mnemonic seed phrase
     * @param scheme   the signing scheme ({@link SigningScheme#ED25519}, {@link SigningScheme#SLH_DSA_SHA2_128S}, or {@link SigningScheme#ML_DSA_44})
     * @return a new Account derived from the path and mnemonic
     * @throws IllegalArgumentException if the scheme is null/unsupported, the path is invalid,
     *                                  or the mnemonic fails BIP-39 validation
     */
    public static Account fromDerivationPath(String path, String mnemonic, SigningScheme scheme) {
        if (scheme == null) {
            throw new IllegalArgumentException("Signing scheme cannot be null");
        }
        return switch (scheme) {
            case ED25519 -> Ed25519Account.fromDerivationPath(path, mnemonic);
            case SLH_DSA_SHA2_128S -> SlhDsaSha2128sAccount.createFromDerivationPath(path, mnemonic);
            case ML_DSA_44 -> MlDsa44Account.createFromDerivationPath(path, mnemonic);
            default -> throw new IllegalArgumentException("Unsupported single-key signing scheme: " + scheme);
        };
    }

    /**
     * Derives the authentication key for a given public key.
     *
     * <p>The authentication key is a cryptographic hash derived from the public key
     * and is used to generate the account address. This is a utility method that
     * delegates to the public key's authKey() method.</p>
     *
     * @param publicKey the public key to derive the authentication key from
     * @return the authentication key for the given public key
     * @see PublicKey#authKey()
     * @see AuthenticationKey
     */
    public static AuthenticationKey authKey(PublicKey publicKey) {
        return publicKey.authKey();
    }

    /**
     * Gets the public key associated with this account.
     *
     * <p>The public key is used for signature verification and deriving
     * the account address. Different account types may use different
     * types of public keys (Ed25519, Multi-Ed25519, etc.).</p>
     *
     * @return the public key for this account
     */
    public abstract PublicKey getPublicKey();

    /**
     * Gets the account address associated with this account.
     *
     * <p>The account address is a unique 32-byte identifier derived from
     * the account's authentication key. It serves as the account's identity
     * on the Aptos blockchain and is used in all transactions and resource
     * operations.</p>
     *
     * @return the account address for this account
     */
    public abstract AccountAddress getAccountAddress();

    /**
     * Gets the signing scheme used by this account.
     *
     * <p>The signing scheme determines how signatures are generated and
     * verified for this account. Supported schemes include Ed25519 for
     * single-key accounts, Multi-Ed25519 for multi-signature accounts,
     * and Multi-Key for advanced authentication scenarios.</p>
     *
     * @return the signing scheme for this account
     * @see SigningScheme
     */
    public abstract SigningScheme getSigningScheme();

    /**
     * Signs a message using the account's authenticator.
     *
     * <p>This method creates a full AccountAuthenticator that includes both
     * the signature and the necessary public key information for verification.
     * This is typically used for authentication purposes rather than transaction signing.</p>
     *
     * @param message the message bytes to sign
     * @return an AccountAuthenticator containing the signature and public key info
     * @see AccountAuthenticator
     */
    public abstract AccountAuthenticator signWithAuthenticator(byte[] message);

    /**
     * Signs a transaction using the account's authenticator.
     *
     * <p>This method signs a RawTransaction and returns an AccountAuthenticator
     * that can be used to create a SignedTransaction. The authenticator includes
     * both the signature and the necessary authentication information.</p>
     *
     * <p>This signs the single-sender message {@link RawTransaction#signingMessage()}. For
     * fee-payer or multi-agent transactions use
     * {@link #signTransactionWithAuthenticator(RawTransactionWithData)} instead.</p>
     *
     * @param transaction the raw transaction to sign
     * @return an AccountAuthenticator for the signed transaction
     * @throws Exception if transaction signing fails
     * @see RawTransaction
     * @see AccountAuthenticator
     * @see SignedTransaction
     */
    public abstract AccountAuthenticator signTransactionWithAuthenticator(RawTransaction transaction) throws Exception;

    /**
     * Signs a message and returns just the signature.
     *
     * <p>This method provides a lower-level signing interface that returns
     * only the cryptographic signature without additional authentication
     * metadata. Use this when you only need the signature itself.</p>
     *
     * @param message the message bytes to sign
     * @return the cryptographic signature
     * @see Signature
     */
    public abstract Signature sign(byte[] message);

    /**
     * Signs a transaction and returns just the signature.
     *
     * <p>This method provides a lower-level transaction signing interface
     * that returns only the cryptographic signature. For most use cases,
     * consider using signTransactionWithAuthenticator() instead.</p>
     *
     * @param transaction the raw transaction to sign
     * @return the cryptographic signature
     * @throws Exception if transaction signing fails
     * @see RawTransaction
     * @see Signature
     */
    public abstract Signature signTransaction(RawTransaction transaction) throws Exception;

    /**
     * Signs a multi-agent or fee-payer transaction and returns this account's authenticator.
     *
     * <p>Signs {@link RawTransactionWithData#signingMessage()}, i.e.
     * {@code sha3_256("APTOS::RawTransactionWithData") || BCS(RawTransactionWithData)}. The sender,
     * every secondary signer and the fee payer each call this on the same {@code transaction};
     * combine the results with {@link SignedTransaction#multiAgent(RawTransactionWithData, AccountAuthenticator, java.util.List)}
     * or {@link SignedTransaction#feePayer(RawTransactionWithData, AccountAuthenticator, java.util.List, AccountAuthenticator)}.</p>
     *
     * @param transaction the multi-agent or fee-payer message
     * @return this account's authenticator over the message
     */
    public AccountAuthenticator signTransactionWithAuthenticator(RawTransactionWithData transaction) {
        return signWithAuthenticator(transaction.signingMessage());
    }

    /**
     * Signs a multi-agent or fee-payer transaction and returns just the signature over
     * {@link RawTransactionWithData#signingMessage()}.
     *
     * @param transaction the multi-agent or fee-payer message
     * @return the signature
     * @see #signTransactionWithAuthenticator(RawTransactionWithData)
     */
    public Signature signTransaction(RawTransactionWithData transaction) {
        return sign(transaction.signingMessage());
    }

    /**
     * Verifies a signature against a message using this account's public key.
     *
     * <p>This method checks whether the provided signature was created by
     * the private key corresponding to this account's public key when signing
     * the given message.</p>
     *
     * @param message   the original message that was signed
     * @param signature the signature to verify
     * @return true if the signature is valid for the message and public key, false otherwise
     * @see PublicKey#verifySignature(byte[], Signature)
     */
    public boolean verifySignature(byte[] message, Signature signature) {
        return getPublicKey().verifySignature(message, signature);
    }

    /**
     * Enumeration of supported cryptographic signing schemes.
     *
     * <p>This enum defines the different signature schemes supported by
     * Aptos accounts. Each scheme has different characteristics in terms
     * of security, performance, and multi-signature capabilities.</p>
     *
     * <p>Supported schemes:</p>
     * <ul>
     *   <li><strong>ED25519</strong> - Single Ed25519 signature (legacy)</li>
     *   <li><strong>MULTI_ED25519</strong> - Multi-signature using Ed25519 keys</li>
     *   <li><strong>MULTI_KEY</strong> - Multi-signature with mixed key types</li>
     * </ul>
     *
     * @see Ed25519Account
     * @see Account#getSigningScheme()
     */
    public enum SigningScheme {
        ED25519,
        MULTI_ED25519,
        MULTI_KEY,
        /** SLH-DSA-SHA2-128s post-quantum scheme via SingleKey (AIP-137). */
        SLH_DSA_SHA2_128S,
        /** FIPS 204 ML-DSA-44 post-quantum scheme via SingleKey. */
        ML_DSA_44
    }

    /**
     * Configuration arguments for creating an Ed25519 account from an existing private key.
     *
     * <p>This class encapsulates the parameters needed to create an Ed25519Account
     * from an existing Ed25519PrivateKey. It supports optional account address
     * specification and legacy authentication key generation.</p>
     *
     * <p>If no address is provided, it will be derived from the private key.
     * The legacy flag must be true (the default): an Ed25519Account always uses the legacy Ed25519
     * scheme. For a SingleKey account use {@link SingleKeyAccount} or
     * {@link CreateAccountFromPrivateKeyArgs}.</p>
     *
     * @see Ed25519Account
     * @see Ed25519PrivateKey
     * @see AccountAddress
     */
    public static class CreateEd25519AccountFromPrivateKeyArgs {
        public final Ed25519PrivateKey privateKey;
        public final AccountAddress address;
        public final boolean legacy;

        public CreateEd25519AccountFromPrivateKeyArgs(Ed25519PrivateKey privateKey, AccountAddress address, boolean legacy) {
            this.privateKey = privateKey;
            this.address = address;
            this.legacy = legacy;
        }

        public CreateEd25519AccountFromPrivateKeyArgs(Ed25519PrivateKey privateKey, AccountAddress address) {
            this(privateKey, address, true);
        }

        public CreateEd25519AccountFromPrivateKeyArgs(Ed25519PrivateKey privateKey) {
            this(privateKey, null, true);
        }
    }

    /**
     * Configuration arguments for creating an account from an existing private key.
     *
     * <p>This class encapsulates the parameters needed to create an Account
     * from an existing private key. The actual account type created depends
     * on the private key type and the legacy flag setting.</p>
     *
     * <p>If no address is provided, it will be derived from the private key.
     * The legacy flag determines the account type: true for Ed25519Account,
     * false for SingleKeyAccount (default: true).</p>
     *
     * @see Account#fromPrivateKey(CreateAccountFromPrivateKeyArgs)
     * @see Ed25519Account
     * @see SingleKeyAccount
     */
    public static class CreateAccountFromPrivateKeyArgs {
        public final Ed25519PrivateKey privateKey;
        public final AccountAddress address;
        public final boolean legacy;

        public CreateAccountFromPrivateKeyArgs(Ed25519PrivateKey privateKey, AccountAddress address, boolean legacy) {
            this.privateKey = privateKey;
            this.address = address;
            this.legacy = legacy;
        }

        public CreateAccountFromPrivateKeyArgs(Ed25519PrivateKey privateKey, AccountAddress address) {
            this(privateKey, address, true);
        }

        public CreateAccountFromPrivateKeyArgs(Ed25519PrivateKey privateKey) {
            this(privateKey, null, true);
        }
    }

    /**
     * Configuration arguments for generating a new Ed25519 account.
     *
     * <p>This class encapsulates the parameters that control how a new
     * Ed25519Account is generated. Currently, the main parameter is the
     * legacy flag which determines the authentication key derivation method.</p>
     *
     * <p>When legacy is true (default), the account uses the traditional
     * Ed25519 authentication key derivation. An Ed25519Account cannot use the newer
     * single-key scheme, so false is rejected: use {@link SingleKeyAccount#generateSingleKey()}.</p>
     *
     * @see Ed25519Account#generate(GenerateEd25519AccountArgs)
     */
    public static class GenerateEd25519AccountArgs {
        public final boolean legacy;

        public GenerateEd25519AccountArgs(boolean legacy) {
            this.legacy = legacy;
        }

        public GenerateEd25519AccountArgs() {
            this(true);
        }
    }
} 