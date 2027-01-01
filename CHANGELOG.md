# Changelog

All notable changes to the Japtos SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `Deserializer.assertFinished()`, which rejects unread trailing bytes.
- AIP-80 strings for Ed25519 private keys: `Ed25519PrivateKey.fromHex` (and the accounts'
  `fromPrivateKeyHex`) accept `ed25519-priv-0x…`. New `Ed25519PrivateKey.fromHex(String, boolean strict)`
  and `toAIP80String()`.
- `SingleKeyAccount.generateSingleKey()`.
- `Bip39Utils.generateMnemonic()` (12 words) and `generateMnemonic(int strengthBits)` from `SecureRandom`, and
  `Bip39Utils.entropyToMnemonic(byte[])`, which follows BIP-39.
- `Bip44Utils.derivePrivateKeyFromSeed(path, seed)`, for example for BIP-39 phrases in other languages.
- `AptosClient.waitForTransaction(hash, Duration timeout)`, `AptosClient.getAccountBalance` (`BigInteger`, for
  balances above 2^63 - 1), `SignedTransaction.getTransactionHash()`,
  `AptosClientException.getTransactionHash()`, and `HttpClient.get` with a timeout (a default method: override it
  in custom clients so that waiting can interrupt a slow request).
- `GasStationSettings.Builder.feePayerAddress`, `GasStationClientOptions.Builder.maxRetries`, and
  `RawTransactionWithFeePayer` with secondary signers.

### Changed
- `RawTransaction` and `Transaction` throw `IllegalArgumentException` for a chain ID outside 0-255
  instead of truncating it to one byte when serializing.
- `TypeTag.toString()` returns Move syntax (`vector<u8>`, `0x…::coin::Coin<…>`), so `StructTag.toString()`
  no longer prints Java object names for type arguments.
- **Breaking — derived addresses change:** `KeylessPublicKey.authKey()` / `accountAddress()` and
  `AnyPublicKey.authKey()` / `accountAddress()` now return the on-chain SingleKey value,
  `sha3_256(BCS(AnyPublicKey) || 0x02)`, like the TypeScript SDK.
  - For keyless keys the old value (scheme byte `0x00`) was not the address of any account the key can
    control. **Do not send funds to an address obtained from the old methods.**
  - `AnyPublicKey` holding an Ed25519 key returned the legacy Ed25519 address. Use
    `getPublicKey().accountAddress()` if that is the one you need.
  - `AnyPublicKey` holding a post-quantum key, and MultiKey addresses, are unchanged.
- **Breaking:** `Account.generate(GenerateEd25519AccountArgs)`, `Ed25519Account.generate(…)` and
  `Account.fromPrivateKey(CreateEd25519AccountFromPrivateKeyArgs)` throw `IllegalArgumentException` for
  `legacy = false`. The flag was ignored and a legacy account with a different address was returned. Use
  `SingleKeyAccount.generateSingleKey()` / `SingleKeyAccount.fromPrivateKey(…)`.
- Ed25519 signing no longer recomputes the public key for every signature.
- **Breaking:** MultiEd25519 now follows the chain's format and limits.
  - `MultiEd25519Account.sign` / `signTransaction` return a `MultiEd25519Signature` by all signers instead
    of the first signer's 64-byte signature.
  - `MultiEd25519Account.fromPrivateKeys` keeps the first `threshold` private keys as signers, so
    `getPrivateKeys()` and `getSignerIndices()` have `threshold` entries. `from` requires exactly
    `threshold` different signers.
  - `MultiEd25519PublicKey` / `MultiEd25519Signature`: `toBytes()` is the raw key or signature and
    `serialize` adds a length prefix. More than 32 keys, or a bitmap that does not match the signatures,
    throws `IllegalArgumentException`.
  - `MultiEd25519Account.verifySignature` checks against all keys, not only the first.
- **Breaking:** Ed25519 derivation (`Ed25519Account.fromDerivationPath`, `Account.fromDerivationPath`,
  `Ed25519PrivateKey.fromDerivationPath`, `Bip44Utils.derivePrivateKey`) checks the words of the
  phrase and throws `IllegalArgumentException` if they are not in the BIP-39 English wordlist, or if there are not
  12, 15, 18, 21 or 24 of them. Previously any text was accepted. Keys derived from accepted phrases do not change.
  - A wrong checksum is still accepted, so that existing wallets keep working. Use `Bip39Utils.isValidMnemonic` to
    detect it.
  - **If your existing wallet was created from any other text**, recover it with the new
    `Ed25519Account.fromDerivationPathUnchecked(path, phrase)` (also on `Ed25519PrivateKey`, and
    `Bip44Utils.derivePrivateKeyUnchecked`), which behaves exactly as before.
- Phrases are converted to Unicode NFKD before use, as BIP-39 requires. Only `Bip44Utils.mnemonicToSeed` with
  non-ASCII text gives a different result.
- The SDK no longer puts BouncyCastle (or SpongyCastle) first in the JVM-wide list of security providers, which
  changed the cryptography of the whole application on first use. SHA3-256 comes from the platform, or directly
  from the BouncyCastle classes if the platform has none (older Android versions). An application that relied on
  the SDK to register the `BC` provider must do so itself.
- `waitForTransaction` waits up to 30 seconds, including time spent in requests (previously 11 polls, about 22
  seconds), and polls after 0.2 to 2 seconds instead of always 2.
- **Breaking:** `Network.DEVNET.getChainId()` throws `IllegalStateException` if the fullnode does not answer.
  Previously it returned 200, which is normally wrong. `MAINNET` and `TESTNET` no longer make a request.
- **Breaking:** an `AptosConfig` with `GasStationSettings` now submits through the gas station, as the README
  said. Previously the settings were ignored and the sender paid the gas. Set the new `feePayerAddress`: without
  it, submitting throws `IllegalStateException` instead of sending an unsponsored transaction. `endpoint` is the
  base URL, for example `https://api.testnet.aptoslabs.com/gs/v1`. `maxRetries` applies only to HTTP 429.

### Deprecated
- `MultiEd25519Account.getPublicKey()` returns only the first key. Use `getMultiEd25519PublicKey()`.
- `Bip39Utils.entropyToMnemonic(String)`. It uses only the first 16 characters of its input: a UUID, as the
  README recommended, gave a wallet with about 52 random bits instead of 128. The output is unchanged so that
  existing wallets can be recovered, but **consider moving funds out of wallets created this way**. Use
  `generateMnemonic()` or `entropyToMnemonic(byte[])`.
- `CryptoUtils.ensureCryptoProvider()`, which now does nothing.

### Fixed
- `Deserializer` rejects malformed BCS with an `IOException`: lengths beyond the remaining input
  (previously `OutOfMemoryError` or `NegativeArraySizeException` from a 5-byte input), non-canonical or
  overflowing ULEB128, bools other than 0 or 1, and invalid UTF-8 strings. Empty strings and vectors at
  the end of the input are now accepted. `KeylessPublicKey.fromHexString` rejects trailing bytes.
- `MoveOption` throws for `u128` / `u256` values that are negative or too large. Previously they were
  silently changed: `MoveOption.u128(2^128 + 5)` was encoded as `5`. Options of `U64Vector` and of other
  options are now supported.
- `TransactionArgument.String` and `TransactionArgument.U64Vector` are encoded correctly as script
  arguments (`TransactionArgument::Serialized`, tag 9). Previously the bytes were malformed. Entry function
  encoding is unchanged.
- String arguments, gas station requests and `HttpResponse` bodies always use UTF-8. On Java 17 with a
  non-UTF-8 locale (for example `LC_ALL=C` in a container), non-ASCII characters were replaced with `?`.
- MultiEd25519 accounts with a threshold above 1, or whose signer is not key 0, could not transact: only
  one signature was produced and `SignedTransaction` always claimed it came from key 0. All roles (sender,
  secondary signer, fee payer) now carry every signature with a matching bitmap, byte-identical to the
  TypeScript SDK. New `MultiEd25519Account.getMultiEd25519PublicKey()`,
  `MultiEd25519Signature.fromIndices` / `getSignerIndices`, and a `MultiEd25519Authenticator` constructor
  taking a public key and a multi-signature.
- **Security:** `MultiEd25519PublicKey.verifySignature` accepted one signature by the first key whatever the
  threshold. It now requires a `MultiEd25519Signature` with at least threshold valid signatures; a plain
  signature is accepted only for a threshold of 1.
- `waitForTransaction` gave up on the first 404, 408, 429, 5xx or connection error, although the transaction could
  still commit. These are now retried until the timeout; other 4xx errors are still reported at once. Errors name
  the transaction.
- `submitTransaction` looks the transaction up by hash after a connection error, timeout or 5xx, and returns it if
  the node has it. Otherwise the exception carries the hash. Transactions are still sent only once.
- `Network.getChainId()` called an endpoint that does not exist, so it always returned and remembered a hardcoded
  value. It now reads `GET /v1`.
- `getAccountCoinAmount` reports a balance that does not fit in a `long` with a clear `AptosClientException`.
- Creating an `AptosConfig` or `AptosClient` without a log level no longer resets the SDK's log level to DEBUG.
- `GasStationTransactionSubmitter` silently dropped secondary signers. They are now sent, and a transaction
  signed for a different fee payer is rejected.
- `GasStationClient` no longer prints the request to stderr when it fails.

## [2.1.0] - 2026-12-29

### Added
- FIPS 204 ML-DSA-44 post-quantum signature support (pure ML-DSA-44, empty context), built on the
  existing BouncyCastle `bcprov-jdk18on:1.87` dependency with no new dependencies (JDK 17 and
  Android compatible) (#41):
  - `MlDsa44PrivateKey` (32-byte FIPS 204 seed `ξ`, hedged/randomized default signing via
    `ParametersWithRandom` and CSPRNG, AIP-80 `ml-dsa-44-priv-`), `MlDsa44PublicKey` (1,312-byte
    public key, AIP-80 `ml-dsa-44-pub-`, SingleKey authentication key derivation
    `SHA3-256(BCS(AnyPublicKey) || 0x02)`), and `MlDsa44Signature` (2,420-byte signature, AIP-80
    `ml-dsa-44-sig-`, and `MlDsa44Signature.getSimulationSignature()` all-zero simulation dummy
    signature).
  - BCS wire-format variants `AnyPublicKey.VARIANT_ML_DSA_44` (`6`) and
    `AnySignature.VARIANT_ML_DSA_44` (`5`), with `SingleKeyAuthenticator` and
    `MultiKeyAuthenticator` scheme matching and exact BCS size accounting (`1,315` bytes per
    wrapped public key, `2,423` bytes per wrapped signature; up to 17 ML-DSA-44 signers fit within
    the 64 KiB transaction size limit).
  - `MlDsa44Account`, `Account.SigningScheme.ML_DSA_44`, scheme-aware `Account.generate` /
    `Account.fromPrivateKey` / `Account.fromDerivationPath` overloads, and `MultiKeyAccount`
    support for `MlDsa44Account` signers alongside Ed25519 and SLH-DSA-SHA2-128s.
  - SLIP-0010 / BIP-44 hardened mnemonic key derivation (`Bip44Utils.ML_DSA_44_SEED` =
    `"ML-DSA-44 seed"`, `Bip44Utils.deriveMlDsa44PrivateKey`,
    `Bip44Utils.deriveMlDsa44PrivateKeyFromSeed`, `MlDsa44PrivateKey.SLIP_0010_SEED`,
    `MlDsa44PrivateKey.fromDerivationPath`, `MlDsa44PrivateKey.fromDerivationPathInner`,
    `MlDsa44Account.createFromDerivationPath`) with BIP-39 English wordlist and checksum
    validation, returning the 32-byte derived key `k_d` directly as `ξ`.
  - Shared `aptos-core` crypto and signed-transaction vector verification
    (`ml_dsa_44_vectors.json` and `ml_dsa_44_signed_txn_vectors.json`: SingleKey sender,
    fee-payer, and 2-of-2 MultiKey).

### Changed
- `MultiKeyAccount` extra-signer selection now prefers smaller signatures in size order
  (`Ed25519 < ML-DSA-44 < SLH-DSA-SHA2-128s`), then lower key indices, when more than `threshold`
  signers are supplied (#41).
- Tightened strict AIP-80 parsing (shared across SLH-DSA-SHA2-128s and ML-DSA-44) to require exact
  `<prefix>0x<hex>` with lowercase `0x` and no surrounding whitespace, and rejected leading zeros
  on multi-digit BIP-44 / SLIP-0010 hardened path indices (#41).

### Security
- `MlDsa44PrivateKey` implements `javax.security.auth.Destroyable`: `destroy()` zeroes both the
  stored 32-byte seed and BouncyCastle's internal `MLDSAPrivateKeyParameters` copy (synchronized
  with secret readers to prevent TOCTOU races), `toString()` redacts the key, `equals` is
  constant-time, `hashCode` is derived from the public key, and `sign` reflectively zeroes
  BouncyCastle `MLDSASigner` secret-key copies (`k`, `s1`, `s2`, `t0`) after signing (#41).

## [2.0.1] - 2026-12-11

### Added
- Restored SLIP-0010/BIP-44 hardened mnemonic key derivation for SLH-DSA-SHA2-128s
  (`SlhDsaSha2128sPrivateKey.fromDerivationPath`, `SlhDsaSha2128sPrivateKey.fromDerivationPathInner`,
  `SlhDsaSha2128sPrivateKey.SLIP_0010_SEED`, `SlhDsaSha2128sAccount.createFromDerivationPath`,
  `Account.fromDerivationPath(path, mnemonic, SigningScheme.SLH_DSA_SHA2_128S)`, and the
  corresponding `Bip44Utils` / `Bip39Utils.isValidMnemonic` helpers), including BIP-39 English
  wordlist and checksum validation, matching `aptos-ts-sdk` PR #1003 (#34).
- `SignedTransaction.MAX_TRANSACTION_SIZE_BYTES` (65536, aptos-core's 64 KiB
  `max_transaction_size_in_bytes`) and `MultiKeyAuthenticator.serializedSize(...)` (#37).

### Changed
- **Breaking:** `MultiKeyAccount.fromPublicKeysAndSigners` / `from` / `fromPrivateKeys` now validate
  the MultiKey the way aptos-core does: `1 <= threshold <= N <= 32` (via `MultiKeyPublicKey`), at
  least `threshold` signers, and no two signers with the same key. Previously a 2-of-2 with one
  signer, duplicate signers, or a threshold above N (or above 255, which was truncated to a byte)
  were accepted and produced addresses or transactions the chain rejects (#37).
- **Breaking:** a `MultiKeyAccount` now signs with exactly `threshold` signers. When more signers
  are supplied, Ed25519 signers are preferred over SLH-DSA-SHA2-128s signers (64-byte vs
  7856-byte signatures), then lower key indices; `getSigners()`, `getSignerIndices()` and
  `getPrivateKeys()` return only the signing set. `fromPublicKeysAndSigners` no longer rejects more
  signers than the threshold, and `fromPrivateKeys(keys, k)` now produces `k` signatures instead of
  one per key (still valid on chain, and smaller) (#37).
- **Breaking:** `MultiKeyAccount.verifySignature` now throws `UnsupportedOperationException`, like
  `MultiKeyPublicKey.verifySignature`. It previously verified against the first Ed25519 key only,
  so a single signature from one key of a 2-of-2 returned `true`, and it threw
  `IllegalStateException` for accounts without an Ed25519 key (#37).
- **Breaking:** the `MultiKeyAuthenticator` constructors validate their inputs: `1 <= threshold <= N
  <= 32`, one signature per signer index, indices unique and in range, at least `threshold`
  signatures, and each signature of the same scheme as the key at its index. Out-of-order signer
  indices are sorted together with their signatures. Invalid inputs now fail at construction instead
  of at serialization (or not at all) (#37).
- **Breaking:** assembling a `SignedTransaction` larger than 64 KiB throws
  `IllegalArgumentException`. `MultiKeyAccount.signTransactionWithAuthenticator` checks the size
  before signing, so e.g. a MultiKey needing nine SLH-DSA signatures fails immediately instead of
  after several seconds of signing (#37).
- `MultiKeyAccount.getPublicKeys()` and the `MultiKeyAuthenticator` getters return unmodifiable
  copies; mutating the caller's list no longer desynchronizes the keys from the cached address (#37).
- Standardized `RawTransaction.DEFAULT_MAX_GAS` from `1_000_000L` to `2_000_000L` to match the
  Aptos TypeScript, Rust, and Go v2 SDKs. At the default gas unit price of `100`, accounts must
  hold at least `200_000_000` octas (`2.0 APT`) to satisfy the transaction fee balance check when
  using the default max gas limit (#36).

### Fixed
- `MultiKeyAuthenticator.getAuthenticationKey()` and `getPublicKey()` no longer throw
  `Unsupported public key type: AnyPublicKey` for keys pre-wrapped in `AnyPublicKey` (#37).
- Removed a stale duplicate Javadoc block ("A 4-byte bitmap") in `MultiKeyAuthenticator` (#37).

### Security
- `Bip44Utils` wipes intermediate secrets after use: the HMAC-SHA512 digest and its key /
  chain-code halves, the 37-byte child-derivation buffer holding the parent key, intermediate
  derived keys, the master seed in `derivePrivateKey`, the mnemonic bytes, and the PBKDF2 `U` /
  accumulator blocks (#37).
- `SlhDsaSha2128sPrivateKey.sign` wipes the SK.seed / SK.prf copies that BouncyCastle's
  `SLHDSASigner` makes on every `init` (zeroed reflectively after signing, as BouncyCastle has no
  API for it), making the 2.0.0 note "Temporary seed copies are wiped after use" accurate. Buffers
  internal to BouncyCastle's signing engine and the JDK's `SecretKeySpec` copies of HMAC keys
  remain out of reach (#37).

## [2.0.0] - 2026-12-04

### Added
- SLH-DSA-SHA2-128s post-quantum signature support (AIP-137), modeled on
  aptos-ts-sdk PR #802 and PR #1000: key generation, signing/verification via
  BouncyCastle FIPS 205 (cross-checked against `@noble/post-quantum`), BCS
  (de)serialization (`AnyPublicKey` variant 5, `AnySignature` variant 4),
  `SingleKeyAuthenticator` (variant 2) with `SingleSender` transaction wrapping,
  `SlhDsaSha2128sAccount` and scheme-aware `Account` factories, and AIP-80
  private-key strings (`slh-dsa-sha2-128s-priv-`). Mnemonic key derivation is
  deferred until finalized.
- `MultiKeyAccount` accepts `SlhDsaSha2128sAccount` (and `SingleKeyAccount`) signers
  alongside `Ed25519Account`, emitting `AnySignature` variant 4 for SLH-DSA signers.
  New `MultiKeyAccount.getSigners()`.
- AIP-80 strings for SLH-DSA-SHA2-128s public keys (`slh-dsa-sha2-128s-pub-`) and
  signatures (`slh-dsa-sha2-128s-sig-`): `toAIP80String()` and `fromHex(String, boolean strict)`,
  with the same strict/lenient rules as private keys.
- `SlhDsaSha2128sPrivateKey` implements `javax.security.auth.Destroyable`; `destroy()`
  zeroes the stored seeds and BouncyCastle's internal secret key. Temporary seed copies are
  wiped after use; `equals` is constant-time and `hashCode` is derived from the public key.
- `SlhDsaSha2128sAccount.getPrivateKeyAIP80String()`.
- `MultiKeyPublicKey` (scheme 3, `vector<AnyPublicKey> || u8 threshold`) and
  `MultiKeyAccount.getMultiKeyPublicKey()`, which returns the account's actual public key.
- Account-level multi-agent and fee-payer signing: `RawTransactionWithData` (`multiAgent` /
  `feePayer`, salt `APTOS::RawTransactionWithData`, aptos-core enum layout) with
  `signingMessage()`, `Account.signTransactionWithAuthenticator(RawTransactionWithData)` /
  `Account.signTransaction(RawTransactionWithData)` for every account type, and
  `SignedTransaction.multiAgent(...)` / `SignedTransaction.feePayer(...)` assembling
  TransactionAuthenticator `MultiAgent` (2) / `FeePayer` (3)
  (`TransactionAuthenticatorMultiAgent`, `TransactionAuthenticatorFeePayer`).
  `SignedTransaction.getTransactionAuthenticator()` exposes the serialized authenticator.
- Shared aptos-core signed-transaction vectors (`slh_dsa_sha2_128s_signed_txn_vectors.json`:
  SingleKey SLH-DSA sender, SLH-DSA sender with Ed25519 fee payer, 2-of-2 MultiKey) are checked
  byte-for-byte, including signatures, in `SlhDsaSignedTransactionVectorTest`.
- Automated Maven Central publishing workflow with GPG signing, SLSA build provenance
  attestations, manual Central Portal approval, and unit/integration CI profiles with JaCoCo
  coverage.

### Changed
- **Breaking — license change:** Adopted the Aptos Innovation-Enabling Source Code License
  (replacing Apache License 2.0). Added a top-level `LICENSE` file, bundled it into
  `META-INF/LICENSE` in the published JAR, and updated the `pom.xml` license metadata. Each
  released version automatically converts to Apache License 2.0 four years after publication.
- **Breaking — derived addresses change:** `SingleKeyAccount` now implements the on-chain
  SingleKey scheme, as its name and the TypeScript SDK's `SingleKeyAccount` imply. It signs with
  `SingleKeyAuthenticator` (AccountAuthenticator variant 2 wrapping `AnyPublicKey`/`AnySignature`
  variant 0, sent as TransactionAuthenticator `SingleSender`) and its address is
  `sha3_256(BCS(AnyPublicKey) || 0x02)` = `sha3_256(0x00 || 0x20 || pk || 0x02)`. It previously
  produced the legacy `Ed25519` authenticator (variant 0) and the legacy address
  `sha3_256(pk || 0x00)`. This also affects `Account.fromPrivateKey(CreateAccountFromPrivateKeyArgs)`
  with `legacy = false`. **Accounts created this way before now live at the legacy address:**
  keep using them with `Ed25519Account.fromPrivateKey(key)` or the new
  `SingleKeyAccount.toLegacyEd25519Account()`. `getPublicKey()` still returns the raw
  `Ed25519PublicKey`; new `getAnyPublicKey()`, `getAuthenticationKey()`,
  `SingleKeyAccount.authenticationKey(Ed25519PublicKey)` and
  `SingleKeyAccount.fromPrivateKey(Ed25519PrivateKey, AccountAddress)`.
- `AccountAddress.fromHex` now follows AIP-40: besides the 64-hex-character long form it accepts
  the short form of special addresses `0x0`-`0xf` (e.g. `"0x1"`), as the class Javadoc example
  already showed. Other short addresses (e.g. `"0xb0b"`) are still rejected, now with a message
  pointing to the new `AccountAddress.fromHexRelaxed`, which left-pads any 1-64 character
  address. New `AccountAddress.isSpecial()`.
- **Breaking:** `Ed25519PrivateKey.toString()` now returns `Ed25519PrivateKey{<redacted>}`
  instead of the `0x`-prefixed key hex, so keys no longer leak through logging or string
  concatenation. Use `toHexString()` (or `Ed25519Account.getPrivateKeyHex()`) to export a key.
- `SlhDsaSha2128sAccount.getPrivateKeyHex()` now returns raw `0x`-prefixed hex, matching
  `Ed25519Account.getPrivateKeyHex()`; use `getPrivateKeyAIP80String()` for the AIP-80 form.
- `MultiKeyAccount.signWithAuthenticator` / `signTransactionWithAuthenticator` now sign with
  every signer (previously only the first, which produced an authenticator whose signature
  count did not match its bitmap when there was more than one signer).
- Updated Maven dependencies and plugins to their latest stable versions, including
  BouncyCastle 1.82 → 1.87, Gson 2.15.0, SLF4J 2.0.20, JUnit 5.11.0 → 6.1.3 (test scope;
  major bump requiring Java 17, which the SDK already targets), and Mockito 5.24.0. OkHttp is
  intentionally held at 4.12.0 (see `pom.xml` comment): OkHttp 5 splits into
  JVM/Android artifacts that a single Android-compatible jar cannot adopt safely yet.

### Deprecated
- `MultiKeyAccount.getPublicKey()` returns only the first Ed25519 key (and throws when there is
  none); use `getMultiKeyPublicKey()` or `getPublicKeys()`.

### Fixed
- Fixed `Transaction.toBcsBytes()` returning empty bytes (#16).
- Fixed `TransactionArgument` `U128` and `U256` tagged `serialize()` encoding values big-endian
  instead of little-endian, and rejected negative or oversized values (#16).
- Fixed `MultiEd25519PublicKey.authKey()`, `MultiEd25519Authenticator.getAuthenticationKey()`,
  and `MultiKeyAuthenticator.getAuthenticationKey()` deriving authentication keys from only the
  first public key instead of matching the multi-signature account address (#16).
- `MultiKeyAuthenticator` now encodes the signatures bitmap as aptos-core's `BitVec` does,
  `ceil(num_public_keys / 8)` bytes, instead of a fixed 4 bytes. Both are accepted on chain, but
  only the canonical form produces the same transaction bytes and hash as aptos-core (and the
  shared signed-transaction vectors). Signer indices outside the key list are now rejected.
- `SingleKeyAccount.signTransaction` now signs `sha3_256("APTOS::RawTransaction") || BCS(txn)`
  (previously it signed `sha3_256("APTOS::RawTransaction" || BCS(txn))`, which the chain rejects).
  New `RawTransaction.signingMessage()` and `CryptoUtils.signingMessage(salt, bytes)` helpers.
- `Ed25519PublicKey.deserialize` now reads the ULEB128 length prefix that `serialize` writes, so
  `AnyPublicKey` (and MultiKey public keys) holding Ed25519 keys round-trip.
- `AnyPublicKey.deserialize` / `AnySignature.deserialize` raise a descriptive `IOException` for
  variants the SDK has no key type for (Secp256k1, Secp256r1/WebAuthn, FederatedKeyless,
  Keyless signatures) instead of a generic unknown-variant error.

## [1.2.0] - 2025-11-20

### Added
- Orderless transaction payload support (`TransactionInnerPayloadV1`, `TransactionExecutable`,
  `TransactionExecutableEntryFunction`, `TransactionExtraConfig`, `TransactionExtraConfigV1`)
  and supporting `MoveOption` / `TransactionArgument` serialization (#10).

## [1.1.8] - 2024

### Changed
- Updated BouncyCastle dependency to version 1.82

## [1.1.6] - 2024

### Added
- Comprehensive logging system with configurable log levels
- Support for custom network configurations
- Enhanced JavaDoc documentation

### Changed
- Improved error handling and exception messages
- Updated dependencies for better compatibility

## [1.1.0] - 2024

### Added
- Gas Station (sponsored transactions) support
- Multi-Key account support with mixed signature schemes
- Keyless public key support for OAuth/passkey authentication
- Move Option type support for optional parameters
- Plugin system for extensibility
- BIP39/BIP44 hierarchical deterministic wallet support

### Changed
- Refactored account creation APIs for better flexibility
- Improved transaction signing and submission flow

## [1.0.0] - 2024

### Added
- Initial release of Japtos SDK
- Ed25519 account support
- Multi-Ed25519 multi-signature account support
- Transaction construction and signing
- BCS serialization support
- HTTP client for Aptos API interactions
- Account address and authentication key management
- Basic cryptographic utilities

[Unreleased]: https://github.com/aptos-labs/japtos/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/aptos-labs/japtos/compare/v2.0.1...v2.1.0
[2.0.1]: https://github.com/aptos-labs/japtos/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/aptos-labs/japtos/releases/tag/v2.0.0
[1.2.0]: https://github.com/aptos-labs/japtos/compare/74d1077...bcff014
[1.1.8]: https://github.com/aptos-labs/japtos/compare/v1.1.6...v1.1.8
[1.1.6]: https://github.com/aptos-labs/japtos/compare/v1.1.0...v1.1.6
[1.1.0]: https://github.com/aptos-labs/japtos/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/aptos-labs/japtos/releases/tag/v1.0.0

