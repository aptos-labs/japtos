package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.utils.HexUtils;

/**
 * AIP-80 string parsing shared by the SLH-DSA-SHA2-128s key and signature types.
 *
 * <p>Lenient mode accepts raw hex (optional {@code 0x}) or the AIP-80 form
 * ({@code <prefix>0x<hex>}, where the {@code 0x} after the prefix is optional).
 * Strict mode requires the full AIP-80 form {@code <prefix>0x<hex>}.</p>
 */
final class SlhDsaAip80 {
    private SlhDsaAip80() {
    }

    /**
     * @param typeName  type name used in the null-input message, e.g. {@code "PrivateKey"}
     * @param humanName name used in the non-compliance message, e.g. {@code "private key"}
     */
    static byte[] parse(String input, String prefix, boolean strict, String typeName, String humanName) {
        if (input == null) {
            throw new IllegalArgumentException(typeName + " hex string cannot be null");
        }
        String value = input.trim();
        if (value.startsWith(prefix)) {
            value = value.substring(prefix.length());
            if (strict && !value.startsWith("0x") && !value.startsWith("0X")) {
                throw notCompliant(humanName);
            }
        } else if (strict) {
            throw notCompliant(humanName);
        }
        return HexUtils.hexToBytes(value);
    }

    static String format(String prefix, byte[] bytes) {
        return prefix + "0x" + HexUtils.bytesToHex(bytes);
    }

    private static IllegalArgumentException notCompliant(String humanName) {
        return new IllegalArgumentException("Invalid HexString input while parsing "
                + humanName + ". Must be AIP-80 compliant string.");
    }
}
