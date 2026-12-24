package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.utils.HexUtils;

/**
 * AIP-80 string parsing and formatting shared by post-quantum key and signature types.
 *
 * <p>Lenient mode accepts raw hex (optional {@code 0x}) or the AIP-80 form
 * ({@code <prefix>0x<hex>}, where the {@code 0x} after the prefix is optional) and trims
 * surrounding whitespace. Strict mode requires the exact AIP-80 form {@code <prefix>0x<hex>}
 * with literal lowercase {@code 0x} and no leading or trailing whitespace.</p>
 */
final class Aip80 {
    private Aip80() {
    }

    /**
     * @param typeName  type name used in the null-input message, e.g. {@code "PrivateKey"}
     * @param humanName name used in the non-compliance message, e.g. {@code "private key"}
     */
    static byte[] parse(String input, String prefix, boolean strict, String typeName, String humanName) {
        if (input == null) {
            throw new IllegalArgumentException(typeName + " hex string cannot be null");
        }
        String value = strict ? input : input.trim();
        if (value.startsWith(prefix)) {
            value = value.substring(prefix.length());
            if (strict && !value.startsWith("0x")) {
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
