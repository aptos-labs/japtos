package com.aptoslabs.japtos.core.crypto;

import com.aptoslabs.japtos.account.Ed25519Account;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class Ed25519PrivateKeyRedactionTest {

    @Test
    @DisplayName("Ed25519PrivateKey.toString() is redacted; explicit hex export still works")
    void toStringRedacted() {
        Ed25519PrivateKey ed = Ed25519PrivateKey.generate();
        assertEquals("Ed25519PrivateKey{<redacted>}", ed.toString());
        assertFalse(ed.toString().contains(ed.toHexString()));
        assertFalse(String.valueOf(ed).contains(ed.toHexString()));
        assertEquals("0x" + ed.toHexString(), Ed25519Account.fromPrivateKey(ed).getPrivateKeyHex());
        assertEquals(ed, Ed25519PrivateKey.fromHex(Ed25519Account.fromPrivateKey(ed).getPrivateKeyHex()));
    }
}
