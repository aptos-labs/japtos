package com.aptoslabs.japtos.bcs;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * BCS (Binary Canonical Serialization) deserializer for reading Aptos blockchain types.
 * Matches the TypeScript SDK's Deserializer implementation.
 */
public class Deserializer {
    private final ByteArrayInputStream buffer;
    
    public Deserializer(byte[] data) {
        this.buffer = new ByteArrayInputStream(data);
    }
    
    /**
     * Deserializes a string (length-prefixed UTF-8 bytes).
     *
     * @return the deserialized string
     * @throws IOException if deserialization fails, including when the bytes are not valid UTF-8
     */
    public String deserializeString() throws IOException {
        byte[] bytes = deserializeBytes();
        // Strict decoding: new String(...) would silently replace malformed input with U+FFFD.
        return java.nio.charset.StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
    }
    
    /**
     * Deserializes a byte array (length-prefixed).
     *
     * @return the deserialized byte array
     * @throws IOException if deserialization fails
     */
    public byte[] deserializeBytes() throws IOException {
        int length = deserializeUleb128AsU32();
        return deserializeFixedBytes(length);
    }
    
    /**
     * Deserializes a fixed number of bytes.
     *
     * @param length the number of bytes to read
     * @return the deserialized bytes
     * @throws IOException if not enough bytes available
     */
    public byte[] deserializeFixedBytes(int length) throws IOException {
        // Check before allocating: the length may come from untrusted input. A negative value is a
        // u32 above Integer.MAX_VALUE, which can never be satisfied.
        if (length < 0 || length > buffer.available()) {
            throw new IOException("Not enough bytes: expected " + Integer.toUnsignedString(length)
                    + ", got " + buffer.available());
        }
        byte[] bytes = new byte[length];
        if (length > 0) { // ByteArrayInputStream.read returns -1, not 0, for an empty read at the end
            buffer.read(bytes, 0, length);
        }
        return bytes;
    }
    
    /**
     * Deserializes a boolean value.
     *
     * @return the deserialized boolean
     * @throws IOException if deserialization fails, including for any byte other than 0 or 1
     */
    public boolean deserializeBool() throws IOException {
        int value = buffer.read();
        if (value == -1) {
            throw new IOException("Unexpected end of input");
        }
        if (value > 1) {
            throw new IOException("Invalid BCS bool: " + value);
        }
        return value == 1;
    }
    
    /**
     * Deserializes a u8 value.
     *
     * @return the deserialized u8 as a byte
     * @throws IOException if deserialization fails
     */
    public byte deserializeU8() throws IOException {
        int value = buffer.read();
        if (value == -1) {
            throw new IOException("Unexpected end of input");
        }
        return (byte) value;
    }
    
    /**
     * Deserializes a u16 value (little-endian).
     *
     * @return the deserialized u16 as a short
     * @throws IOException if deserialization fails
     */
    public short deserializeU16() throws IOException {
        byte[] bytes = deserializeFixedBytes(2);
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getShort();
    }
    
    /**
     * Deserializes a u32 value (little-endian).
     *
     * @return the deserialized u32 as an int
     * @throws IOException if deserialization fails
     */
    public int deserializeU32() throws IOException {
        byte[] bytes = deserializeFixedBytes(4);
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }
    
    /**
     * Deserializes a u64 value (little-endian).
     *
     * @return the deserialized u64 as a long
     * @throws IOException if deserialization fails
     */
    public long deserializeU64() throws IOException {
        byte[] bytes = deserializeFixedBytes(8);
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }
    
    /**
     * Deserializes a ULEB128-encoded u32 value.
     *
     * @return the deserialized u32 value (values above {@link Integer#MAX_VALUE} come back negative,
     * as for {@link #deserializeU32()})
     * @throws IOException if deserialization fails, including for values above the u32 range and
     *                     non-canonical encodings (trailing zero groups)
     */
    public int deserializeUleb128AsU32() throws IOException {
        int value = 0;
        int shift = 0;
        
        while (true) {
            int byte_ = buffer.read();
            if (byte_ == -1) {
                throw new IOException("Unexpected end of input while reading ULEB128");
            }
            
            if (shift == 28 && byte_ > 0x0F) {
                throw new IOException("ULEB128 value exceeds u32 range");
            }
            if (shift > 0 && byte_ == 0) {
                throw new IOException("Non-canonical ULEB128 encoding");
            }
            
            value |= ((byte_ & 0x7F) << shift);
            
            if ((byte_ & 0x80) == 0) {
                break;
            }
            
            shift += 7;
        }
        
        return value;
    }
    
    /**
     * Checks that all input has been consumed. Call this after reading a complete top-level value.
     *
     * @throws IOException if unread bytes remain
     */
    public void assertFinished() throws IOException {
        if (buffer.available() != 0) {
            throw new IOException("Unexpected trailing bytes: " + buffer.available());
        }
    }
    
    /**
     * Gets the number of bytes remaining in the buffer.
     *
     * @return number of unread bytes
     */
    public int remaining() {
        return buffer.available();
    }
}

