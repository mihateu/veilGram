package org.telegram.vpnbypass.core.util;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Android API 23-compatible RFC 4648 Base64 and Base64URL encoder/decoder
 * with strict character and padding validation.
 */
public final class Base64Compat {

    private static final char[] STD_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    private static final char[] URL_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();

    private static final int[] STD_DECODE = buildDecodeTable(STD_ALPHABET);
    private static final int[] URL_DECODE = buildDecodeTable(URL_ALPHABET);

    private Base64Compat() {
    }

    public static byte[] decode(String input) {
        return decodeInternal(input, STD_DECODE);
    }

    public static byte[] decodeUrl(String input) {
        return decodeInternal(input, URL_DECODE);
    }

    public static String encode(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Input byte array must not be null");
        }
        return encodeInternal(data, STD_ALPHABET, true);
    }

    public static String encodeUrlNoPad(byte[] data) {
        if (data == null) {
            throw new IllegalArgumentException("Input byte array must not be null");
        }
        return encodeInternal(data, URL_ALPHABET, false);
    }

    private static int[] buildDecodeTable(char[] alphabet) {
        int[] table = new int[128];
        Arrays.fill(table, -1);
        for (int i = 0; i < alphabet.length; i++) {
            table[alphabet[i]] = i;
        }
        return table;
    }

    private static byte[] decodeInternal(String input, int[] table) {
        if (input == null) {
            throw new IllegalArgumentException("Base64 input must not be null");
        }
        int len = input.length();
        if (len == 0) {
            return new byte[0];
        }

        int padCount = 0;
        while (padCount < len && input.charAt(len - 1 - padCount) == '=') {
            padCount++;
        }
        if (padCount > 2) {
            throw new IllegalArgumentException("Invalid Base64 padding length");
        }
        if (padCount > 0 && (len % 4) != 0) {
            throw new IllegalArgumentException("Padded Base64 input length must be a multiple of 4");
        }

        int dataLen = len - padCount;
        int rem = dataLen % 4;
        if (rem == 1) {
            throw new IllegalArgumentException("Invalid Base64 unit length");
        }

        int outLen = (dataLen / 4) * 3 + (rem == 2 ? 1 : (rem == 3 ? 2 : 0));
        byte[] out = new byte[outLen];

        int inIdx = 0;
        int outIdx = 0;
        int fullQuads = dataLen / 4;
        for (int i = 0; i < fullQuads; i++) {
            int c0 = decodeChar(input.charAt(inIdx++), table);
            int c1 = decodeChar(input.charAt(inIdx++), table);
            int c2 = decodeChar(input.charAt(inIdx++), table);
            int c3 = decodeChar(input.charAt(inIdx++), table);
            int triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
            out[outIdx++] = (byte) ((triple >>> 16) & 0xFF);
            out[outIdx++] = (byte) ((triple >>> 8) & 0xFF);
            out[outIdx++] = (byte) (triple & 0xFF);
        }

        if (rem == 2) {
            int c0 = decodeChar(input.charAt(inIdx++), table);
            int c1 = decodeChar(input.charAt(inIdx), table);
            out[outIdx] = (byte) ((c0 << 2) | (c1 >>> 4));
        } else if (rem == 3) {
            int c0 = decodeChar(input.charAt(inIdx++), table);
            int c1 = decodeChar(input.charAt(inIdx++), table);
            int c2 = decodeChar(input.charAt(inIdx), table);
            int val = (c0 << 12) | (c1 << 6) | c2;
            out[outIdx++] = (byte) ((val >>> 10) & 0xFF);
            out[outIdx] = (byte) ((val >>> 2) & 0xFF);
        }

        return out;
    }

    private static int decodeChar(char ch, int[] table) {
        if (ch >= 128) {
            throw new IllegalArgumentException("Illegal Base64 character");
        }
        int v = table[ch];
        if (v < 0) {
            throw new IllegalArgumentException("Illegal Base64 character");
        }
        return v;
    }

    private static String encodeInternal(byte[] data, char[] alphabet, boolean pad) {
        if (data.length == 0) {
            return "";
        }
        int fullTriples = data.length / 3;
        int rem = data.length % 3;
        int outLen = fullTriples * 4 + (rem == 0 ? 0 : (pad ? 4 : rem + 1));
        byte[] out = new byte[outLen];

        int inIdx = 0;
        int outIdx = 0;
        for (int i = 0; i < fullTriples; i++) {
            int b0 = data[inIdx++] & 0xFF;
            int b1 = data[inIdx++] & 0xFF;
            int b2 = data[inIdx++] & 0xFF;
            int triple = (b0 << 16) | (b1 << 8) | b2;
            out[outIdx++] = (byte) alphabet[(triple >>> 18) & 0x3F];
            out[outIdx++] = (byte) alphabet[(triple >>> 12) & 0x3F];
            out[outIdx++] = (byte) alphabet[(triple >>> 6) & 0x3F];
            out[outIdx++] = (byte) alphabet[triple & 0x3F];
        }

        if (rem == 1) {
            int b0 = data[inIdx] & 0xFF;
            out[outIdx++] = (byte) alphabet[b0 >>> 2];
            out[outIdx++] = (byte) alphabet[(b0 << 4) & 0x3F];
            if (pad) {
                out[outIdx++] = '=';
                out[outIdx] = '=';
            }
        } else if (rem == 2) {
            int b0 = data[inIdx++] & 0xFF;
            int b1 = data[inIdx] & 0xFF;
            out[outIdx++] = (byte) alphabet[b0 >>> 2];
            out[outIdx++] = (byte) alphabet[((b0 << 4) | (b1 >>> 4)) & 0x3F];
            out[outIdx++] = (byte) alphabet[(b1 << 2) & 0x3F];
            if (pad) {
                out[outIdx] = '=';
            }
        }

        return new String(out, StandardCharsets.US_ASCII);
    }
}
