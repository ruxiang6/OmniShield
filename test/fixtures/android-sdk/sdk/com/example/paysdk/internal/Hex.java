package com.example.paysdk.internal;

/** 包内可见的工具类：不是公开 API，加固后应被改名 */
final class Hex {
    private static final String DIGITS = "0123456789abcdef";

    static String of(byte[] b, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.append(DIGITS.charAt((b[i] >> 4) & 15)).append(DIGITS.charAt(b[i] & 15));
        return sb.toString();
    }
}
