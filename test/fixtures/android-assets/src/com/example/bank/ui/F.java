package com.example.bank.ui;
public final class F {
    public static String pad(String s, int n) {
        StringBuilder b = new StringBuilder(s);
        while (b.length() < n) b.append('.');
        return b.toString();
    }
    public static int sum(int a, int b) { return a + b; }
}
