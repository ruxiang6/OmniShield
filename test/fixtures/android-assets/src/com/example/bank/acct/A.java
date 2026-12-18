package com.example.bank.acct;
public final class A {
    public static String p(String user, String password) throws Exception {
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        return com.example.bank.u.Q.hex(md.digest((user + ":" + password + ":salt-2026").getBytes("UTF-8"))).substring(0, 12);
    }
    public static boolean ok(String user) { return user != null && user.length() >= 4; }
}
