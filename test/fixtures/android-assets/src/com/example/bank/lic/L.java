package com.example.bank.lic;
import java.security.MessageDigest;
public final class L {
    public static boolean c(String code, String device) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest((device + "|bank-license").getBytes("UTF-8"));
        return com.example.bank.u.Q.hex(d).startsWith(code.toLowerCase());
    }
}
