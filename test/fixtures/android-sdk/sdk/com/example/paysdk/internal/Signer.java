package com.example.paysdk.internal;

import java.security.MessageDigest;

public final class Signer {
    private static final String SALT = "sdk-secret-salt-77ab";
    private final String merchant;

    public Signer(String m) { merchant = m; }

    public String sign(String data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest((SALT + merchant + data).getBytes("UTF-8"));
            return Hex.of(h, 6);
        } catch (Exception e) {
            System.out.println("sign failed " + e);
            return "ERR";
        }
    }
}
