package com.example.bank.env;
public final class E {
    public static int r() {
        int f = 0;
        String[] paths = {"/system/xbin/su", "/system/bin/su", "/sbin/su", "/data/local/tmp/frida-server"};
        for (String p : paths) if (new java.io.File(p).exists()) f |= 1;
        if (android.os.Build.TAGS != null && android.os.Build.TAGS.contains("test-keys")) f |= 2;
        if (android.os.Build.FINGERPRINT.startsWith("generic") || android.os.Build.HARDWARE.contains("goldfish")) f |= 4;
        return f;
    }
}
