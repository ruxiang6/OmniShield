package com.example.paysdk;

import android.util.Log;
import com.example.paysdk.internal.Signer;

/** 演示用支付 SDK：公开 API + 内部实现 + 字符串常量 + 日志 */
public class PaySdk {
    public static final String VERSION = "2.1.0";
    private static final String API_HOST = "https://pay-api.bank.example.com/v2";
    private static final String TAG = "PaySdk";
    private final String merchant;

    public PaySdk(String merchant) {
        this.merchant = merchant;
        Log.d(TAG, "init merchant=" + merchant);
    }

    public String sign(String order, long amount) {
        String s = new Signer(merchant).sign(order + "|" + amount);
        Log.i(TAG, "signed " + order);
        return s;
    }

    public String endpoint(Channel c) {
        switch (c.code()) {
            case "wx": return API_HOST + "/wechat";
            case "ali": return API_HOST + "/alipay";
            default: return API_HOST + "/card";
        }
    }

    public void pay(String order, Callback cb) {
        try {
            if (order == null || order.isEmpty()) throw new IllegalArgumentException("empty order");
            cb.onResult(true, sign(order, 100));
        } catch (Exception e) {
            e.printStackTrace();
            cb.onResult(false, e.getMessage());
        }
    }

    /** 代码虚拟化自检（结果由宿主显示，原版 / 加固版逐字比对） */
    public static String selfTest() {
        return com.example.paysdk.internal.Calc.selfTest();
    }

    public interface Callback {
        void onResult(boolean ok, String data);
    }

    public enum Channel {
        WECHAT("wx"), ALIPAY("ali"), CARD("card");
        private final String code;
        Channel(String c) { code = c; }
        public String code() { return code; }
    }
}
