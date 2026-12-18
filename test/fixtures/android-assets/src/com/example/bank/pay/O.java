package com.example.bank.pay;
public final class O {
    public static String t(String orderNo, int[] amounts, int discount) {
        long sum = 0;
        for (int a : amounts) sum += a;
        sum = Math.max(0, sum - discount);
        return "orderNo=" + orderNo + "&amount=" + sum + "&currency=CNY";
    }
}
