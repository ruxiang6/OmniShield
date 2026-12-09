package com.baidu.location;

/** 测试用：模拟百度定位 SDK 的 BDLocation（真实 SDK 中不是 Location 子类） */
public class BDLocation {
    private final double la, lo;
    public BDLocation(double la, double lo) { this.la = la; this.lo = lo; }
    public double getLatitude() { return la; }
    public double getLongitude() { return lo; }
}
