package com.amap.api.location;

/** 测试用：模拟高德定位 SDK 的 AMapLocation（真实 SDK 中同样继承 android.location.Location） */
public class AMapLocation extends android.location.Location {
    public AMapLocation(android.location.Location l) { super(l); }
}
