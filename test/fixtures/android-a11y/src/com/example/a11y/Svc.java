package com.example.a11y;

import android.accessibilityservice.AccessibilityService;
import android.view.accessibility.AccessibilityEvent;

/** 测试用：模拟「读屏 / 自动点击」类第三方无障碍服务 */
public class Svc extends AccessibilityService {
    public void onAccessibilityEvent(AccessibilityEvent e) {}
    public void onInterrupt() {}
}
