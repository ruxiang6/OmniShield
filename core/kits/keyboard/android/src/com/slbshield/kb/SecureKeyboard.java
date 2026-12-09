package com.slbshield.kb;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.os.Build;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityNodeInfo;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/**
 * SLB-Shield 安全键盘：自绘键盘（不经过系统输入法），每次弹出随机布局；窗口禁止截屏 / 录屏、被其他窗口遮挡时不接收触摸、
 * 对无障碍服务隐藏按键；按键不做按下高亮（防录屏 / 旁观看出按了哪个键）。输入直接交给 SecureInput，不产生 KeyEvent。
 */
public final class SecureKeyboard {
    public static final int MODE_NUMBER = 1, MODE_FULL = 2;
    /** 仅自动化测试：每次布局后回调按键中心坐标（正式包不要设置） */
    public interface DebugListener {
        void layout(String keys);
    }

    public static volatile DebugListener debugListener;

    interface Sink {
        void key(int ch);
        void del();
        void done();
    }

    private final Dialog dialog;
    private final KeyView view;

    SecureKeyboard(Activity act, int mode, boolean shuffleLetters, Sink sink) {
        dialog = new Dialog(act);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        view = new KeyView(act, mode, shuffleLetters, sink);
        dialog.setContentView(view);
        dialog.setCanceledOnTouchOutside(false);
        Window w = dialog.getWindow();
        w.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));
        w.setGravity(Gravity.BOTTOM);
        w.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT);
        w.clearFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);
        w.addFlags(WindowManager.LayoutParams.FLAG_SECURE | WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL | WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);
        // Android 12+：键盘显示期间隐藏其他应用的悬浮窗（需要普通权限 HIDE_OVERLAY_WINDOWS，组件包清单已声明）
        if (Build.VERSION.SDK_INT >= 31 && act.checkSelfPermission("android.permission.HIDE_OVERLAY_WINDOWS") == android.content.pm.PackageManager.PERMISSION_GRANTED) {
            try {
                w.setHideOverlayWindows(true);
            } catch (SecurityException ignored) {
            }
        }
    }

    void show() {
        view.shuffle();
        if (!dialog.isShowing()) dialog.show();
    }

    void hide() {
        if (dialog.isShowing()) dialog.dismiss();
    }

    boolean showing() {
        return dialog.isShowing();
    }

    static final class Key {
        final String label;
        final int code; // >0 字符；-1 删除 -2 完成 -3 切换大小写 -4 切换符号 -5 切回字母
        final float weight;
        RectF r;

        Key(String label, int code, float weight) {
            this.label = label;
            this.code = code;
            this.weight = weight;
        }
    }

    static final class KeyView extends View {
        private static final String SYMBOLS = "!@#$%^&*()-_=+[]{};:'\",.<>/?`~\\|";
        private final int mode;
        private final boolean shuffleLetters;
        private final Sink sink;
        private final SecureRandom rnd = new SecureRandom();
        private final Paint bg = new Paint(), keyBg = new Paint(Paint.ANTI_ALIAS_FLAG), txt = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final float dp;
        private final List<List<Key>> rows = new ArrayList<>();
        private boolean upper, symbols;

        KeyView(Context c, int mode, boolean shuffleLetters, Sink sink) {
            super(c);
            this.mode = mode;
            this.shuffleLetters = shuffleLetters;
            this.sink = sink;
            dp = c.getResources().getDisplayMetrics().density;
            bg.setColor(0xffd1d5db);
            keyBg.setColor(Color.WHITE);
            txt.setColor(0xff111827);
            txt.setTextAlign(Paint.Align.CENTER);
            txt.setTextSize(20 * dp);
            setFilterTouchesWhenObscured(true);
            setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
            setHapticFeedbackEnabled(false);
            setSoundEffectsEnabled(false);
            setContentDescription(null);
        }

        @Override
        public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
            // 不向无障碍服务暴露任何按键信息
        }

        private void shuffle(char[] a) {
            for (int i = a.length - 1; i > 0; i--) {
                int j = rnd.nextInt(i + 1);
                char t = a[i];
                a[i] = a[j];
                a[j] = t;
            }
        }

        void shuffle() {
            rows.clear();
            if (mode == MODE_NUMBER) {
                char[] d = "0123456789".toCharArray();
                shuffle(d);
                for (int r = 0; r < 3; r++) {
                    List<Key> row = new ArrayList<>();
                    for (int k = 0; k < 3; k++) row.add(new Key(String.valueOf(d[r * 3 + k]), d[r * 3 + k], 1));
                    rows.add(row);
                }
                List<Key> last = new ArrayList<>();
                last.add(new Key("删除", -1, 1));
                last.add(new Key(String.valueOf(d[9]), d[9], 1));
                last.add(new Key("完成", -2, 1));
                rows.add(last);
            } else if (symbols) {
                char[] s = SYMBOLS.toCharArray();
                if (shuffleLetters) shuffle(s);
                int p = 0;
                for (int r = 0; r < 3; r++) {
                    List<Key> row = new ArrayList<>();
                    for (int k = 0; k < 10 && p < s.length; k++, p++) row.add(new Key(String.valueOf(s[p]), s[p], 1));
                    rows.add(row);
                }
                List<Key> last = rows.get(2);
                while (p < s.length) last.add(new Key(String.valueOf(s[p]), s[p++], 1));
                List<Key> b = new ArrayList<>();
                b.add(new Key("ABC", -5, 1.5f));
                b.add(new Key("删除", -1, 1.5f));
                b.add(new Key("完成", -2, 1.5f));
                rows.add(b);
            } else {
                char[] d = "1234567890".toCharArray();
                shuffle(d);
                String[] lr = {"qwertyuiop", "asdfghjkl", "zxcvbnm"};
                if (shuffleLetters) {
                    char[] all = "qwertyuiopasdfghjklzxcvbnm".toCharArray();
                    shuffle(all);
                    String a = new String(all);
                    lr = new String[]{a.substring(0, 10), a.substring(10, 19), a.substring(19)};
                }
                List<Key> nr = new ArrayList<>();
                for (char ch : d) nr.add(new Key(String.valueOf(ch), ch, 1));
                rows.add(nr);
                for (int r = 0; r < 3; r++) {
                    List<Key> row = new ArrayList<>();
                    if (r == 2) row.add(new Key(upper ? "小写" : "大写", -3, 1.5f));
                    for (char ch : lr[r].toCharArray()) {
                        char cc = upper ? Character.toUpperCase(ch) : ch;
                        row.add(new Key(String.valueOf(cc), cc, 1));
                    }
                    if (r == 2) row.add(new Key("删除", -1, 1.5f));
                    rows.add(row);
                }
                List<Key> b = new ArrayList<>();
                b.add(new Key("符号", -4, 1.5f));
                b.add(new Key("空格", ' ', 4));
                b.add(new Key("完成", -2, 1.5f));
                rows.add(b);
            }
            requestLayout();
            layoutKeys(getWidth(), getHeight());
            invalidate();
        }

        private float rowH() {
            return 52 * dp;
        }

        @Override
        protected void onMeasure(int ws, int hs) {
            int w = MeasureSpec.getSize(ws);
            int h = (int) (rowH() * (mode == MODE_NUMBER ? 4 : 5) + 8 * dp);
            setMeasuredDimension(w, h);
        }

        @Override
        protected void onSizeChanged(int w, int h, int ow, int oh) {
            layoutKeys(w, h);
        }

        private void layoutKeys(int w, int h) {
            if (w <= 0) return;
            float gap = 4 * dp, y = gap;
            float maxW = 0;
            for (List<Key> row : rows) {
                float s = 0;
                for (Key k : row) s += k.weight;
                maxW = Math.max(maxW, s);
            }
            float unit = (w - gap) / maxW;
            StringBuilder dbg = debugListener != null ? new StringBuilder() : null;
            int[] loc = new int[2];
            if (dbg != null) getLocationOnScreen(loc);
            for (List<Key> row : rows) {
                float s = 0;
                for (Key k : row) s += k.weight;
                float x = (w - s * unit) / 2 + gap / 2;
                for (Key k : row) {
                    k.r = new RectF(x + gap / 2, y, x + k.weight * unit - gap / 2, y + rowH() - gap);
                    x += k.weight * unit;
                    if (dbg != null) dbg.append(k.code).append('@').append((int) (k.r.centerX() + loc[0])).append(',').append((int) (k.r.centerY() + loc[1])).append(' ');
                }
                y += rowH();
            }
            DebugListener dl = debugListener;
            if (dbg != null && dl != null) dl.layout(dbg.toString());
        }

        @Override
        protected void onDraw(Canvas c) {
            c.drawRect(0, 0, getWidth(), getHeight(), bg);
            Paint.FontMetrics fm = txt.getFontMetrics();
            for (List<Key> row : rows)
                for (Key k : row) {
                    if (k.r == null) continue;
                    c.drawRoundRect(k.r, 6 * dp, 6 * dp, keyBg);
                    txt.setTextSize((k.label.length() > 1 ? 15 : 20) * dp);
                    c.drawText(k.label, k.r.centerX(), k.r.centerY() - (fm.ascent + fm.descent) / 2, txt);
                }
        }

        @Override
        public boolean onFilterTouchEventForSecurity(MotionEvent e) {
            // 被其他窗口（悬浮窗）部分或全部遮挡时丢弃触摸，防点击劫持
            if ((e.getFlags() & MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) return false;
            if (Build.VERSION.SDK_INT >= 29 && (e.getFlags() & MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0) return false;
            return super.onFilterTouchEventForSecurity(e);
        }

        @Override
        public boolean onTouchEvent(MotionEvent e) {
            if (e.getAction() != MotionEvent.ACTION_UP) return true;
            for (List<Key> row : rows)
                for (Key k : row)
                    if (k.r != null && k.r.contains(e.getX(), e.getY())) {
                        press(k);
                        return true;
                    }
            return true;
        }

        private void press(Key k) {
            switch (k.code) {
                case -1: sink.del(); break;
                case -2: sink.done(); break;
                case -3: upper = !upper; shuffle(); break;
                case -4: symbols = true; shuffle(); break;
                case -5: symbols = false; shuffle(); break;
                default: sink.key(k.code);
            }
        }
    }
}
