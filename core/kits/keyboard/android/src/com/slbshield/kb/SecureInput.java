package com.slbshield.kb;

import android.app.Activity;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.util.AttributeSet;
import android.view.MotionEvent;
import android.view.View;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import com.slbshield.wb.Sealer;

import java.security.SecureRandom;

/**
 * SLB-Shield 安全输入框：点击后弹出安全键盘；界面只显示圆点。输入内容在内存中按字符用随机掩码保存（不出现 String / Editable），
 * 不能复制、粘贴、被无障碍服务读取。取值只能通过白盒加密（{@link #seal}，AES 或 SM4 白盒），明文永远不交给业务代码。
 */
public class SecureInput extends View {
    public interface Listener {
        /** 长度变化（不提供内容） */
        void onChanged(SecureInput v, int length);

        /** 点了「完成」 */
        void onDone(SecureInput v);
    }

    private final SecureRandom rnd = new SecureRandom();
    private int[] buf = new int[0], mask = new int[0];
    private int len, maxLen = 20, mode = SecureKeyboard.MODE_FULL;
    private boolean shuffleLetters;
    private String hint = "";
    private SecureKeyboard kb;
    private Listener listener;
    private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG), line = new Paint();
    private final float dp;

    public SecureInput(Context c) {
        this(c, null);
    }

    public SecureInput(Context c, AttributeSet a) {
        super(c, a);
        dp = c.getResources().getDisplayMetrics().density;
        p.setTextSize(18 * dp);
        line.setColor(0xff9ca3af);
        line.setStrokeWidth(dp);
        setFocusable(true);
        setClickable(true);
        setFilterTouchesWhenObscured(true);
        setSaveEnabled(false);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        setMinimumHeight((int) (48 * dp));
    }

    public SecureInput setMode(int mode) {
        this.mode = mode;
        kb = null;
        return this;
    }

    /** 字母也随机排列（默认只随机数字） */
    public SecureInput setShuffleLetters(boolean on) {
        shuffleLetters = on;
        kb = null;
        return this;
    }

    public SecureInput setMaxLength(int n) {
        maxLen = n;
        return this;
    }

    public SecureInput setHint(String h) {
        hint = h == null ? "" : h;
        invalidate();
        return this;
    }

    public SecureInput setListener(Listener l) {
        listener = l;
        return this;
    }

    public int length() {
        return len;
    }

    public void clear() {
        for (int i = 0; i < buf.length; i++) {
            buf[i] = 0;
            mask[i] = 0;
        }
        len = 0;
        invalidate();
        if (listener != null) listener.onChanged(this, 0);
    }

    public void showKeyboard() {
        if (!(getContext() instanceof Activity)) return;
        if (kb == null) kb = new SecureKeyboard((Activity) getContext(), mode, shuffleLetters, new SecureKeyboard.Sink() {
            public void key(int ch) {
                if (len >= maxLen) return;
                if (len == buf.length) {
                    int[] nb = new int[Math.max(8, len * 2)], nm = new int[nb.length];
                    System.arraycopy(buf, 0, nb, 0, len);
                    System.arraycopy(mask, 0, nm, 0, len);
                    java.util.Arrays.fill(buf, 0);
                    buf = nb;
                    mask = nm;
                }
                int m = rnd.nextInt();
                mask[len] = m;
                buf[len++] = ch ^ m;
                changed();
            }

            public void del() {
                if (len == 0) return;
                len--;
                buf[len] = 0;
                mask[len] = 0;
                changed();
            }

            public void done() {
                hideKeyboard();
                if (listener != null) listener.onDone(SecureInput.this);
            }
        });
        kb.show();
    }

    public void hideKeyboard() {
        if (kb != null) kb.hide();
    }

    private void changed() {
        invalidate();
        if (listener != null) listener.onChanged(this, len);
    }

    /** 两个输入框内容是否相同（确认密码），不取出明文 */
    public boolean sameAs(SecureInput o) {
        if (o.len != len) return false;
        int d = 0;
        for (int i = 0; i < len; i++) d |= (buf[i] ^ mask[i]) ^ (o.buf[i] ^ o.mask[i]);
        return d == 0;
    }

    /**
     * 白盒加密取值：明文 = challenge(UTF-8) ‖ 0x00 ‖ 输入(UTF-8)，输出 nonce(12) ‖ CTR 密文。
     * challenge 用服务端下发的一次性随机数（防重放）；服务端用普通 AES-128-CTR 解密并核对 challenge。
     */
    public byte[] seal(Sealer wb, String challenge) {
        byte[] ch;
        try {
            ch = challenge == null ? new byte[0] : challenge.getBytes("UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new RuntimeException(e);
        }
        int n = 0;
        for (int i = 0; i < len; i++) {
            int c = buf[i] ^ mask[i];
            n += c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
        }
        byte[] plain = new byte[ch.length + 1 + n];
        System.arraycopy(ch, 0, plain, 0, ch.length);
        int o = ch.length + 1;
        for (int i = 0; i < len; i++) {
            int c = buf[i] ^ mask[i];
            if (c < 0x80) plain[o++] = (byte) c;
            else if (c < 0x800) { plain[o++] = (byte) (0xc0 | c >> 6); plain[o++] = (byte) (0x80 | c & 63); }
            else { plain[o++] = (byte) (0xe0 | c >> 12); plain[o++] = (byte) (0x80 | c >> 6 & 63); plain[o++] = (byte) (0x80 | c & 63); }
            c = 0;
        }
        byte[] r = wb.seal(plain);
        java.util.Arrays.fill(plain, (byte) 0);
        return r;
    }

    @Override
    protected void onMeasure(int ws, int hs) {
        int h = (int) (48 * dp);
        setMeasuredDimension(getDefaultSize(getSuggestedMinimumWidth(), ws), resolveSize(h, hs));
    }

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        if (e.getAction() == MotionEvent.ACTION_UP) {
            requestFocus();
            showKeyboard();
        }
        return true;
    }

    @Override
    public boolean onFilterTouchEventForSecurity(MotionEvent e) {
        if ((e.getFlags() & MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) return false;
        return super.onFilterTouchEventForSecurity(e);
    }

    @Override
    protected void onDetachedFromWindow() {
        hideKeyboard();
        super.onDetachedFromWindow();
    }

    @Override
    public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
        super.onInitializeAccessibilityNodeInfo(info);
        info.setPassword(true);
        info.setText(null);
    }

    @Override
    public void onPopulateAccessibilityEvent(AccessibilityEvent ev) {
    }

    @Override
    protected void onDraw(Canvas c) {
        float y = getHeight() - 2 * dp;
        c.drawLine(0, y, getWidth(), y, line);
        Paint.FontMetrics fm = p.getFontMetrics();
        float base = getHeight() / 2f - (fm.ascent + fm.descent) / 2;
        if (len == 0) {
            p.setColor(0xff9ca3af);
            c.drawText(hint, 4 * dp, base, p);
        } else {
            p.setColor(Color.BLACK);
            StringBuilder s = new StringBuilder();
            for (int i = 0; i < len; i++) s.append('●');
            c.drawText(s.toString(), 4 * dp, base, p);
        }
    }
}
