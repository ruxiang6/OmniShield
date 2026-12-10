package com.example.caller;
/** 同签名调用方：启动目标应用的内部界面、查询其 ContentProvider，把结果写进日志（CALLER_RESULT） */
public class MainActivity extends android.app.Activity {
    protected void onCreate(android.os.Bundle b) {
        super.onCreate(b);
        String r;
        try { startActivity(new android.content.Intent().setClassName("com.example.comp", "com.example.comp.InternalActivity")); r = "activity=ok"; } catch (Throwable t) { r = "activity=" + t.getClass().getSimpleName(); }
        try { android.database.Cursor c = getContentResolver().query(android.net.Uri.parse("content://com.example.comp.data/x"), null, null, null, null); c.moveToFirst(); r += " provider=" + c.getString(0); c.close(); } catch (Throwable t) { r += " provider=" + t.getClass().getSimpleName(); }
        android.util.Log.i("CALLER_RESULT", r);
        finish();
    }
}
