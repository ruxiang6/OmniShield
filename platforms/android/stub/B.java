package __PKG__;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.IBinder;
import android.os.Process;

/**
 * 校验未通过时的替身组件（Android 9+ 由组件工厂直接返回实例，不需要在清单里登记）：
 * 界面替身弹框说明原因后退出；服务 / 广播 / ContentProvider 替身什么都不做，避免系统反复拉起崩溃。
 */
public class B extends Activity {
    static volatile boolean shown;
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        shown = true;
        final String code = L.blocked == null ? "D06" : L.blocked;
        // 阻断前把排队的风险事件（含完整性失败、安装包度量：证书 / 包名 / 安装来源）发给服务端：重签名的盗版一启动服务端就知道
        if (G.app == null) G.app = getApplication();
        final Thread up = new Thread(new Runnable() {
            public void run() {
                try {
                    G.flush(5000);
                } catch (Throwable ignored) {
                }
            }
        });
        up.setDaemon(true);
        up.start();
        new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Light_Dialog_Alert).setTitle(G.msg("title", code)).setMessage(G.msg("block", code)).setCancelable(false)
                .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) {
                        try {
                            up.join(3000);
                        } catch (InterruptedException ignored) {
                        }
                        finishAffinity();
                        Process.killProcess(Process.myPid());
                    }
                }).show();
    }

    public static class Nop extends BroadcastReceiver {
        public void onReceive(Context c, Intent i) {
        }
    }

    public static class Svc extends Service {
        public IBinder onBind(Intent i) {
            return null;
        }

        public int onStartCommand(Intent i, int f, int id) {
            stopSelf();
            return START_NOT_STICKY;
        }
    }

    public static class Prov extends ContentProvider {
        public boolean onCreate() {
            return true;
        }

        public Cursor query(Uri u, String[] p, String s, String[] a, String o) {
            return null;
        }

        public String getType(Uri u) {
            return null;
        }

        public Uri insert(Uri u, ContentValues v) {
            return null;
        }

        public int delete(Uri u, String s, String[] a) {
            return 0;
        }

        public int update(Uri u, ContentValues v, String s, String[] a) {
            return 0;
        }
    }
}
