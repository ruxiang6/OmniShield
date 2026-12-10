package com.example.comp;
public class SyncService extends android.app.Service {
    public android.os.IBinder onBind(android.content.Intent i) { return null; }
    public int onStartCommand(android.content.Intent i, int f, int id) { android.util.Log.i("COMPDEMO", "service started"); stopSelf(); return START_NOT_STICKY; }
}
