package com.example.comp;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
public class DataProvider extends android.content.ContentProvider {
    public boolean onCreate() { return true; }
    public Cursor query(Uri u, String[] p, String s, String[] a, String o) { MatrixCursor c = new MatrixCursor(new String[] {"secret"}); c.addRow(new Object[] {"TOKEN-XYZ"}); return c; }
    public String getType(Uri u) { return "text/plain"; }
    public Uri insert(Uri u, ContentValues v) { return null; }
    public int delete(Uri u, String s, String[] a) { return 0; }
    public int update(Uri u, ContentValues v, String s, String[] a) { return 0; }
}
