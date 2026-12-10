package com.example.comp;
public class MainActivity extends android.app.Activity {
    protected void onCreate(android.os.Bundle b) { super.onCreate(b); android.widget.TextView t = new android.widget.TextView(this); t.setText("COMP_MAIN " + getClass().getSimpleName()); setContentView(t); }
    public static class Base extends android.app.Activity {
        protected void onCreate(android.os.Bundle b) { super.onCreate(b); android.util.Log.i("COMPDEMO", "opened " + getClass().getSimpleName()); android.widget.TextView t = new android.widget.TextView(this); t.setText("COMP_" + getClass().getSimpleName()); setContentView(t); }
    }
}
