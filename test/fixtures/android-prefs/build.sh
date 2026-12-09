#!/bin/bash
# 构建设置界面测试 APK：build.sh [app]   带 app 参数 = 有自定义 Application（PrefApp）的变体；输出 build/prefs[-app].apk
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
V=${1:+-app}
W=build/w$V
rm -rf $W && mkdir -p $W/classes $W/dex $W/gen
APPATTR=""
# CLEARTEXT=1：允许明文 HTTP（只用于连本机测试服务端）
CLEAR=""
[ -n "$CLEARTEXT" ] && CLEAR='android:usesCleartextTraffic="true"' && V="$V-http"
[ -n "$1" ] && APPATTR='android:name=".PrefApp"'
cat > $W/AndroidManifest.xml <<M
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.prefsdemo" android:versionCode="1" android:versionName="1.0">
    <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="29" />
    <application android:label="@string/app_name" android:allowBackup="false" $APPATTR $CLEAR>
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter><action android:name="android.intent.action.MAIN" /><category android:name="android.intent.category.LAUNCHER" /></intent-filter>
        </activity>
    </application>
</manifest>
M
$BT/aapt2 compile --dir res -o $W/res.zip
$BT/aapt2 link -o $W/base.apk -I $JAR --manifest $W/AndroidManifest.xml --java $W/gen $W/res.zip
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -d $W/classes $(find src $W/gen -name '*.java')
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output $W/dex $(find $W/classes -name '*.class')
cp $W/base.apk $W/u.apk && (cd $W/dex && zip -q ../u.apk classes.dex)
$BT/zipalign -p -f 4 $W/u.apk $W/a.apk
KS=../../../keys/android-test.jks
$BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out build/prefs$V.apk $W/a.apk
rm -f build/prefs$V.apk.idsig
echo "built $(pwd)/build/prefs$V.apk"
