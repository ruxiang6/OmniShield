#!/bin/bash
# 测试样本：第三方无障碍服务（用于验证无障碍滥用检测），输出 build/a11y.apk
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
rm -rf build && mkdir -p build/classes build/dex
$BT/aapt2 compile --dir res -o build/res.zip
$BT/aapt2 link -o build/base.apk -I $JAR --manifest AndroidManifest.xml build/res.zip
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -d build/classes $(find src -name '*.java')
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output build/dex $(find build/classes -name '*.class')
(cd build/dex && zip -q ../base.apk classes.dex)
$BT/zipalign -p -f 4 build/base.apk build/a.apk
$BT/apksigner sign --ks ../../../keys/android-test.jks --ks-pass pass:shield-test --ks-key-alias shield --out build/a11y.apk build/a.apk
rm -f build/a11y.apk.idsig
