#!/bin/bash
# 用法：build.sh <slb-kit.jar> <wb.bin> <输出.apk>
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
rm -rf build && mkdir -p build/classes build/dex build/apk/assets
$BT/aapt2 compile --dir res -o build/res.zip
$BT/aapt2 link -o build/base.apk -I $JAR --manifest AndroidManifest.xml build/res.zip
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -cp "$1" -d build/classes $(find src -name '*.java')
(cd build/classes && jar xf "$1")
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output build/dex $(find build/classes -name '*.class')
cp "$2" build/apk/assets/wb.bin
cp "$(dirname "$2")/wb-sm4.bin" build/apk/assets/wb-sm4.bin
cp build/base.apk build/u.apk && (cd build/dex && zip -q ../u.apk classes.dex) && (cd build/apk && zip -q -0 -r ../u.apk assets)
$BT/zipalign -p -f 4 build/u.apk build/a.apk
$BT/apksigner sign --ks ../../../keys/android-test.jks --ks-pass pass:shield-test --ks-key-alias shield --out "$3" build/a.apk
rm -f "$3.idsig"
