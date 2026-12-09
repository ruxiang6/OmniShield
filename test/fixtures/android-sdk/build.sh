#!/bin/bash
# 构建演示 SDK（build/paysdk.jar、build/paysdk.aar）；带参数时用指定的 SDK jar 构建宿主 App：build.sh host <sdk.jar> <输出.apk>
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
KS=../../../keys/android-test.jks
if [ "$1" = hostaar ]; then
  # 用 AAR 构建宿主：classes.jar 进 DEX，jni/<ABI>/*.so 进 lib/<ABI>/（与 AGP 合并 AAR 的结果相同）
  A=$(mktemp -d)
  unzip -q -o "$2" -d $A
  bash "$0" host $A/classes.jar "$3.nolib.apk"
  if [ -d $A/jni ]; then
    mkdir -p $A/apk && cp -R $A/jni $A/apk/lib
    W=$(mktemp -d)
    cp "$3.nolib.apk" $W/u.apk
    (cd $A/apk && zip -q -r $W/u.apk lib)
    $BT/zipalign -p -f 4 $W/u.apk $W/a.apk
    $BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out "$3" $W/a.apk
    rm -rf $W "$3.idsig"
  else cp "$3.nolib.apk" "$3"; fi
  rm -rf $A "$3.nolib.apk"
  exit 0
fi
if [ "$1" = host ]; then
  H=$(mktemp -d)
  mkdir -p $H/classes $H/dex
  javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -cp "$2" -d $H/classes $(find host/src -name '*.java')
  java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output $H/dex $(find $H/classes -name '*.class') "$2"
  $BT/aapt2 compile --dir host/res -o $H/res.zip
  $BT/aapt2 link -o $H/base.apk -I $JAR --manifest host/AndroidManifest.xml $H/res.zip
  (cd $H/dex && zip -q ../base.apk classes*.dex)
  $BT/zipalign -p -f 4 $H/base.apk $H/a.apk
  $BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out "$3" $H/a.apk
  rm -rf $H "$3.idsig"
  exit 0
fi
rm -rf build && mkdir -p build/classes build/aar
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -d build/classes $(find sdk -name '*.java')
(cd build/classes && zip -q -r ../paysdk.jar .)
cp build/paysdk.jar build/aar/classes.jar
printf '<?xml version="1.0" encoding="utf-8"?>\n<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.paysdk"/>\n' > build/aar/AndroidManifest.xml
: > build/aar/R.txt
printf -- '-keep class com.example.paysdk.internal.Signer { <init>(java.lang.String); }\n' > build/aar/proguard.txt
(cd build/aar && zip -q -r ../paysdk.aar .)
echo "built $(pwd)/build/paysdk.jar $(pwd)/build/paysdk.aar"
