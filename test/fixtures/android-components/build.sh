#!/bin/bash
# 组件防非授权调用测试样本：目标应用 build/comp.apk + 同签名调用方 build/caller.apk（只用 SDK 自带工具）
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
KS=../../../keys/android-test.jks
[ -f $KS ] || { mkdir -p ../../../keys; keytool -genkeypair -keystore $KS -storepass shield-test -keypass shield-test -alias shield -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=SLB-Shield Test"; }
rm -rf build && mkdir -p build
one() { # 目录 输出名
  local W=build/$2; mkdir -p $W/classes $W/dex
  $BT/aapt2 compile --dir $1/res -o $W/res.zip
  $BT/aapt2 link -o $W/base.apk -I $JAR --manifest $1/AndroidManifest.xml $W/res.zip
  javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -d $W/classes $(find $1/src -name '*.java')
  java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output $W/dex $(find $W/classes -name '*.class')
  cp $W/base.apk $W/u.apk && (cd $W/dex && zip -q ../u.apk classes.dex)
  $BT/zipalign -p -f 4 $W/u.apk $W/a.apk
  $BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out build/$2.apk $W/a.apk
  rm -f build/$2.apk.idsig
}
one . comp
one caller caller
echo "built $(pwd)/build/comp.apk $(pwd)/build/caller.apk"
