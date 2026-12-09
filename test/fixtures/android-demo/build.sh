#!/bin/bash
# 构建最小演示 APK（只用 SDK 自带工具），输出 build/demo.apk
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
# 最小 JNI 库（arm64 / x86_64）：本机 clang 交叉编译 + SDK 自带 lld 链接，不需要 NDK
for t in aarch64:arm64-v8a x86_64:x86_64; do
  mkdir -p build/apk/lib/${t#*:}
  clang -target ${t%%:*}-linux-android29 -fPIC -O2 -ffreestanding -nostdlib -c jni/demo.c -o build/demo-${t%%:*}.o
  $BT/lld -flavor gnu -shared -soname libshielddemo.so -o build/apk/lib/${t#*:}/libshielddemo.so build/demo-${t%%:*}.o
done
# NDK 编出的「真实形态」C++ 库（静态初始化、libc++、导出 JNI）：用于 SO 加壳测试；没装 NDK 时跳过
NDK=$(ls -d $SDK/ndk/* 2>/dev/null | sort -V | tail -1)
if [ -n "$NDK" ]; then
  NB=$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin
  for t in aarch64-linux-android23:arm64-v8a x86_64-linux-android23:x86_64; do
    $NB/${t%%:*}-clang -fPIC -O2 -fstack-protector-strong -c jni2/vmtest.c -o build/vmtest-${t%%:*}.o
    $NB/${t%%:*}-clang++ -shared -fPIC -O2 -static-libstdc++ -o build/apk/lib/${t#*:}/libsotest.so ${SOTEST_SRC:-jni2/sotest.cpp} build/vmtest-${t%%:*}.o
  done
fi
cp build/base.apk build/u.apk && (cd build/dex && zip -q ../u.apk classes.dex) && (cd build/apk && zip -q -r ../u.apk lib)
$BT/zipalign -p -f 4 build/u.apk build/a.apk
KS=../../../keys/android-test.jks
[ -f $KS ] || { mkdir -p ../../../keys; keytool -genkeypair -keystore $KS -storepass shield-test -keypass shield-test -alias shield -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=SLB-Shield Test"; }
$BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out build/demo.apk build/a.apk
rm -f build/demo.apk.idsig
echo "built $(pwd)/build/demo.apk"
