#!/bin/bash
# Lua 脚本游戏样本：build/lua.apk（只用 SDK 自带工具 + NDK clang；Lua 5.4.7 源码取 ~/.slb-shield/samples/lua-5.4.7）
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
NDK=$(ls -d $SDK/ndk/* | sort -V | tail -1)
TC=$(ls -d $NDK/toolchains/llvm/prebuilt/* | head -1)/bin
LUA=${LUA_SRC:-$HOME/.slb-shield/samples/lua-5.4.7/src}
KS=../../../keys/android-test.jks
[ -f $KS ] || { mkdir -p ../../../keys; keytool -genkeypair -keystore $KS -storepass shield-test -keypass shield-test -alias shield -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=SLB-Shield Test"; }
rm -rf build && mkdir -p build/classes build/dex build/stage/assets/scripts build/luac
# 预编译字节码：宿主上编一个 luac（与设备同为 64 位、小端，字节码格式一致）
cc -O2 -o build/luac/luac -DLUA_USE_MACOSX $(ls $LUA/*.c | grep -v '/lua.c$') -lm 2>/dev/null || cc -O2 -o build/luac/luac -DLUA_USE_LINUX $(ls $LUA/*.c | grep -v '/lua.c$') -lm
build/luac/luac -s -o build/stage/assets/scripts/bc.luac assets/scripts/bc_src.lua
cp assets/scripts/main.lua assets/scripts/util.lua assets/scripts/data.lua build/stage/assets/scripts/
mkdir -p build/stage/assets/www && cp assets/www/* build/stage/assets/www/ && cp assets/notes.txt build/stage/assets/ && mkdir -p build/stage/assets/img && cp assets/img/* build/stage/assets/img/
# 原生库：Lua 核心 + game.c
for abi in arm64-v8a x86_64; do
  t=aarch64-linux-android23; [ $abi = x86_64 ] && t=x86_64-linux-android23
  mkdir -p build/stage/lib/$abi
  $TC/clang --target=$t -O2 -fPIC -shared -DLUA_USE_LINUX -I$LUA -o build/stage/lib/$abi/libgame.so jni/game.c $(ls $LUA/*.c | grep -vE '/(lua|luac)\.c$') -landroid -lm
done
$BT/aapt2 compile --dir res -o build/res.zip
$BT/aapt2 link -o build/base.apk -I $JAR --manifest AndroidManifest.xml build/res.zip
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -d build/classes $(find src -name '*.java')
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output build/dex $(find build/classes -name '*.class')
cp build/base.apk build/u.apk
(cd build/dex && zip -q ../u.apk classes.dex)
(cd build/stage && zip -qr ../u.apk assets lib)
$BT/zipalign -p -f 4 build/u.apk build/a.apk
$BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out build/lua.apk build/a.apk
rm -f build/lua.apk.idsig
echo "built $(pwd)/build/lua.apk"
