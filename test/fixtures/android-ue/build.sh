#!/bin/bash
# 仿 Unreal Engine 4 的安卓样本：build/ue.apk（只用 SDK 自带工具 + NDK clang）
#   assets/main.obb.png：APK 内 OBB（不压缩的 zip），里面是 UEGame/Content/Paks/UEGame-Android_ASTC.pak 与 global.utoc / global.ucas
#   assets/UEGame/Content/Paks/pakchunk1-Android.pak：散放的 PAK
#   PAK 内容是确定的伪随机数据 + 可搜索的资源名字符串 + 尾部魔数 0x5A6F12E1（与真实 PAK 的 FPakInfo 魔数相同）
set -e
cd "$(dirname "$0")"
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
NDK=$(ls -d $SDK/ndk/* | sort -V | tail -1)
TC=$(ls -d $NDK/toolchains/llvm/prebuilt/* | head -1)/bin
KS=../../../keys/android-test.jks
[ -f $KS ] || { mkdir -p ../../../keys; keytool -genkeypair -keystore $KS -storepass shield-test -keypass shield-test -alias shield -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=SLB-Shield Test"; }
rm -rf build && mkdir -p build/classes build/dex build/obb/UEGame/Content/Paks build/stage/assets/UEGame/Content/Paks
node -e '
const fs = require("fs")
const mk = (file, size, seed, words) => {
  const b = Buffer.alloc(size)
  let x = seed >>> 0
  for (let i = 0; i < size; i++) { x = (Math.imul(x, 1103515245) + 12345) >>> 0; b[i] = x >>> 24 }
  let p = 1000
  for (const w of words) { b.write(w, p, "latin1"); p += 4096 + w.length }
  b.writeUInt32LE(0x5A6F12E1, size - 44)
  fs.writeFileSync(file, b)
}
mk("build/obb/UEGame/Content/Paks/UEGame-Android_ASTC.pak", 300000, 1, ["/Game/Maps/SecretBlueprint_Level01", "/Game/Characters/Hero/SK_Hero_Mesh"])
mk("build/obb/UEGame/Content/Paks/global.utoc", 40000, 2, ["/Game/IoStore/TocSecret"])
mk("build/obb/UEGame/Content/Paks/global.ucas", 120000, 3, ["/Game/IoStore/CasSecret"])
mk("build/stage/assets/UEGame/Content/Paks/pakchunk1-Android.pak", 200001, 4, ["/Game/DLC/ChunkSecret_Weapon"])
'
(cd build/obb && zip -q -0 -r ../stage/assets/main.obb.png UEGame)
# 外部 OBB（同样内容，放到 /sdcard/Android/obb/com.example.uegame/ 下）
cp build/stage/assets/main.obb.png build/main.1.com.example.uegame.obb
for abi in arm64-v8a x86_64; do
  t=aarch64-linux-android23; [ $abi = x86_64 ] && t=x86_64-linux-android23
  mkdir -p build/stage/lib/$abi
  $TC/clang --target=$t -O2 -fPIC -shared -o build/stage/lib/$abi/libUE4.so jni/ue.c -landroid -llog
done
$BT/aapt2 compile --dir res -o build/res.zip
$BT/aapt2 link -o build/base.apk -I $JAR --manifest AndroidManifest.xml build/res.zip
javac -nowarn -source 8 -target 8 -Xlint:-options -bootclasspath $JAR -d build/classes $(find src -name '*.java')
java -cp $BT/lib/d8.jar com.android.tools.r8.D8 --min-api 23 --lib $JAR --output build/dex $(find build/classes -name '*.class')
cp build/base.apk build/u.apk
(cd build/dex && zip -q ../u.apk classes.dex)
(cd build/stage && zip -q -r ../u.apk lib && zip -q -0 -r ../u.apk assets)
$BT/zipalign -p -f 4 build/u.apk build/a.apk
$BT/apksigner sign --ks $KS --ks-pass pass:shield-test --ks-key-alias shield --out build/ue.apk build/a.apk
rm -f build/ue.apk.idsig
echo "built $(pwd)/build/ue.apk"
