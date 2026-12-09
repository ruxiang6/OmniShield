#!/bin/bash
# 构建演示 AAB（build/demo.aab）：资源按 proto 格式编译，dex / lib 按 AAB 模块目录结构放好，再用 bundletool 打包
set -e
cd "$(dirname "$0")"
bash build.sh >/dev/null
SDK=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
BT=$(ls -d $SDK/build-tools/* | sort -V | tail -1)
JAR=$(ls -d $SDK/platforms/*/android.jar | sort -V | tail -1)
BTOOL=${BUNDLETOOL_DIR:-$HOME/.slb-shield/toolchains/bundletool}
JAVA=${JAVA:-java}
rm -rf build/aab && mkdir -p build/aab/base/manifest build/aab/base/dex
$BT/aapt2 link --proto-format -o build/aab/proto.zip -I $JAR --manifest AndroidManifest.xml build/res.zip
(cd build/aab && unzip -q proto.zip -d p)
cp build/aab/p/AndroidManifest.xml build/aab/base/manifest/
cp build/aab/p/resources.pb build/aab/base/
[ -d build/aab/p/res ] && cp -R build/aab/p/res build/aab/base/
cp build/dex/classes.dex build/aab/base/dex/
cp -R build/apk/lib build/aab/base/
(cd build/aab/base && zip -qr ../base.zip .)
rm -f build/demo.aab
$JAVA -cp "$BTOOL/*" com.android.tools.build.bundletool.BundleToolMain build-bundle --modules=build/aab/base.zip --output=build/demo.aab
echo "built $(pwd)/build/demo.aab"
