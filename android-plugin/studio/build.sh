#!/bin/sh
# 编译 SLB-Shield Android Studio 插件：用 Android Studio 自带的 JDK 与 IntelliJ 平台 jar，不需要 Gradle
# 用法：sh build.sh [Android Studio 安装目录（默认 /Applications/Android Studio.app/Contents）]
#   → out/SLB-Shield-AndroidStudio插件-<版本>.zip（插件 + 自带安卓构建插件与加固引擎 + 使用引导；在 Android Studio「Settings → Plugins → ⚙ → Install Plugin from Disk…」选它）
set -e
cd "$(dirname "$0")"
ROOT="$(cd ../.. && pwd)"
D="${1:-/Applications/Android Studio.app/Contents}"
JAVAC="$D/jbr/Contents/Home/bin/javac"; [ -x "$JAVAC" ] || JAVAC="$D/jbr/bin/javac"; [ -x "$JAVAC" ] || JAVAC=javac
rm -rf out && mkdir -p out/classes
CP=$(find "$D/lib" -name '*.jar' | tr '\n' ':')
"$JAVAC" --release 17 -proc:none -nowarn -encoding UTF-8 -cp "$CP" -d out/classes src/com/omnishield/studio/*.java
cp -R resources/META-INF out/classes/
(cd out/classes && zip -qr ../slb-shield-studio.jar META-INF com)
VER=$(sed -n 's:.*<version>\(.*\)</version>.*:\1:p' resources/META-INF/plugin.xml)
# 自带安卓构建插件与加固引擎：android-plugin/pack.mjs 出的插件包（与独立插件包同一份，已实测）
node "$ROOT/android-plugin/pack.mjs" "$(pwd)/out/pz" >/dev/null
PZ=$(ls -t out/pz/*.zip | head -1)
mkdir -p out/pkg/SLB-Shield/lib out/unz
cp out/slb-shield-studio.jar out/pkg/SLB-Shield/lib/
(cd out/unz && unzip -q "../../$PZ")
mv out/unz/*/ out/pkg/SLB-Shield/bundle
rm -rf out/unz out/pz
[ -d "$ROOT/server/guide" ] && cp -R "$ROOT/server/guide" out/pkg/SLB-Shield/bundle/guide
(cd out/pkg && zip -qr "../SLB-Shield-AndroidStudio插件-$VER.zip" SLB-Shield)
echo "✔ out/SLB-Shield-AndroidStudio插件-$VER.zip —— 安装：Android Studio → Settings → Plugins → ⚙ → Install Plugin from Disk…，选这个 zip，重启"
