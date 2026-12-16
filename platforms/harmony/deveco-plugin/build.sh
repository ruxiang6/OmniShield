#!/bin/sh
# 编译 SLB-Shield DevEco Studio 插件：用 DevEco 自带的 JDK 与 IntelliJ 平台 jar，不需要 Gradle
# 用法：sh build.sh [DevEco 安装目录（默认 /Applications/DevEco-Studio.app/Contents）]
#   → out/omnishield-deveco.jar（只有插件外壳）
#   → out/SLB-Shield-DevEco插件-<版本>.zip（完整安装包：插件 + 自带构建插件与加固引擎；在 DevEco「设置 → 插件 → ⚙ → 从磁盘安装插件」选它）
set -e
cd "$(dirname "$0")"
HERE="$(pwd)"
ROOT="$(cd ../../.. && pwd)"
D="${1:-/Applications/DevEco-Studio.app/Contents}"
JAVAC="$D/jbr/Contents/Home/bin/javac"; [ -x "$JAVAC" ] || JAVAC="$D/jbr/bin/javac"; [ -x "$JAVAC" ] || JAVAC=javac
NODE="$D/tools/node/bin/node"; [ -x "$NODE" ] || NODE=node
rm -rf out && mkdir -p out/classes
CP=$(ls "$D"/lib/*.jar | tr '\n' ':')
"$JAVAC" --release 17 -proc:none -nowarn -encoding UTF-8 -cp "$CP" -d out/classes src/com/omnishield/deveco/*.java
cp -R resources/META-INF out/classes/
(cd out/classes && zip -qr ../omnishield-deveco.jar META-INF com)
VER=$(sed -n 's:.*<version>\(.*\)</version>.*:\1:p' resources/META-INF/plugin.xml)
# 自带构建插件与加固引擎：用 hvigor-plugin/pack.mjs 出的插件包（与独立插件包同一份，已实测）
"$NODE" "$ROOT/hvigor-plugin/pack.mjs" >/dev/null
PZ=$(ls -t "$ROOT"/hvigor-plugin/dist/*.zip | head -1)
mkdir -p out/pkg/SLB-Shield/lib out/unz
cp out/omnishield-deveco.jar out/pkg/SLB-Shield/lib/slb-shield-deveco.jar
(cd out/unz && unzip -q "$PZ")
mv out/unz/*/ out/pkg/SLB-Shield/bundle
rm -rf out/unz
# 使用引导（与客户端 / 服务器 /guide 同一份）
[ -d "$ROOT/server/guide" ] && cp -R "$ROOT/server/guide" out/pkg/SLB-Shield/bundle/guide
(cd out/pkg && zip -qr "../SLB-Shield-DevEco插件-$VER.zip" SLB-Shield)
echo "✔ out/SLB-Shield-DevEco插件-$VER.zip —— 安装：DevEco → 设置 → 插件 → ⚙ → 从磁盘安装插件，选这个 zip，重启 DevEco"
