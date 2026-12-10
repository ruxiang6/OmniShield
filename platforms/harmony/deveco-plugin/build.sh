#!/bin/sh
# 编译 OmniShield DevEco Studio 插件：用 DevEco 自带的 JDK 与 IntelliJ 平台 jar，不需要 Gradle
# 用法：sh build.sh [DevEco 安装目录（默认 /Applications/DevEco-Studio.app/Contents）]  → out/omnishield-deveco.jar
set -e
cd "$(dirname "$0")"
D="${1:-/Applications/DevEco-Studio.app/Contents}"
JAVAC="$D/jbr/Contents/Home/bin/javac"; [ -x "$JAVAC" ] || JAVAC="$D/jbr/bin/javac"; [ -x "$JAVAC" ] || JAVAC=javac
rm -rf out && mkdir -p out/classes
CP=$(ls "$D"/lib/*.jar | tr '\n' ':')
"$JAVAC" --release 17 -proc:none -nowarn -encoding UTF-8 -cp "$CP" -d out/classes src/com/omnishield/deveco/*.java
cp -R resources/META-INF out/classes/
(cd out/classes && zip -qr ../omnishield-deveco.jar META-INF com)
echo "✔ out/omnishield-deveco.jar —— 安装：设置 → 插件 → ⚙ → 从磁盘安装插件，选这个 jar，重启 DevEco"
