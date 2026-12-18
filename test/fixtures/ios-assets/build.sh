#!/bin/bash
# 资产识别 iOS 样本：clang 编成模拟器 .app（ad-hoc 签名）→ build/AssetsDemo.app；另出一份去掉全部符号的 build/stripped/AssetsDemo.app
set -e
cd "$(dirname "$0")"
rm -rf build && mkdir -p build/AssetsDemo.app
xcrun --sdk iphonesimulator clang -target arm64-apple-ios15.0-simulator -fobjc-arc -O1 -framework UIKit -framework Foundation -framework Security -Wl,-headerpad_max_install_names main.m -o build/AssetsDemo.app/AssetsDemo
cp Info.plist build/AssetsDemo.app/
codesign -f -s - build/AssetsDemo.app >/dev/null 2>&1
mkdir -p build/stripped && cp -R build/AssetsDemo.app build/stripped/
xcrun strip build/stripped/AssetsDemo.app/AssetsDemo
codesign -f -s - build/stripped/AssetsDemo.app >/dev/null 2>&1
echo "built $(pwd)/build/AssetsDemo.app"
