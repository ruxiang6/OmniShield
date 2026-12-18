#!/bin/bash
# 完整性令牌 iOS 样本：clang 直接编成模拟器 .app（ad-hoc 签名）→ build/TokenDemo.app
set -e
cd "$(dirname "$0")"
rm -rf build && mkdir -p build/TokenDemo.app
xcrun --sdk iphonesimulator clang -target arm64-apple-ios15.0-simulator -fobjc-arc -O1 -I ../../../sdk/integrity/ios -framework UIKit -framework Foundation -Wl,-headerpad_max_install_names main.m -o build/TokenDemo.app/TokenDemo
cp Info.plist build/TokenDemo.app/
codesign -f -s - build/TokenDemo.app >/dev/null 2>&1
echo "built $(pwd)/build/TokenDemo.app"
