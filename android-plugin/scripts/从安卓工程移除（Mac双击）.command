#!/bin/bash
# 双击运行：选择安卓工程根目录，移除 SLB-Shield 构建插件
cd "$(dirname "$0")"
NODE=""
for n in "/opt/homebrew/bin/node" "/usr/local/bin/node" "$(command -v node)"; do
  if [ -n "$n" ] && [ -x "$n" ]; then NODE="$n"; break; fi
done
if [ -z "$NODE" ]; then osascript -e 'display alert "未找到 Node.js" message "请先安装 Node.js 20 及以上（brew install node 或 https://nodejs.org）"'; exit 1; fi
# 对话框默认打开 Android Studio 的工程目录（没有则打开用户目录）
START="$HOME/AndroidStudioProjects"; [ -d "$START" ] || START="$HOME"
DIR=$(osascript -e "POSIX path of (choose folder with prompt \"选择要移除插件的安卓工程根目录（含 settings.gradle 的那一层）\" default location (POSIX file \"$START\"))" 2>/dev/null) || exit 0
"$NODE" install.mjs "$DIR" --remove
echo
read -r -p "按回车关闭"
