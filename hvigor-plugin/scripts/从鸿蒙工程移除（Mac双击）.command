#!/bin/bash
# 双击运行：选择鸿蒙工程根目录，移除 SLB-Shield 构建插件
cd "$(dirname "$0")"
NODE=""
for n in "/Applications/DevEco-Studio.app/Contents/tools/node/bin/node" "$HOME/Applications/DevEco-Studio.app/Contents/tools/node/bin/node" "$(command -v node)"; do
  if [ -n "$n" ] && [ -x "$n" ]; then NODE="$n"; break; fi
done
if [ -z "$NODE" ]; then osascript -e 'display alert "未找到 Node.js" message "请先安装 DevEco Studio（自带 Node.js）"'; exit 1; fi
# 对话框默认打开 DevEco 的工程目录（没有则打开用户目录）
START="$HOME/DevEcoStudioProjects"; [ -d "$START" ] || START="$HOME"
DIR=$(osascript -e "POSIX path of (choose folder with prompt \"选择要移除插件的鸿蒙工程根目录（含 hvigorfile.ts 的那一层）\" default location (POSIX file \"$START\"))" 2>/dev/null) || exit 0
"$NODE" install.mjs "$DIR" --remove
echo
read -r -p "按回车关闭"
