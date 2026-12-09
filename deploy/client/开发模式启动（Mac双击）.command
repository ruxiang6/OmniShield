#!/bin/bash
# 双击打开 SLB-Shield 加固工具：把安装包或工程拖进窗口，产出加固好的安装包
cd "$(dirname "$0")/../.."
node shield.mjs gui
