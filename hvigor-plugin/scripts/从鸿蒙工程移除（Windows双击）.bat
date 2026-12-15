@echo off
chcp 65001 >nul
rem 双击运行：选择鸿蒙工程根目录，移除 SLB-Shield 构建插件
cd /d "%~dp0"
set "NODE="
for %%p in ("%ProgramFiles%\Huawei\DevEco Studio\tools\node\node.exe" "%LOCALAPPDATA%\Huawei\DevEco Studio\tools\node\node.exe" "%LOCALAPPDATA%\Programs\DevEco Studio\tools\node\node.exe") do if exist "%%~p" set "NODE=%%~p"
if not defined NODE (where node >nul 2>nul && set "NODE=node")
if not defined NODE (echo 未找到 Node.js，请先安装 DevEco Studio（自带 Node.js） & pause & exit /b 1)
set "DIR="
for /f "usebackq delims=" %%d in (`powershell -NoProfile -STA -Command "Add-Type -AssemblyName System.Windows.Forms; $f=New-Object System.Windows.Forms.FolderBrowserDialog; $f.Description='选择要移除插件的鸿蒙工程根目录（含 hvigorfile.ts 的那一层）'; if($f.ShowDialog() -eq 'OK'){$f.SelectedPath}"`) do set "DIR=%%d"
if not defined DIR exit /b 0
"%NODE%" install.mjs "%DIR%" --remove
echo.
pause
