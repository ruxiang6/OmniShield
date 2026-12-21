# OmniShield 服务器镜像：加固服务（网页上传 / 下载 + 接口）+ 运行时风控后端 + 控制台
# 构建（在仓库根目录）：docker build -f deploy/server/Dockerfile -t omnishield .
# 镜像内支持的加固方向：安卓（APK / AAB / SDK）、H5 / 小程序、桌面 Electron、Linux ELF、Windows PE。
# iOS / macOS 需要 Xcode，鸿蒙需要 DevEco SDK，只能在对应的 Mac 上用客户端或命令行加固。
# 盗版仿冒监测的图标比对：librsvg2-bin（rsvg-convert，SVG 图标）、webp（dwebp，WebP 图标）。
FROM node:22-bookworm-slim
ARG ANDROID_BUILD_TOOLS=34.0.0
ARG ANDROID_PLATFORM=android-34
ARG APKTOOL_VERSION=2.10.0
RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jdk-headless clang lld zip unzip curl ca-certificates 7zip \
      librsvg2-bin webp \
  && rm -rf /var/lib/apt/lists/* \
  && ln -s /usr/lib/jvm/java-17-openjdk-* /usr/lib/jvm/jdk17
ENV ANDROID_HOME=/opt/android-sdk JAVA_HOME=/usr/lib/jvm/jdk17
# Android SDK：build-tools（含 apksigner / zipalign / d8 / lld）+ platform（android.jar）
RUN mkdir -p $ANDROID_HOME/cmdline-tools && cd /tmp \
  && curl -fsSL -o ct.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip \
  && unzip -q ct.zip -d $ANDROID_HOME/cmdline-tools && mv $ANDROID_HOME/cmdline-tools/cmdline-tools $ANDROID_HOME/cmdline-tools/latest && rm ct.zip \
  && yes | $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager --licenses >/dev/null \
  && $ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager "build-tools;${ANDROID_BUILD_TOOLS}" "platforms;${ANDROID_PLATFORM}" >/dev/null
# apktool
RUN curl -fsSL -o /usr/local/lib/apktool.jar https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar \
  && printf '#!/bin/sh\nexec java -jar /usr/local/lib/apktool.jar "$@"\n' > /usr/local/bin/apktool && chmod +x /usr/local/bin/apktool
WORKDIR /opt/omnishield
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY . .
# 授权（license.slb）放数据卷；HOME 指到内存里的 /tmp（根文件系统只读运行时，apktool 等工具写的缓存放这里）；新建文件默认只有本用户可读写
ENV SHIELD_DATA=/data SHIELD_BUILDS_DIR=/data/builds SHIELD_REPORTS_DIR=/data/reports SHIELD_CACHE_DIR=/data/cache SHIELD_HOME=/data/home SHIELD_PROJECT_ROOT=/opt/omnishield PORT=8790 HOME=/tmp
VOLUME ["/data"]
EXPOSE 8790
RUN mkdir -p /data && chown node:node /data && chmod 700 /data
USER node
CMD ["sh", "-c", "umask 077 && exec node shield.mjs serve"]
