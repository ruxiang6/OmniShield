# SLB-Shield 运行时组件安全说明与版本台账

> 对应招标条款 F-03「SDK 安全说明与版本台账」、F-02「加固 / 防护 SDK 自身的个人信息合规」。
> 范围：加固时注入到客户 App 里的运行时代码，以及「安全组件包」（`shield kit`）交付给客户集成的 SDK。加固平台本身（命令行 / 服务端）不在客户 App 内运行，不在本文范围。
> 当前版本：**1.3.0**（2026-12-08）。

## 1. 组件清单

| 组件 | 平台 | 进入 App 的方式 | 作用 |
|---|---|---|---|
| 安卓壳（stub DEX：L / G / A / F / B / N / S 等，类名每次加固随机） | Android | 加固时替换 `classes.dex`，清单的 Application / AppComponentFactory 指向壳 | 解密并加载业务 DEX、签名与全文件完整性校验、运行时检测、数据加密辅助 |
| 安卓原生核心（`lib<随机>.so`） | Android | 加固时放进 `lib/<ABI>/` | 密钥派生（绑定代码段哈希）、调试 / 注入 / hook 检测、SQLite 透明加密、函数抽取回填、代码虚拟化解释器、防内存 dump |
| 安卓数据辅助类（S / E / M / V，包名每次随机） | Android | 加固时与业务 DEX 一起加密进包 | 字符串解密、SharedPreferences 加密包装、虚拟定位检测、代码虚拟化入口 |
| 安卓 SO 加载桩 + SO 虚拟化解释器 | Android | 加固时注入应用自带 .so 的新增只读可执行段（DT_INIT 最先执行） | 解密 .text / .rodata、核对包名；被虚拟化函数（arm64）的入口跳到段内解释器执行。无可写全局状态，解释器栈每次进入时映射、退出时释放 |
| SDK 虚拟化运行时（N / V 类 + `lib<随机>.so`，包名每次随机） | Android（AAR） | SDK 加固时写进 AAR 的 classes.jar 与 jni/<ABI>/，宿主 App 打包时自动带上 | SDK 中被虚拟化 / Java2C 的方法由此解释或直接执行；指令数据加密存放在 V 类常量里 |
| iOS 防护库 / 源码防护 | iOS | 安装包模式插入 `LC_LOAD_DYLIB` 加载防护动态库；源码模式注入到工程源码 | 越狱 / 调试 / 注入 / hook / 代理 / 截屏录屏 / 虚拟定位 / 完整性检测 |
| 鸿蒙运行时防护（`slbshield/SlbGuard.ets`） | HarmonyOS | 源码加固时注入 entry 模块，在 EntryAbility.onCreate 启动；并在业务函数入口织入节流检测 | 调试 / 注入 / Root / 模拟器 / 重签名 / 开发者模式 / 截屏 / 代理 / VPN / 投屏 / 无障碍检测，界面劫持提醒，风险上报 |
| 鸿蒙数据辅助（`slbshield/SlbData.ts`） | HarmonyOS | 源码加固时注入用到首选项 / 证书文件的模块 | Preferences 透明加密、rawfile 证书文件解密 |
| 鸿蒙原生库防盗用（`slb_bind.cpp`） | HarmonyOS | 源码加固时加入各原生模块 | 库加载时核对 appId 中的包名 |
| 安全组件包：安全键盘 + 白盒 + 国密 SDK + 交易签名（TxSign） | Android / iOS / HarmonyOS / H5 | 客户自行集成（`slb-kit.aar`、`SLBSecureInput.{h,m}`、`SecureInput.ets`、`slb-kit.js`、`SlbGm.ets`） | 安全输入、AES / SM4 白盒加密、SM2 / SM3 / SM4 |

## 2. 权限

只申请普通权限（安装时自动授予，不弹窗），且只在对应功能开启时才加：

| 平台 | 权限 | 何时添加 | 用途 |
|---|---|---|---|
| Android | `android.permission.HIDE_OVERLAY_WINDOWS` | 防界面劫持开启（默认） | Android 12+ 本应用界面显示时隐藏其他应用悬浮窗 |
| HarmonyOS | `ohos.permission.PRIVACY_WINDOW` | 防截屏 `protectWindows` 开启 | 窗口隐私模式 |
| HarmonyOS | `ohos.permission.INTERNET` | 配置了风控服务端地址 | 风险上报 / 策略拉取 |
| HarmonyOS | `ohos.permission.GET_NETWORK_INFO` | VPN 检测开启（默认） | 读取当前网络承载类型 |

鸿蒙可选项 `hijackRequestNotify`（默认关闭）：首次启动请求通知权限（系统弹窗），用于后台劫持提醒。

不申请定位、通讯录、存储、电话、相机、麦克风等敏感权限；不读取 IMEI / MAC / 序列号等设备硬件标识。

## 3. 收集与上报的数据

**默认不联网。** 只有客户在策略里配置了**自己的**风控服务端地址（`server.url`）时才上报；SLB-Shield 不会把数据发到任何第三方或厂商服务器。

上报内容（全部字段）：

| 字段 | 内容 | 说明 |
|---|---|---|
| `device` | 设备标识 | Android：`SHA-256("slb-shield-dev|" + ANDROID_ID)` 截断（应用级标识，不可逆）；HarmonyOS：首次运行生成的随机 UUID（存于应用沙箱）。均不含硬件标识 |
| `buildId` | 本次加固的构建号 | 用于服务端对照构建记录 |
| `platform` / `arch` / `appVersion` / `channel` | 平台、CPU 架构、应用版本号、渠道号 | — |
| `measure` | 签名证书哈希（Android）/ 签名指纹（HarmonyOS） | 服务端识别重打包 |
| `events[]` | 检测命中：编号、检测项名、处置、详情 | 详情为命中特征（如注入库名、代理主机:端口、第三方无障碍服务包名、外接显示数量），长度截断 200 字符；不含用户输入、页面内容、账号信息 |

传输安全：
- 请求带随机数与时间戳，服务端响应用 ECDSA P-256 签名，客户端验签且核对随机数，伪造或重放的响应一律不采信（鸿蒙实测：伪造签名的「强制退出 + 吊销设备」指令被忽略）。
- 风控服务端为 HTTPS 时，可在 `server.pins` 配置证书公钥固定。

## 4. 本地写入的文件

| 平台 | 文件 | 内容 |
|---|---|---|
| Android | `files/.slbclk` | 防变速器用的时间戳文件（单字节） |
| Android | `no_backup/.slbdb_*` | 数据库加密密钥（经 Android Keystore 包装） |
| Android | `app_s<随机>/` | 应用 SO 的临时解密目录（加载后即删除，下次启动清理） |
| Android | `code_cache/.s<随机>/`（仅 Android 9 及以下） | 业务 DEX 临时文件（加载后删除） |
| HarmonyOS | `files/.slbdev` | 随机设备标识 |
| HarmonyOS | `files/.slbpol` | 服务端下发的处置覆盖（缓存） |
| HarmonyOS | `files/.slbclk` | 防变速器用的时间戳文件（内容为单字节） |
| HarmonyOS | `files/.slbint` | 安装包哈希基线（版本号 + 安装时间 + SHA-256） |
| HarmonyOS | `files/.slbntf` | 是否已请求过通知权限（仅开启 `hijackRequestNotify` 时） |
| HarmonyOS | 首选项文件内 `slb__salt` 键 | 首选项加密的随机盐 |

## 5. 第三方依赖

运行时组件**不引入任何第三方库**：
- 安卓壳与原生核心只用系统 API（原生核心不链接 libc，系统调用直接发起）。
- iOS / 鸿蒙防护只用系统框架。
- 白盒、SHA-256、ChaCha20 等算法均为自研实现。

## 6. 平台规则遵守（鸿蒙）

- 不加壳。
- 不修改 `.abc`。
- 不使用第三方虚拟机。
- 不 hook 系统库。
- 不混淆第三方 SDK（`oh_modules` 跳过）。
- 不动态下发代码：服务端只下发处置策略，不下发可执行内容。

依据见 `docs/鸿蒙加固投标说明.md` 第 2 节。

## 7. 版本台账

| 版本 | 日期 | 变更 |
|---|---|---|
| 1.0.0 | 2026-12-04 | 首个版本。<br>**桌面：** 加壳、完整性、运行时防护。<br>**Android：** 壳 + 原生核心、DEX / SO 加密、函数抽取、SQLite 与 SharedPreferences 透明加密、全文件完整性、多渠道、AAB、SDK（AAR / JAR）加固。<br>**iOS：** 源码 / IPA 防护。<br>**鸿蒙：** ArkTS / C / C++ 源码加固、关系型数据库加密、HAR 加固、运行时防护。<br>**H5 / 小程序：** 加固。 |
| 1.1.0 | 2026-12-07 | **Android：** DEX 代码虚拟化（VMP）。<br>**安全组件包：** 四端安全键盘 + AES / SM4 白盒 + 鸿蒙国密 SDK。<br>**鸿蒙防护：**<br>- 新增风险上报与策略下发（签名验证、本地缓存）；<br>- 新增代理 / VPN / 投屏 / 无障碍检测与后台劫持提醒；<br>- 首选项透明加密、证书文件加密、证书固定；<br>- 原生库防盗用与符号隐藏、C / C++ 指令替换；<br>- 检测因子织入业务函数；<br>- 第三方组件审计（SBOM）。 |
| 1.2.0 | 2026-12-08 | **鸿蒙：**<br>- 崩溃堆栈还原（`shield restack`）；<br>- 运行期安装包完整性复检、应用分身识别；<br>- HSP 打包与实测；<br>- 冷启动优化（启动检测拆分，冷启动 +9.6%）；<br>- 防变速器、可选属性名混淆（自动白名单 + 模板）、rawfile 配置文件加密、可选转后台清空剪贴板；<br>- 兼容矩阵（`test/harmony-matrix.mjs`）。<br>**安全组件包：** 关键交易数据防篡改（TxSign：白盒 CMAC，四端 + 服务端核对）。 |
| 1.3.0 | 2026-12-08 | **Android：**<br>- Java2C；<br>- SO 代码加壳（加密 + 加载桩）、SO 防盗用（包名绑定）、SO 防 Hook（运行期代码哈希）；<br>- SO 虚拟化（arm64，机器码转虚拟指令）；<br>- DEX 虚拟化 / Java2C 支持异常表与 synchronized；<br>- 控制流平坦化（类型推导保证 ART 校验）；<br>- AAR 内 SO 加壳、SDK 防第三方调用、SDK 代码虚拟化 / Java2C、ZIP 格式 SDK；<br>- 防变速器改为内核文件时间比对、远控软件检测、云手机识别；<br>- NDK 源码混淆命令；<br>- 修复：删日志后空 try 区间导致的 ART 校验失败；单 DEX 引用超限时自动拆分。 |

每次加固的构建记录（`builds/`）保存构建号、策略、映射与报告，可按构建号追溯所用运行时版本。
