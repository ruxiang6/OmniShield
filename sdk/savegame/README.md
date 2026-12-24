# 本地存档加密与防回滚 SDK（GM-074）

游戏自己写的存档文件（Unity `persistentDataPath` 下的 .sav / .json、Cocos `writeToFile`、原生引擎的存档等）加密、防篡改、防回档、防跨设备拷贝。
SharedPreferences / Unity PlayerPrefs / SQLite 由加固时的本地数据加密透明处理，不需要本 SDK。

| 版本 | 文件 | 环境 |
|---|---|---|
| C / C++ | `c/slb_save.h`（单头文件，一个源文件里 `#define SLB_SAVE_IMPLEMENTATION`） | C99 / C++11，无依赖；Android NDK、iOS、桌面 |
| Java / Kotlin | `java/com/slbshield/save/SaveStore.java` | Java 8，Android 全版本（不依赖 Android 也能用） |
| Unity / C# | `unity/SlbSave.cs` | C# 7.3、.NET Standard 2.0（Unity 2018.3+），Mono / IL2CPP |

三个版本**格式完全一致**，互相能读（例如 C# 写、原生代码读）。

## 用法

```csharp
// Unity
var store = new SlbSave.Store(Path.Combine(Application.persistentDataPath, "saves"), AppKey, SystemInfo.deviceUniqueIdentifier);
store.UsePlayerPrefsMirror();
store.OnViolation += (slot, status) => { /* 上报 / 处罚 / 提示 */ };
store.Write("slot1", Encoding.UTF8.GetBytes(json));
var r = store.Read("slot1");
if (r.Status == SlbSave.Status.Ok) json = Encoding.UTF8.GetString(r.Data);
```

```java
// Android
SaveStore st = new SaveStore(new File(ctx.getFilesDir(), "saves"), appKey, Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID));
st.useMirror(ctx).onViolation((slot, status) -> report(slot, SaveStore.name(status)));
st.write("slot1", bytes);
SaveStore.Result r = st.read("slot1");
```

```c
// C / C++
slb_save_store st;
slb_save_open(&st, dir, app_key, 32, device_id);
slb_save_set_mirror(&st, mirror_path_in_another_dir);
slb_save_write(&st, "slot1", data, len);
uint8_t *out; size_t n;
if (slb_save_read(&st, "slot1", &out, &n) == SLB_SAVE_OK) { ...; free(out); }
```

读取结果：`OK` / `MISSING`（没有这个存档）/ `TAMPERED`（被改、别的设备拷来、改名冒充别的槽位）/ `ROLLBACK`（旧存档拷回、台账被回滚）/ `LEDGER_TAMPERED`（台账被删或被改）/ `IO`（存档名非法等）。
非 `OK` 时不返回数据，并触发违规回调；怎么处理（回到上一个合法存档、提示、上报封号）由游戏决定。下次 `write` 会重建台账。

## 原理

- 加密：密钥流第 i 块 = HMAC-SHA256(加密密钥, 随机数 ‖ i)；校验：HMAC-SHA256(校验密钥, 文件头 ‖ 密文)
- 设备绑定：master = HMAC-SHA256(应用密钥, `"slbsave-v1|"` ‖ 设备标识)，加密 / 校验密钥由 master 派生
- 槽位绑定：文件头里的槽位标识 = HMAC(校验密钥, `"slot|"` ‖ 存档名) 前 8 字节
- 防回滚：每次写入计数器 +1；台账 `.slbsave.ledger` 记录每个槽位的最新计数器，台账带代数，代数另存镜像（Android SharedPreferences / Unity PlayerPrefs / 另一个目录里的文件）
- 原子写：临时文件 → 刷盘 → 改名，写一半断电不损坏存档；写完存档、更新台账前中断时，下次读取会补记台账

文件格式（小端）：`'SLBS'` | 版本 1 | 0 | 0 0 | 槽位标识(8) | 计数器 u64 | 随机数(16) | 长度 u32 | 密文 | 校验(32)
台账：`'SLBL'` | 1 | 0 0 0 | 代数 u64 | 条目数 u32 | (槽位标识(8) 计数器 u64)* | HMAC(校验密钥, `"ledger"` ‖ 前面全部)
镜像：`'SLBM'` | 代数 u64 | HMAC(校验密钥, `"mirror"` ‖ 代数)

## 限制（如实说明）

- **有 root 的人把存档、台账、镜像一起回滚到旧状态，纯本地无法识别。** 需要防这种情况时，用计数器回调接服务端：`min(slot)` 返回服务端记录的计数器，`commit(slot, counter)` 在每次写入后上报
- 应用密钥在客户端里：请配合加固（字符串加密 / 代码虚拟化 / Unity 元数据加密）保护取密钥的代码
- 设备标识要稳定：Android 用 ANDROID_ID（恢复出厂会变，存档随之失效——可以把设备标识换成账号 ID，存档就跟着账号走）
- 单个存档上限 64 MB；每个目录最多 256 个槽位

## 测试

`node test/savegame.mjs`（33 项）：三个实现 + 独立的 Node 参考实现交叉读写、篡改 / 换设备 / 改名、各种回滚、服务端计数器、非法名；C# 按 .NET Standard 2.0 + C# 7.3 编译；`ANDROID_SERIAL` 时 C 版在安卓上跑。
