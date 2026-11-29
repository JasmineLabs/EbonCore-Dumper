# 2026-11-28 客户端更新适配

本次故障发生在 DLL 已成功加载之后：原配置仍绑定 11 月 14 日模块指纹，启动线程因此在模块校验阶段停止。新版不仅改变文件摘要，也移动了反射全局数据与代码入口。修复保留完整文件指纹和布局校验，未将忽略校验作为兼容方案。

| 项目 | 本次核对结果 |
| --- | --- |
| 原始安装 EXE SHA-256 | `c3d9eecfb1854cb22e83c05ac592786123a06a573e3b73eea6f3a4dbc7bd0ff3` |
| 名称池 RVA | `0x102aae00`，自动发现唯一候选并验证名称序列 |
| 对象数组 RVA | `0x1038ef70`，自动发现唯一候选并验证 UObject/Class |
| ProcessEvent | 根对象虚表第 76 项，RVA `0x18d4f80` |
| NetworkVersion getter / Hello | `0x1641700` / `0x60a77b0` |
| NetworkVersion flag / cache | `0x1029f5e0` / `0x1029f5e4`；实机缓存未初始化，值为空 |

首次实机采集保存在 `out/reflection/update_20261128_live_elevated_1810`，安装到默认 `build` 后再次采集保存在 `out/reflection/update_20261128_final`。两次均为 105,830 个对象、71,887 个类型、193,716 个属性，`success`、`layout_verified`、`property_layout_verified` 为真；错误、未解决必需项及无效对象均为 0。有一项可选蓝图属性目标未解，不影响已验证反射布局的导出。

ProcessEvent 证据包含实际根对象虚表、`FunctionFlags` 的 native 位测试、`ParmsSize` 读取及第三参数别名。选定代码范围经标准进程只读访问取得，保存到独立分析副本；原始安装文件未修改。分析副本仅替换记录过的代码范围，不是可运行的解包 EXE，摘要不冒充原始文件摘要。未进行实际游戏函数调用验证。

五份 `nte-ue5*.ini` 的旧版本地址先清零，在实机确认后写入反射全局入口和 NetworkVersion 新绑定。历史原生 RPC thunk、PlayerState 转发及角色装载入口没有按统一差值推算，F8 专用采样及主动角色装载继续关闭。SDK 根 ProcessEvent 绑定独立更新至 `nte-sdk-runtime.json`。

代码还包含两项修复：

- 模块校验独立输出 `module_validation.json`，记录预期及实际指纹、模块路径、配置路径；不匹配时日志提供两份摘要，并停止后续采集。
- SDK 发布器从程序目录向上查找 `tools/watch_sdk.py`，支持 `build-test/<独立目录>` 中的实际程序，不再假设只有一层构建目录。

新增 `prepare-profile-update` 命令只读新 EXE，在独立新文件中绑定其摘要，清除旧版本所有 RVA、虚表项、函数前缀及依赖入口的开关，保留操作参数与布局模板。输出标记为待运行时校验；原配置不被覆盖。

隔离构建位于 `build-test/client-update-20261128-1800`，13 个原生目标通过，反射与 AES 原生自测通过，193 项 Python/隔离 DLL 回归通过。最初一项 SDK 发布器测试因嵌套构建路径失败，修复后单测和全量重跑均通过。`build` 与 `build-aes` 的 26 个目标文件已从测试产物安装并逐文件核对摘要，原二进制已备份。

新版 SDK 从实际采集生成 25,084 个布局、42,404 个参数结构、40,141 个函数封装和 4,399 个枚举。真实生成头文件在 MSVC C++17、`/W4 /WX` 下编译通过。18 个字段仍以未解表示，9 个布局缺少引擎 MinAlignment 证据；这类信息保持在生成清单中，不提升为完整 ABI 或协议验收。

本轮没有验证 F9 新版实机密钥结果、F10 新版资源正文、线上 RPC 调用或私服登录链路。主菜单采集没有活动网络对象，不能据此声称取得运行中的网络 FieldNetIndex、RepLayout handle 或握手版本值。

本地构建、回归、安装摘要、代码证据和发布记录保存在 `.work/client-update-fix-20261128-175655/`。已有未提交修改保留；未提交或推送本轮改动。
