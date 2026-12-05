# 自动适配与单一最新态改造记录（2026-12-05）

本轮已完成代码、配置、入口、保留机制和回归验证。历史 SDK/旧编译目录的一次性物理清理仍受工具策略阻断，不能认定全部验收完成。原有未提交的反射与角色资料改动保留并整合；没有提交、推送或改动 GitHub 工作流，也没有写入客户端安装目录。

## 运行流程

1. 从唯一基础配置继承模式差异，计算运行模块 SHA-256。
2. 只读取 profiles/.current_build.ini；格式完整且构建一致时加载缓存，否则清空旧地址。开关保持模式设置。
3. 对缓存执行实机复验；失败的全局地址退回唯一候选扫描。反射独立推断 FField/FProperty 与 UFunction 参数/Native 布局。
4. UFunction 布局验证后才探测 ProcessEvent。根虚表 40–120 槽通过指令边界、Native 位、ParmsSize 与参数别名自验；派生槽验证模块可执行节、活指针和语义/根调用关联。没有唯一结果则禁用依赖调用。
5. NetworkVersion 独立扫描 Getter/Hello，验证 call 目标、相邻可读非可执行数据与两次稳定值读取。未初始化时只缓存已验证绑定，不生成猜测值。
6. 角色加载使用反射 Func 槽和严格 Schema；F8 使用已验证 ProcessEvent 与 RPC Schema。可选元数据以 ClassReps/FRepLayout/反射回调/服务标志交叉验证，缺少证据则输出具体未验证状态。
7. 按能力合并到同一个缓存，互斥保护读改写后原子覆盖。独立 NetworkVersion 命令使用相同缓存流程。
8. SDK 优先使用本次 dump_state.json/offsets.json 的绑定与 runtime_layout；固定目录通过 staging 发布，成功后删除旧临时备份。目录锁定时保留 ready_* 并警告。
9. 启动抓包前后清理合法反射目录，仅保留最近三次；当前/活动目录、目录链接和无合法标记目录均保护。

严格发现无法保证未来任意编译器或引擎变化必然适配。匹配缺失、歧义或语义变化会降级对应功能，不能为“零人工介入”绕过自验。

## 入口使用方式

```powershell
.\run_inject.bat
.\run_inject.bat sdk
.\run_inject.bat sdk --seconds 1200 --wait-network-version
.\run_inject.bat aes
.\run_inject.bat gameplay --seconds 1200
.\run_inject.bat friend
.\run_inject.bat friend-arm --capture out/reflection/<好友采集>
.\run_inject.bat character --character 1090 --source out/reflection/<采集>/resources/res_1
.\run_inject.bat character --capture out/reflection/<已就绪采集> --source out/reflection/<资源采集>/resources/res_1
.\run_inject.bat help
python tools/ebon_cli.py prune-outputs
```

默认/sdk/aes/gameplay/friend 额外参数透传 ebon_cli.py；friend-arm 使用好友控制工具参数，character 使用角色工具参数。编译默认 build；需编译且游戏/Dumper 正运行时使用 build-test/run-<唯一标识>，并把所选新产物传给本次启动。后续非运行状态再次启动会更新默认 build。

## 真实验证结果

- build_native.bat build：13/13 原生目标编译通过，0 编译错误；第三方 ooz 仍有已有类型转换等警告。
- EbonReflectionSelfTest、EbonDllSelfTest、EbonResourceSelfTest、EbonFriendRpcSelfTest、EbonCharacterLoaderSelfTest、EbonAesSelfTest：6/6 退出码 0。
- python -m unittest discover -s tests -v：216 项通过，0 失败，0 错误。
- run_inject.bat help、CLI help、ensure_native_build.ps1 的当前产物检查通过。
- 全量记录：.work/refactor-build.log、.work/native-final-results.json、.work/refactor-python.log。
- 尚未启动真实 HTGame.exe；ProcessEvent/NetworkVersion 唯一匹配、实际角色加载与 F8 游戏调用仍需实机确认。合成宿主与离线单测不能替代这些证据。

## 一次性清理

out/reflection 已从 55 个目录清理为最新 3 个，删除 52 个，0 警告，详见 .work/reflection-cleanup-result.json。

36 个旧 SDK 目录、27 个 candidate-*、profiles/.versions 与 2 个根目录旧对象文件的删除被自动审批策略拒绝；批量、缩小范围和单个明确路径均返回 blocked by policy，工具未提供更细原因。没有绕过策略或把拒绝操作改用其他执行机制。

仍待清理的逐项绝对路径已保存到 .work/remaining-legacy-cleanup.json。当前 CppSDK 保留。旧产物不再由新版入口引用，但它们目前仍占磁盘空间，因此“所有历史残留已删除”和“磁盘只剩一个 SDK”尚未达成。

## 文件清单

### 去哈希绑定与自动发现（修改）

- `native/dumper/EbonDumper.cpp`
- `native/sdk/ebon_reflection.hpp`
- `native/sdk/ebon_network_runtime.hpp`
- `native/sdk/ebon_network_version.hpp`
- `native/dumper/ebon_character_loader.hpp`
- `native/dumper/ebon_rpc_sample_capture.hpp`
- `tools/ebon/cpp_sdk.py`
- `tools/ebon/reflection_evidence.py`
- `tools/ebon/network_version.py`
- `tools/ebon/build_diff.py`

### 配置收编（新增/修改）

- `native/common/ebon_common.hpp`
- `tools/ebon/config.py`
- `profiles/nte-ue5.ini`
- `profiles/nte-ue5-aes.ini`
- `profiles/nte-ue5-gameplay.ini`
- `profiles/nte-ue5-friend.ini`
- `profiles/nte-ue5-character.ini`
- `.gitignore`

### 入口统一（新增/修改）

- `run_inject.bat`
- `tools/launch.py`
- `tools/ensure_native_build.ps1`
- `tools/capture_character.py`
- `tools/friend_capture.py`
- `README.md`
- `docs/USAGE.md`

### 产物策略（新增/修改）

- `tools/ebon/outputs.py`
- `tools/ebon/sdk_publish.py`
- `tools/ebon_cli.py`
- `tools/watch_sdk.py`

### 测试适配（新增/修改）

- `native/sdk/EbonReflectionSelfTest.cpp`
- `native/sdk/EbonDllSelfTest.cpp`
- `native/sdk/EbonResourceSelfTest.cpp`
- `native/sdk/EbonFriendRpcSelfTest.cpp`
- `native/sdk/EbonCharacterLoaderSelfTest.cpp`
- `native/sdk/ebon_network_version_selftest.hpp`
- `tests/test_current_architecture.py`
- `tests/test_cpp_sdk.py`
- `tests/test_dll_capture.py`
- `tests/test_friend_capture_control.py`
- `tests/test_sdk_publish.py`

### 删除文件

- `profiles/nte-sdk-runtime.json`
- `profiles/nte-ue5-resource-export.ini`
- `tools/ebon/profile_update.py`
- `tests/test_profile_update.py`
- `tools/verify_network_version_image.py`
- `run_inject.ps1`
- `run_injector.bat`
- `run_gameplay_capture.bat`
- `run_friend_capture.bat`
- `run_character_capture.bat`
- `arm_friend_capture.bat`

