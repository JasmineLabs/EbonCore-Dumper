# 2026-12-05 SDK 函数布局修复

目标：Windows x64，HTGame.exe SHA-256
`8cc26492f4d76a8cf4761eb8b13f853582b5feb02b86eeaca692a48c1f640657`。

故障来自新构建路径主动将 UFunction 偏移设为 -1，而函数采集仍强制读取参数大小。
F5 将函数排除后重新扫描，最终超时；F10 使用部分反射清单，资源导出成功不代表 SDK 成功。

修复在对象清单和属性布局检查后验证 UFunction 布局：使用目标反射给出的
Function -> Struct 继承边界，采集最多 128 个稳定函数样本，以参数属性范围、参数个数、
函数标志及原生可执行地址交叉验证。必需字段无法唯一确定时立即停止 SDK 采集，并保留
候选统计与样本字节；可选 native 地址缺失会明确报告。F10 可以继续导出独立验证的资源，
其反射状态仍为部分结果。

按 EXE 哈希保存的缓存升级为 EbonValidatedProfile-v2，包含经验证的函数偏移。
v1 缓存仍可读取，缺失字段重新发现；v2 函数偏移也要通过新样本检查后才能使用。
SDK 生成器拒绝必需函数布局未验证的输入。旧构建的调用入口、RPC/复制字段和
ProcessEvent 绑定仍需独立验证，本次不将它们自动恢复为已验证值。

原始采集 `out/reflection/injected_20261205_103611_2416` 的离线核对：

- 反射 UStruct 大小 176，UFunction 大小 224。
- 网络内存文件保留了 75 份完整函数头；全部参数大小与相应参数属性范围一致。
- 唯一候选：FunctionFlags 176（0xB0），NumParms 180（0xB4），ParmsSize 182（0xB6）。
- 原生地址候选 216（0xD8），地址与当前 EXE 的可执行节匹配。
- 离线报告：`build-test/sdk-function-layout-20261205/current-build-offline-check.json`。

编译：

```powershell
Set-Location G:\EbonCore-Dumper
.\build_native.bat build-test\sdk-function-layout-20261205
```

使用本次构建重新进入采集流程，等待游戏启动后在独立日志窗口按 F5：

```powershell
python tools\ebon_cli.py inject-and-dump --injector build-test\sdk-function-layout-20261205\EbonDebugInject.exe --dumper build-test\sdk-function-layout-20261205\EbonDumper.dll --game HTGame.exe --profile profiles\nte-ue5.ini
```

验收需要新采集 `function_layout_verified=true`、`success=true`、SDK 清单哈希匹配当前
EXE，并通过生成 SDK 的编译检查。离线核对和独立测试进程均不能代替游戏实机验收。

本轮验证：

- 13 个原生目标编译通过；编译日志 `build-test/sdk-function-layout-20261205/build.log`。
- 45 项回归测试通过，覆盖函数实例、偏移变化、缓存升级与重验、F5/F6、F10、SDK 发布及生成 SDK 的编译和模拟调用。
- 原生反射自测通过，包含必需函数布局缺失立即失败及 F10 部分清单保护。
- 测试日志 `build-test/sdk-function-layout-20261205/tests.log` 和 `reflection-selftest.log`。
- 游戏未运行，本轮未重新注入、未完成当前构建的完整 SDK 实机采集。
