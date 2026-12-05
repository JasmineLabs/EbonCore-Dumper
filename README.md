# EbonCore-Dumper

面向 Windows x64 的 Unreal Engine 运行时反射采集、C++ SDK 生成和资源清单工具。仓库同时包含原生采集程序与用于检查快照、生成 SDK、导出资源的 Python 命令行工具。

[快速开始](#快速开始) · [采集与结果](#采集与结果) · [离线命令](#离线命令) · [开发与测试](#开发与测试) · [文档](#文档)

> 默认配置位于 `profiles/nte-ue5.ini`，目标进程名为 `HTGame.exe`。采集结果默认写入仓库内的 `out/`；命令也可按参数指定其他输出目录。生成的 dump 和 SDK 不作为源码文件分发。

## 功能概览

- 读取运行中已加载的 Unreal 对象、类型、属性、函数、RPC 与复制元数据，并可生成带布局校验的 C++ SDK。
- 在客户端中重复采集表行、配置值、场景对象和资源引用；另可按角色表导出角色蓝图、能力、武器与资料，并报告快照覆盖情况。
- 从本地目录保全 loose、Pak 和 IoStore 资源文件；加密容器可按需提供 AES 密钥。
- 检查已保存的采集、导出资源正文、比较客户端采集结果，并验证部分网络版本和布局证据。

内存采集只覆盖当时已加载且能解析的对象。`IoStore` 原始 chunk 不等同于重建后的 `.uasset`；未解析字段、空值、缺项和部分结果会保留状态标记。这个项目不是完整资源解包器或服务端实现。

## 环境要求

| 用途 | 要求 |
| --- | --- |
| 原生构建与运行 | Windows x64、Visual Studio MSVC x64 C++ 工具链、C++17 |
| Python 命令行与测试 | Python 3.11+；标准库可运行主流程 |
| 可选容器与分析功能 | 按需安装 `requirements.txt` 中的依赖 |

构建脚本会尝试通过 Visual Studio Installer 的 `vswhere` 定位编译器；也可在 x64 Native Tools 终端运行，或用 `EBON_VCVARS` 指定 `vcvars64.bat`。

## 快速开始

在 Windows PowerShell 中克隆仓库并检查命令入口：

```powershell
git clone https://github.com/xibei1204/EbonCore-Dumper.git
cd EbonCore-Dumper
python --version
python tools/ebon_cli.py --help
```

构建原生程序：

```powershell
cmd /c build_native.bat
```

构建产物默认写入 `build/`。正常启动时，`run_inject.bat` 也会检查所需原生程序，并在缺失或过期时尝试构建。

确认目标程序与当前配置相符后，启动采集入口：

默认配置针对 `HTGame.exe`；其他客户端或构建版本应先核对对应 profile 和布局证据。

```powershell
.\run_inject.bat
```

按提示从你有权使用的启动器启动目标客户端。默认模式提供反射与 SDK 采集；在 Dumper 终端中可按 **F5** 触发采集、按 **F6** 启动或停止持续采集。模块就绪后还可用 **F9** 请求 AES 搜索、用 **F10** 采集资源。各阶段是否成功，以对应的状态文件为准。

### 采集与结果

默认输出位于 `out/reflection/` 与 `out/sdk/CppSDK/`。生成 SDK 前应确认反射快照完整且布局校验成功；不能仅凭注入器显示已启动来判断采集成功。

基础配置 `profiles/nte-ue5.ini` 使用版本无关布局初值，模式文件通过 `extends` 继承。运行时自动发现并自验入口，SHA-256 仅匹配 `profiles/.current_build.ini` 当前缓存；缓存原子覆盖，失败仅降级相应功能。SDK 成功替换后删除临时旧备份，反射目录保留最新三次合法采集，可用 `python tools/ebon_cli.py prune-outputs` 独立清理。自动适配的实现、验证结果及尚未完成的历史目录清理见[改造记录](docs/AUTO_ADAPTATION_2026-12-05.md)。

### 启动模式

`run_inject.bat` 接受模式名，未指定时使用默认 SDK 模式：

```powershell
.\run_inject.bat sdk
.\run_inject.bat aes
.\run_inject.bat gameplay
.\run_inject.bat friend
.\run_inject.bat friend-arm --capture "out/reflection/好友采集目录"
.\run_inject.bat character --character 1090 --source "out/reflection/采集目录/resources/res_1"
```

角色模式中的 `--source` 路径应指向已有的 F10 `resources/res_N` 目录。完整参数说明见[详细使用指南](docs/USAGE.md)。

## 离线命令

已有完整反射快照时，可单独生成 C++ SDK。将示例目录替换成实际快照路径：

```powershell
python tools/ebon_cli.py generate-sdk --dump "out/reflection/采集目录" --out "out/sdk/CppSDK"
```

常用离线命令：

| 命令 | 用途 |
| --- | --- |
| `generate-sdk` | 从完整反射快照生成 C++ SDK |
| `export-character-roster` | 从采集快照、包导出或本机内容整理角色资料和缺项目标 |
| `export-resource-bodies` | 将 F10 快照中的资源正文整理为独立文件 |
| `dump-res` | 保全客户端目录中的 loose、Pak 和 IoStore 文件 |
| `verify-network-version`、`audit-character`、`audit-gameplay` | 复核已有快照中的相应版本、角色或玩法证据 |

例如，导出本机客户端目录中的资源时，将 `--client` 改为实际的安装目录或 `Content` 目录：

```powershell
python tools/ebon_cli.py dump-res --client "C:/path/to/client/Content" --out "out/resources/my_bundle"
```

加密容器可能需要在当前 PowerShell 会话中设置 `EBON_AES_KEY`。磁盘资源导出会将结果写到单独的 `--out` 目录；部分导出仍可能包含未解决项，需结合生成的状态文件判断。

## 开发与测试

贡献代码前可构建原生目标并运行 Python 回归测试：

```powershell
cmd /c build_native.bat
$env:EBON_TEST_BUILD_DIR = (Resolve-Path build).Path
python -m unittest discover -s tests -p "test_*.py" -v
```

需要完整 AES 测试或特定分析脚本时，再按 [`requirements.txt`](requirements.txt) 安装对应可选依赖。原生集成测试使用合成宿主，不启动游戏，也不能替代真实客户端验证。更多提交和测试说明见[贡献指南](CONTRIBUTING.md)。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `native/` | C++ 采集器、注入器、AES 与资源工具、合成自测程序 |
| `tools/` | Python CLI、SDK 生成器、快照处理和辅助脚本 |
| `profiles/` | 客户端配置与采集模式配置 |
| `tests/` | Python 回归测试 |
| `docs/` | 使用说明、专题文档和验证边界 |

## 文档

- [详细使用指南](docs/USAGE.md)：采集、启动模式、SDK、资源导出和 CLI 参数。
- [文档索引](docs/README.md)：按主题查找实现说明和验证记录。
- [全角色离线导出](docs/CHARACTER_ROSTER.md)：输入来源、命令参数和报告字段。
- [贡献指南](CONTRIBUTING.md)。
- [安全说明](SECURITY.md)：敏感数据处理与问题报告方式。
- [第三方许可说明](THIRD_PARTY_NOTICES.md)。

源码按 GNU GPL 第 3 版授权，条款见 [`LICENSE`](LICENSE)。请先确认目标软件、数据和运行环境的使用授权；不要公开发布包含密钥、凭据、客户端文件、内存 dump 或原始日志的采集结果。
