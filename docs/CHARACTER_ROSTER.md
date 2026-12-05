# 全角色离线导出

`export-character-roster` 以 `DT_Character` 的行 ID 建目录。角色条目保留可操作类、预览类、成长配置、试用和默认外观的原始引用。表里也可能有 NPC 或测试角色。可以单独使用 F10 快照、已解码的包目录或本地安装，也可以在同一次导出中对照它们。

## 用保存的快照生成清单

```powershell
python tools/ebon_cli.py export-character-roster `
  --capture out/reflection/injected_20261129_115055_6808/resources/res_1 `
  --capture out/reflection/injected_20261129_125908_7112/resources/res_1 `
  --network-capture out/reflection/injected_20261129_103148_32688 `
  --out out/reports/character-roster-review
```

多份 `--capture` 和 `--network-capture` 须来自同一构建。网络参数指向含 `dump_state.json` 和 `network_metadata.json` 的反射目录。带网络内存的 F10 自动检查自己的反射目录。失败但已经结束的 F10 可贡献完整落盘的正文，报告保留其失败原因。重复运行请使用新的输出目录。

已有 UTF-8 文件清单时，可以加上 `--package-index package-files.txt`。程序按完整虚拟包路径匹配角色、武器、能力和数据表，匹配结果在 `package_index.matches`，保留索引摘要和原始路径。索引的构建指纹保持未知。

## 从离线包读取未出场的角色

已有 FModel / CUE4Parse JSON 时，添加 `--packages <导出根目录>`。根目录下可以有 `Blueprints/Character/Player/*.json`、`DataTable/Character/*.json`，也可以使用携带确切 `Package` 字段的扁平 `*.package.json`。缺角色表时加上保存该表的 `--capture`。普通 JSON 目录的构建指纹保持未知，角色字段与运行时快照各自保留来源。

直接从安装目录读取时，先构建可选的 .NET 10 读取器。以下命令在仓库根目录执行。

```powershell
dotnet build tools/character_packages/EbonCharacterPackages.csproj -c Release --artifacts-path build-test/character-packages
$reader = 'build-test/character-packages/bin/EbonCharacterPackages/release/EbonCharacterPackages.dll'
python tools/ebon_cli.py export-character-roster --reader $reader `
  --content 'C:/Program Files/Neverness To Everness/Client/WindowsNoEditor/HT/Content' `
  --out out/reports/installed-character-roster
```

读取器在一次挂载中读取基础包和更新包。加密容器使用调用者提供的 `EBON_AES_KEY`，无版本属性可通过 `--usmap <同构建.usmap>` 提供布局。报告记录安装 EXE 指纹、映射文件摘要、已挂载与未挂载的容器，以及每个成功解码包的来源和导出文件摘要。出现 `not_mounted`、`decode_failed` 或单包超过 64 MiB 时，缺项会保留。目标表也无法读取时，可加上已有 F10 角色表继续盘点。

## 看结果

- `roster.json` 的 `characters` 按角色 ID 列出能力、武器、试用配置、技能养成行、精确类布局和 `next_targets`。可操作蓝图按实际 `CharacterActorClass` 定位，默认对象沿已明确引用的父类读取。子类显式空数组覆盖父类。无法解析的技能输入保留原值与缺项。
- `packages/` 保留实际读取的包导出正文，包括角色、授予的能力、武器及其直接引用的技能效果或动画包。保存的数据表包括技能消耗、等级、突破和属性成长。未提供包来源时，可在各 `capture_N/` 中查看快照内已找到的角色及依赖正文、数据表。
- `actor_layouts` 和 `weapon_layouts` 分别记录从哪些快照的内存字节验证了目标类的布局。只有同一次成功 F10 同时具备角色表行、已加载类、配置和所需的完整布局，才会出现 `captures[].evidence_complete=true`。原版客户端的换角、输入和伤害结算仍需实测。
- 命令成功发布目录时退出码为 0，输入或发布错误为 2。覆盖情况见 `summary`、逐包状态和每个角色的 `next_targets`。
