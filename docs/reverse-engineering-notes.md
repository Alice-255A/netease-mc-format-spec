# 逆向进度：单文件加密包装（`90 1D 30 01`）的算法定位

目标：还原算法，做出可批量解密 `packcache` / `games\com.netease\*_packs` 的通用解密器。

> 本文只记录**定位结论与方法**，不含反汇编源码、不含任何密钥。
> 所有地址均属于特定构建（见下），换版本即失效，仅供方法论参考。

## 1. 可用的分析样本

客户端在 `D:\MCLDownload\MinecraftBENeteasePath\x64_mc\`，但**零售 exe 里搜不到** `90 1D 30 01`
魔数（有保护/内联）。真正的突破口是 **MC Studio 自带的开发期构建**：

```
D:\MCStudioDownload\game\MinecraftPE_Netease\3.9.0.401155\
    *.UnitTest.dll            各静态库的开发期测试构建，带 RTTI 与 __FUNCSIG__ 断言串
    Minecraft.Windows.exe     开发版客户端（120 MB）
```

这些 DLL 里 `90 1D 30 01` 只出现 **1 次**，就在下面的检测函数里，且断言字符串暴露了函数名。

## 2. 已定位的符号（核心链路）

| 符号 | 所在源码（断言串给出） | 作用 |
|---|---|---|
| `isNeteaseEncryptedZip(Core::PathView&, IFileAccess&)` | `Core\src\File\FileSystem\FileInterface.cpp` | 读 64 字节，判 `size==0x40 && magic==0x01301D90` |
| `isMcpFile(...)` / `getFileType(...)` → `Bedrock::FileType` | 同上 | 文件类型分派（Zip / MCPK / NeteaseEncryptedZip） |
| `NeteaseEncryptedZipTransforms::readTransform(std::vector<uint8_t>&) const` | `resources\...` | 读变换入口（解密） |
| `NeteaseEncryptedZipTransforms::writeTransform(...)` | 同上 | 写变换入口（加密） |
| `EncryptedZipTransforms::readTransform/writeTransform` | 同上 | 基类实现 |
| `NeteaseEncryptedFileAccessStrategy::getAsset(...)`, `::_transformStreamNetease(...)` | `src-plugins\common\clientex\encrypt\NeteaseEncryptedFileAccessStrategy.cpp` | **单文件解密主路径** |
| `AESDecryptor::decrypt / encryptNew / encryptNewNoHeader` | `src-plugins\common\clientex\encrypt\AESDecryptor.cpp` | **真正的密码实现（AES）** |
| `AESDecryptor::getFileContentUUIDString(...)` | 同上 | 取包头里的 key-id |
| `AESDecryptor::unpackZipJson / unpackMergedMcstructure` | 同上 | 压缩包/结构包解包 |
| `MobileClient::TryDecryptFile(...)`，`Netease::CompressType::{ZIP_SIGN, ENCRYPT_SIGN}` | `src-plugins\common\clientex\game\MobileClient.cpp` | 服务端下发包的解密入口 |

## 3. 与实测密码学性质的对应关系

`_transformStreamNetease` 的反汇编确认了实测结论：

1. 读取 **0x40 = 64** 字节头；
2. 校验首 dword `== 0x01301D90`；
3. 取出紧随其后的 **0x24 = 36 字节** 作为 key-id（`getFileContentUUIDString`），
   以 `std::optional<std::string>` 形式返回给调用方 `getAsset`；
4. 真正的流变换在 `getAsset` → `AESDecryptor` 里完成。

这与本文档另一处的实测完全吻合：**key-id 就是密钥句柄**，包头 64 字节结构
（魔数 4 + key-id 36 + 保留 24）没有别的隐藏字段。

而"密文前缀与明文前缀逐字节对齐、且明文分叉处密文立即分叉"这一现象，正是
**AES-CFB8（8 位分段密文反馈）** 的特征——每字节一个分段，反馈寄存器按字节滑动，
所以它是"内容链式"的。这解释了此前排除 AES-CTR/OFB（位置式）与分组模式（16 字节对齐）的结果。

## 4. 下一步（待完成）

1. 定位 `AESDecryptor::decrypt` 函数体（该文件名串未被 `lea` 直接引用，需改用
   `.pdata` 异常表 / 断言调用点反查，或按 `getAsset` 的调用目标回溯 `call 0x...`）；
2. 读出 **key 派生**（key-id → 16/24/32 字节 AES key）与 **IV** 的来源；
3. 用已知明文对验证：`packcache\...\pack_icon.png`（200 字节）与其上游明文逐字节复现密文，
   以及 `netease_commands/ec_eccamera_eccamera.json`（115 字节）；
4. 实现 `netease_pack_crypt.py decrypt`，以本机 13082 个加密文件为验收集
   （JSON 可解析 / PNG·OGG·JPG 签名正确率应接近 100%）；`writeTransform` 可用于反向自检。

## 5. 方法（可复现）

断言字符串（`__FUNCSIG__`）在这类开发期构建里等价于一张"符号表"，配合
[`tools/pe_scan.py`](../tools/pe_scan.py) 可以：

- 由字符串偏移反查引用它的 `lea reg,[rip+x]`，进而定位所在函数起点；
- 用 capstone 线性反汇编函数体，抽取 `call` 目标与立即数；
- 由 RTTI 类型描述符回溯 vtable / 构造点。

```powershell
python tools/pe_scan.py find  "D:\...\VanillaSystems.UnitTest.dll" "AESDecryptor"
python tools/pe_scan.py func  "D:\...\VanillaSystems.UnitTest.dll" 0xd9ef900 --insns 200
python tools/pe_scan.py callers "D:\...\VanillaSystems.UnitTest.dll" 0x1867c0fc0
```

依赖：`pip install capstone pefile`。
