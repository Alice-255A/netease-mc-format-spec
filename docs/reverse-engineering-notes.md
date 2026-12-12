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

## 4. 已读出的密钥派生（AESDecryptor::decrypt）

`AESDecryptor::decrypt` 的流程（反汇编逐步确认，非推测）：

```
s  = "NeTeaSE_mOd"                        // .rdata 常量，11 字节
d1 = H(s)                                 // H 为 Crypto::Hash::IHash 实现，16 字节摘要
ctx.reset()
ctx.update(contentUUID, contentUUID.size())   // 包头第 4..40 字节，36 字符
ctx.update(d1, 16)
d2 = ctx.final()                          // 16 字节

EVP_DecryptInit_ex(ctx, cipher, NULL, key = d1, iv = d2)
EVP_DecryptUpdate / EVP_DecryptFinal_ex   // 对载荷解密
```

即：**AES-128（16 字节 key），key 为常数派生，IV 由包头的 contentUUID 派生**——
这解释了"同一 key-id 家族共用一套密钥流、不同家族（contentUUID）不同、且同文件前缀相同"
的全部实测现象；包头结构在代码里叫 `nefHeader`，字段名 `contentUUID`，与实测 4+36+24 布局吻合。

同一 TU 内还有 `encryptNew / encryptNewNoHeader / getFileContentUUIDString /
unpackZipJson / unpackMergedMcstructure`，以及字符串 `folder_md5.json`——说明这层包装是
"打 zip/结构包时逐文件加密"的同一套代码。

**未完成**：`H` 的具体实现尚未确定。已试探的组合（均不匹配实测密钥流首块 `E(IV)`）：

- `H` ∈ {md5, md4, sha1[:16], sha256[:16], sha512[:16], blake2b16, blake2s16}
- `contentUUID` 形态 ∈ {36 字符原串, 大写, 去横线, 带 NUL, 16 字节 hex}
- 两次摘要的顺序/拼接方向、key/iv 互换、HMAC-MD5(key=salt) 等均已排除

下一步：反汇编 `0x181992190` / `0x181995c60`（IHash 工厂）确认摘要算法与选择子，
并复核 `ctx.update` 的实际入参顺序（从原始字节而非助记符重新读一遍）。

## 4.1 摘要函数已确认：MD5

`Crypto::Hash` 的工厂 `0x181995c60(impl, selector)` 在选择子 `0` 上分配 0xa0 字节对象并写入
`0x67452301 / 0xefcdab89 / 0x98badcfe / 0x10325476` —— 标准 **MD5** 初始状态，
即 `H = MD5`（不是 SHA 系列，也不是自定义哈希）。

## 4.2 AES 参数已确认：AES-128-CFB128（逐字节调用 ⇒ CFB8 行为）

`AESDecryptor::decrypt` 取的 `EVP_CIPHER` 静态结构体字段为
`nid=0x1a5(421)=NID_aes_128_cfb128`、`key_len=16`、`iv_len=16`、`block_size=1`。
由于调用方以**逐字节** `EVP_DecryptUpdate` 喂数据，OpenSSL 的 CFB128 会退化成
**CFB8**（每字节反馈），这与实测"密文前缀逐字节跟随明文前缀"完全一致。

## 4.3 但 `AESDecryptor::decrypt` 不是逐文件包装那条路径

该函数的 KDF 只用到常量盐，**与 contentUUID 无关**：

```
d1 = MD5("NeTeaSE_mOd")
d2 = MD5("NeTeaSE_mOd" || d1)
EVP_DecryptInit_ex(ctx, EVP_aes_128_cfb128(), NULL, key=d1, iv=d2)
```

若逐文件包装也走这里，所有包应共用同一密钥流；而实测不同 contentUUID 的 k[0] 分别为
`0xA4 / 0x3D / 0xDF`，**必然不同**。因此 `AESDecryptor::decrypt` 属于
`MobileClient::TryDecryptFile` → `unpackZipJson` 的**下载包/zip** 路径。

逐文件包装的密钥材料只能来自
`NeteaseEncryptedZipTransforms::readTransform` 里那次**虚调用**（`[this+8]` 的 shared_ptr →
`vtable[+8]`，参数为 `(out, path)`）的目标实现——那才是要用 contentUUID 派生 key/IV 的地方。

## 5. 下一步（待完成）

1. 解析 `NeteaseEncryptedZipTransforms` 对象的构造点，取其 `vtable[+8]` 的具体实现地址
   （`.pdata` 枚举函数 + 构造点交叉引用，或按 RTTI → vtable 反查）；
2. 反汇编该实现，读出 contentUUID 参与 MD5 的具体拼接方式与 IV 来源；
3. 用已验证明文对接上 `E(IV)[0]=0xA4` 后，实现 `decrypt`/`encrypt` 并做全量验证。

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
