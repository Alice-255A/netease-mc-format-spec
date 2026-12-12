# 网易单文件加密包装（`90 1D 30 01`）

本文记录 MCPK 容器之外的**另一层**网易私有格式：客户端把行为包 / 资源包里的**单个文件**
（json、png、ogg、jpg……）整体加密成一条带 64 字节头的数据块，写入
`%APPDATA%\MinecraftPC_Netease_PB\packcache\`、`\games\com.netease\{behavior,resource}_packs\`
等目录。它和 [MCPK](../README.md) 是两回事：MCPK 是"容器"，本文是"容器里的每个文件"。

> 与 README 同样的免责声明：以下结论来自对**本机样本**的统计与实测，客户端更新后可能变化；
> 标注"未解"的部分请勿当事实引用。

---

## 1. 头部布局（64 字节）

| 偏移 | 大小 | 内容 | 实测值 |
|---|---|---|---|
| `0x00` | 4 | 魔数 | `90 1D 30 01` |
| `0x04` | 36 | **key-id**：ASCII 形式的 uuid | `755ecb27-df87-35e2-aa1c-a69e29a94181` |
| `0x28` | 24 | 保留字段，本机全量样本恒为 0 | `00 × 24` |
| `0x40` | N | 载荷 = 加密后的文件内容 | 见下 |

- 同族的 `80 1D 30 01` 是**世界存档 leveldb** 的包装（见 §5），头部结构完全不同，别混用。
- key-id 只取 4 个不同值（本机全量 13087 个文件）：

| key-id | 出现次数 | 首字节密钥流 k[0] |
|---|---|---|
| `755ecb27-df87-35e2-aa1c-a69e29a94181` | 9261 | `0xA4` |
| `a79b9f8b-5455-3ea7-9e31-37567f85b6aa` | 3818 | `0x3D` |
| `6ed5c4a0-a9d1-32ce-b4b5-cd0b84042281` | 5 | `0xDF` |
| `fbb93894-e53c-3c58-a129-00ab060fd6c5` | 3 | `0xA4` |

> `k[0]` 由 key-id 决定、与文件内容无关（第 0 字节时链式状态尚未更新）。它**不能**唯一标识
> 家族（上表有两个家族同为 `0xA4`），只能当作弱校验。

## 2. 载荷性质：长度守恒，不压缩、不补齐

| 文件 | 载荷 | 明文（上游开源仓库） |
|---|---|---|
| `pack_icon.png` | 200 | 200 |
| `netease_commands/ec_eccamera_eccamera.json` | 115 | 115（上游 152 字节 JSON 压缩空白后） |
| `effects/….json` | 2 | 2（`[]`） |

这条性质非常有用：**长度不等即可判定候选明文错误**，也是最灵敏的错配信号。

## 3. 密码学性质：逐字节流式代换（含明文前缀反馈）

### 3.1 观测到的规律

1. 同一位置、同一明文前缀 ⇒ 同一密文，明文一旦分叉，密文**立刻**分叉（不是 16 字节分组粒度）。
2. 明文第 0 字节与密钥流第 0 字节是**异或**关系（见 §3.3 的宽度实验与首字节表）。
3. 不同文件、不同包，只要 key-id 相同且开头几个明文字节相同，密文开头就逐字节相同。

### 3.2 宽度反解实验（关键证据）

本机 5503 个加密 PNG 只有 570 种 32 字节前缀，主流三种共享前 **19** 字节，第 19 字节（= PNG IHDR
的 width 最低字节）分叉：

```text
2d 99 25 75 c7 60 84 c5 dc 9f 48 3f 31 46 c6 36 4a c4 6c | 02 …   ← 64 px
2d 99 25 75 c7 60 84 c5 dc 9f 48 3f 31 46 c6 36 4a c4 6c | 62 …   ← 32 px
2d 99 25 75 c7 60 84 c5 dc 9f 48 3f 31 46 c6 36 4a c4 6c | 52 …   ← 16 px
```

PNG 布局：0–7 签名、8–11 块长度、12–15 `IHDR`、**16–19 width**、20–23 height。
前 19 字节相同恰好对应"width 的高 3 字节 = `00 00 00`"，第 19 字节即 width 低字节。

已知明文（16 px 图标）给出 k[19] = `0x42`，于是 `c19 ⊕ k19` 还原出三个宽度
`0x40 / 0x20 / 0x10` = 64 / 32 / 16 —— 完全合理。这就同时证明了两件事：

* 第 0…19 字节是**异或**关系；
* 密钥流在第 19 字节之后随**明文内容**变化（32 px 文件的 c[20] 与 16 px 的不同，
  而两者 height 高字节都是 `0x00`，位置固定的密钥流不会出现这种差异）。

### 3.3 结论

```text
c[i] = p[i] XOR k[i]，其中 k 由「key-id 家族 + 明文前缀 p[0..i-1]」共同决定
```

即：**内容链式的异或流密码**。因此

* 不能用"一组已知明文 ⇒ 全家族密钥流"的常规攻击；
* 想解密任意文件，必须还原链式密钥流生成函数与 key-id → 密钥的派生方式（见 §6）。

## 4. 已知明文校验（可复现流程）

由于算法的链式特性，本仓库的工具**不做"任意解密"**，而是提供结构解析 + 已知明文校验：

```powershell
# 结构解析：头字段、载荷长度、首字节推测（{ [ \x89 OggS …）
python netease_pack_crypt.py inspect "<被加密文件>"

# 已知明文校验：长度 + 首字节密钥流 + 明文结构（JSON 可解析 / PNG 签名）
python netease_pack_crypt.py verify "<被加密文件>" "<候选明文>"

# 由明文对反推密钥流（供后续逆推算法）
python netease_pack_crypt.py keystream "<被加密文件>" "<候选明文>"
```

合法获取明文的途径：上游开源仓库、自己打包的内容、同内容但未被加密的样本（本地导入的包通常是明文）。

## 5. 与其它两套网易格式的关系

| 格式 | 头部 | 算法 | 是否可离线解密 |
|---|---|---|---|
| MCPK 动态脚本 `.mcp` | `MCPK` + 目录/索引表 | **Rotor 转子密码**（6 转子，固定 key 模板）+ zlib + 反转 | 是，已实现（`netease_rotor.py`） |
| 世界存档 leveldb | `80 1D 30 01` | 固定重复键 XOR（8 字节 ASCII `88329851`），可用 `CURRENT` ↔ `MANIFEST-*` 已知明文求键 | 是（社区已有实现） |
| **本文：单文件包装** | `90 1D 30 01` + key-id | 内容链式异或流密码，key 由 key-id 派生 | 否（未还原） |

**Rotor 已实测排除**：以 key-id 各种派生（原串 / 去横线 / hex 字节 / md5 / 固定模板）作 key
解包装载荷，均得不到 PNG 签名或 zlib 头。

## 6. 未解项与后续路线

未解：

* 链式密钥流的生成函数（状态宽度、更新规则）；
* key-id → 初始状态的派生方式；
* 保留 24 字节的实际用途。

后续可走的路线（按性价比排序）：

1. **优先用上游源码/明文**：这类"服务器分发包"很多是开源或可向作者索取，成本最低、最可靠；
2. 动态分析：对 `Minecraft.Windows.exe` 挂钩文件加载路径，直接 dump 明文缓冲区；
3. 静态分析：本机旧版客户端 `…\MinecraftBENetease\x64_mc\Minecraft.Windows.exe` 中
   `0x801D3001` 的命中位于文件偏移 `0x1B2A63B`（世界库）；`0x901D3001` 在旧版/新版 exe 与
   `libenvsdk.dll` 中均未直接命中，可能运行时拼接或位于未在本机的组件中。

## 7. 案例：`ec_eccamera_eccamera.json`

被加密文件：`packcache\b6a76e97-…_behavior_packs_ec_camera_beh\netease_commands\ec_eccamera_eccamera.json`
（179 字节 = 64 头 + 115 载荷，key-id `755ecb27…`）。

明文（115 字节，UTF-8，逐字节可复算）：

```json
{"format_version":"0.0.1","name":"eccamera","description":"EC相机","permission_level":"game_directors","args":[]}
```

样例文件：[`samples/ec_eccamera_eccamera.min.json`](../samples/ec_eccamera_eccamera.min.json)（115 字节精确原文）、
[`samples/ec_eccamera_eccamera.json`](../samples/ec_eccamera_eccamera.json)（上游格式化版本，152 字节）。
复现校验：`python netease_pack_crypt.py verify "<被加密文件>" samples/ec_eccamera_eccamera.min.json`。

证据链：

1. 该包是开源项目 [EaseCation/ECCamera](https://github.com/EaseCation/ECCamera)；
   上游 `behavior_pack/netease_commands/ec_eccamera_eccamera.json` 为 152 字节（含缩进），
   `json.dumps(..., separators=(',', ':'))` 后**恰好 115 字节**；
2. 该文件自仓库首个提交起**从未修改**（历史仅 1 条），排除版本漂移；
3. 打包管线确实会压缩 JSON：本地 `manifest.json` 以**明文**存放且已压缩（282 字节，对应上游 474 字节）；
4. `verify`：长度 115/115 一致；首字节密钥流期望 `0xA4`、实际 `0xA4`；JSON 解析通过；
5. 同包 `pack_icon.png`（载荷 200 = 上游 200）给出独立已知明文，其 k[0] 同样为 `0xA4`。

## 8. 合规声明

- 本文只描述**格式与算法性质**，不含任何来自游戏的数据、资源或反编译代码；
- 案例中的明文来自其**开源仓库**（EaseCation/ECCamera），仅用于互操作性验证；
- 请自行遵守所在司法管辖区的法律与相关用户协议。
