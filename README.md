# Windows 95 简体中文版「繁体注音 / 繁体仓颉」输入法词库反编译研究

[中文](README.md) | [English](README.en.md)

针对 Windows 95 简体中文版早期介质内置的两套输入法——**繁体注音**（WinPho，布局 ID `E00B0804`）与**繁体仓颉**（WinCha，布局 ID `E00A0804`）——进行的静态逆向与词库解析项目。仓库包含原创解析脚本、二进制格式分析文档，以及解码导出的文本词表（TSV / TXT / JSON）。

---

> **版权声明：原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**

- 本仓库**不包含任何微软二进制文件**（包括但不限于 `.ime`、`.mb`、`.exe`、`.dll`、`.vxd`、`.sys`、`.cab`、`.hlp`、`.cnt`、`.gid`、字体文件，以及磁盘镜像 `.img` / `.raw` / `.qcow2` / `.iso` 和压缩包 `.zip`）。
- 本仓库也**不附带微软原始的 `.inf` 配置文件原件**，以及任何指向 Windows 95 安装介质或更新盘的下载链接。
- `data/` 目录中的文件为本研究从自有介质中解析、解码后生成的文本化词表与分析统计，属于个人逆向研究结果的呈现形式；其中涉及的原始软件及原始词库数据权利均归微软及相应权利人所有。若本仓库内容涉及的权利状态影响你的使用，请仅将其作为研究参考并遵守所在地法律法规。

---

## 1. 分析样本的具体系统版本与日期

经对系统文件版本资源、二进制固定版本结构、`oemreva.inf` 和安装软盘文件时间戳交叉核验，样本属于：

**Windows 95 简体中文版 OSR1（Windows 95 Rev A / Windows 95A，俗称 950A）OEM 软盘版**（启动软盘 + 24 张安装软盘）。

| 项目 | 核验值 | 证据位置 |
| --- | --- | --- |
| 操作系统正式版本线 | Windows 95 OSR1（Rev A / Win95A） | 安装包内 `OEMRevA.INF` 注释原文：`included in the "rev a" OEM release of Windows 95`；`OEMRevAInstall` 安装项 |
| 内核文件版本 `kernel32.dll` | **`FileVersion = 4.00.951`**（二进制结构体 `4.0.0.951`） | `kernel32.dll` 的 `VS_VERSION_INFO` 与 `VS_FIXEDFILEINFO`（`FileVerLS = 0x3b7` = 951） |
| 内核产品版本 | `ProductVersion = 4.00.950`（基线版本 `4.00.950`，俗称 `950A`） | 同上，`VS_VERSION_INFO` 中 `SpecialBuild = QFE` |
| 其他更新组件版本示例 | `shell32.dll` / `mspwl32.dll`：`4.00.951`；`vserver.vxd`：`4.00.952`；`vredir.vxd`：`4.00.955` | 文件版本资源及 `oemreva.inf` 更新清单 |
| 未更新组件版本示例 | `winver.exe`、`sysdm.cpl`、`krnl386.exe`、`setupx.dll` 仍为 `4.00.950` | 文件版本资源（Win95A 典型特征：非全部组件统一改号） |
| 被分析输入法模块版本 | **`4.0`**，语言资源 `LCID 2052`（简体中文），`winpho.ime` / `wincha.ime` 均为 PE32 x86 DLL | `ime.inf` 版本映射段（`WINCHA.IME=4.0`、`WINPHO.IME=4.0`）及 `.ime` 资源节 |
| 被分析输入法的 CAB 文件时间戳 | **`1995-12-08`**（`08.12.1995`） | `WIN95_16.CAB` / `WIN95_17.CAB` 内 `CFFILE` 日期 |
| 内核编译/链接时间戳 | **`1996-01-20 01:41:06 UTC`**（PE COFF `TimeDateStamp = 0x31004832`） | `kernel32.dll` PE 头偏移 `e_lfanew + 8` |
| 安装盘主体文件 CAB 时间戳 | **`1995-12-08`** | `win95_03.cab` 等 CAB 内绝大多数系统文件 |
| 软盘母盘目录项日期 | **`1995-12-31`** | `Disk00`～`Disk24` 根目录 FAT 目录项 DOS 日期字段 |
| 安装清单 `layout.inf` CAB 时间戳 | **`1996-02-08 19:32:26`** | `precopy1.cab` 内 `layout.inf` |
| 自带文档落款 | **`1995 年 12 月`** | 安装软盘第 1 张根目录 `README.TXT`、`SETUP.TXT` 抬头 |

背景定位：这两套输入法使用简体中文化输入接口输入繁体中文，存在于简体中文版早期原始介质中；1996 年 10 月“电算〔1996〕004 号”通知及配套“产品服务更新”软盘将其从系统中整体移除（删除 `.ime`、`.mb`、可能的用户词库 `.emb`、帮助文件与布局注册表项，并过滤 `layout.inf`），后续 OSR2（`4.00.1111`）及以后简体版介质不再内置。

## 2. 标注：相关文件在原介质与系统中的具体位置

### 2.1 安装软盘 / CAB 内的位置

| 文件 | 所在软盘镜像与 CAB 路径 | `layout.inf` 源盘号字段 | 说明 |
| --- | --- | --- | --- |
| `winpho.hlp`（98,445 B）、`winpho.cnt`（202 B） | `Disk16.img`（FAT12 根目录）→ `WIN95_16.CAB` | `16` | 帮助文件与帮助内容索引 |
| `wincha.hlp`（88,239 B）、`wincha.cnt`（287 B） | `Disk16.img`（FAT12 根目录）→ `WIN95_16.CAB` | `16` | 同上 |
| `winpho.ime`（140,288 B）、`winpho.mb`（583,858 B） | `Disk16.img`/`Disk17.img`（FAT12 根目录）→ `WIN95_16.CAB`～`WIN95_17.CAB` **跨卷 CAB 链** | `17` | `.mb` 跨卷存储，需完整链接 15～18 号盘 CAB 链后解压 |
| `wincha.ime`（140,288 B）、`wincha.mb`（539,570 B） | 同上，`WIN95_16.CAB`～`WIN95_17.CAB` 跨卷链 | `17` | 同上 |
| `ime.inf`、`layout.inf` | `Disk02.img` / `Disk03.img` 根目录的 `precopy1.cab` / `precopy2.cab` | — | 输入法安装段定义见 `ime.inf` 第 421–447 行、键盘布局注册段见第 86–93 行、版本映射见第 274–290 行（本仓库仅引用结论，不附原件） |

`ime.inf` 中声明的安装与注册表位置（原文结论转述）：

- 键盘布局注册表路径：
  - `HKLM\System\CurrentControlSet\Control\Keyboard Layouts\E00B0804`：`layout file` = `kbdus.kbd`，`layout text` = `繁体注音输入法`，`IME file` = `WINPHO.IME`
  - `HKLM\System\CurrentControlSet\Control\Keyboard Layouts\E00A0804`：`layout file` = `kbdus.kbd`，`layout text` = `繁体仓颉输入法`，`IME file` = `WINCHA.IME`
- 安装节：`[IME_E00B0804]` → `CopyFiles = IME_PHO, IME_PHO_HELP`（复制 `WINPHO.IME`、`WINPHO.MB`、`WINPHO.HLP`、`WINPHO.CNT`）；`[IME_E00A0804]` → `CopyFiles = IME_CHA, IME_CHA_HELP`（复制 `WINCHA.IME`、`WINCHA.MB`、`WINCHA.HLP`、`WINCHA.CNT`）。

### 2.2 安装到 Windows 95 后的磁盘位置

- 通过 `.ime` 反编译确认（`GetSystemDirectoryA` 拼接文件名后以 `CreateFileA` 打开），`.ime` 与 `.mb` 位于 Windows 系统目录（通常为 **`C:\WINDOWS\SYSTEM\`**，具体由 `GetSystemDirectory` 返回）：
  - `WINPHO.IME` 对应读取 `C:\WINDOWS\SYSTEM\WINPHO.MB`（资源字符串 `WINPHO.MB` 位于 `.ime` 虚拟地址 `0x10027b4a`）。
  - `WINCHA.IME` 对应读取 `C:\WINDOWS\SYSTEM\WINCHA.MB`（资源字符串 `WINCHA.MB` 位于 `.ime` 虚拟地址 `0x10027b4a`）。
- 打开方式（反编译 `FUN_10004e30` 与 `FUN_10009f80` 观测）：以只读访问 `GENERIC_READ`（`0x80000000`）打开 `.mb`，再按需 `CreateFileMappingA` / `MapViewOfFile` 或 `SetFilePointer`/`ReadFile` 读取各区段。
- 用户自造词文件 `.emb`：与主词库同名不同后缀（如 `winpho.emb`、`wincha.emb`），同样位于 `GetSystemDirectory` 返回的系统目录下（`.emb` 后缀字符串在 `winpho.ime` 文件偏移 `0x154e0`、`wincha.ime` 文件偏移 `0x154a0`）。反编译 `FUN_10005050` 显示程序以读写模式（`GENERIC_READ | GENERIC_WRITE = 0xc0000000`）尝试打开它并读取首 2 字节词数计数；不存在或大小为 0 时按无自造词处理。**安装介质不预置 `.emb`**，它只在使用中新增自造词后生成。

### 2.3 样本指纹（SHA-256 与精确大小，仅供核对自有样本）

> 下列文件**不在本仓库中提供**。哈希与大小用于让你确认自己的合法样本与分析样本一致。

| 文件名 | 字节数 | SHA-256 |
| --- | --- | --- |
| `winpho.ime` | 140,288 | `21dcbe8201cebb218ddee924e0b2357e760a39b174703fcca102de6e675893f9` |
| `winpho.mb` | 583,858 | `74bde2bd520d08a869173f7bff01d5ddec10c60626ec8280ee2f4bfcf9cddc0a` |
| `winpho.hlp` | 98,445 | `f575890f8ef581324d506a27dfdb593804cff281f34346cec5a13976d541c180` |
| `winpho.cnt` | 202 | `ba877522ce1853de3ce49b9667bb39ec3ad29ea2206e1b3451cd397500f05b69` |
| `wincha.ime` | 140,288 | `4901f075bc4859671bedade560999cb80cda9593191dd152b70485ed0dd3a9d2` |
| `wincha.mb` | 539,570 | `a43e13973333d2fffc928a98a7eb7f4200810c2b4239bc8c6394020a635443cc` |
| `wincha.hlp` | 88,239 | `50dbf9dabf19d74d5279b229972d0c0bfdaa4c5e9ada8aa2f374b253880f4d96` |
| `wincha.cnt` | 287 | `0a633718b338442d08ee8d353e3bd2594a7c5f6e6860cd8c82e670be4419d91d` |

## 3. 核心研究成果摘要

### 3.1 词库规模（区段 7 主数据流全量解析）

| 指标 | 繁体注音 `winpho.mb` | 繁体仓颉 `wincha.mb` |
| --- | --- | --- |
| 区段 7 总记录数 | **40,076** | **38,986** |
| 多字词组记录数 | **25,933** | **25,933** |
| 不重复词组数 | **25,909**（24 条为原表完全重复记录） | **25,909**（同样 24 条重复） |
| 词组长度范围 | 2～8 个汉字（2 字 19,285、3 字 3,369、4 字 3,062、5 字 134、6 字 53、7 字 23、8 字 7） | 与注音完全相同 |
| 单字/符号记录数 | **14,143** | **13,053** |
| 不重复单字/符号数 | **13,097**（37 个注音符号 + 13,060 个不同汉字，多音字有多码） | **13,053**（全部为汉字，每字一码） |
| 每个词组的不同编码数 | **恰好 1 个** | **恰好 1 个** |

- 两套 `.mb` 的 **25,909 个不重复词组文本集合完全相同**。
- **文字编码为 GBK（CP936）原始双字节序列，而非 Big5**：虽然词组文字是繁体字，但存储在简体中文版系统的码页下。例如词组 `查` 的字节为 `B2 E9`（GBK `查`）。
- 区段 7 每条记录格式为：`(编码长度 u8, ASCII编码字节[l], 汉字数 u8, GBK词语字节[2*n])`，从区段起点连续读取至末尾字节数完全吻合，且记录总数等于头部描述符 1 的 `field0`（40,076 / 38,986）。

### 3.2 词组编码规则（经全量数据回放验证）

**规则**：按词中汉字顺序，依次拼接每个汉字的“完整单字编码”前缀，直到累计长度达到预算上限（或字已用完）：

- **WinPho 预算 = 6 键**（区段 1 `+0x80` 字段为 6）。
  - 例：`耳邊風` → 单字码 `耳=-3`、`邊=1u0`、`風=z/` → `-3` + `1u0` + `z` = **`-31u0z`**。
  - 单字码采用大千注音键盘 ASCII 键位表示注音符号，声调键 `6`=ˊ、`3`=ˇ、`4`=ˋ、`7`=˙（一声省略）。`code` 可逐键一一映射为注音符号；导出中另给出重建的完整音节序列与完整注音。
- **WinCha 预算 = 5 键**（区段 1 `+0x80` 字段为 5）。
  - 例：`昌盛` → 单字码 `昌=aa`、`盛=isbt` → `aa` + `isb` = **`aaisb`**。

验证统计：
- WinPho：**25,933 / 25,933** 条全部符合规则并可重建；其中 **23,028** 条完整音节序列唯一，其余因 6 键截断或多音字（如“一”有 `u`/`u4`/`u6`）存在多个等效组合，已用 `注音唯一` 列逐行标明。
- WinCha：**25,932 / 25,933** 条精确唯一重建。唯一例外是 `這裏 → yymr`：异体字 `裏`（U+88CF）未收入仓颉单字表（表内只有 `裡` = `lwg`），原表直接存了首字 `這` 的编码 `yymr`（对照：`這裡 → yymrl`）。导出中按原值保留并注明原因。

### 3.3 注音编码键位 ↔ 注音符号对照表

| 注音 | 键 | 注音 | 键 | 注音 | 键 | 注音 | 键 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ㄅ | `1` | ㄉ | `2` | ㄍ | `e` | ㄐ | `r` |
| ㄆ | `q` | ㄊ | `w` | ㄎ | `d` | ㄑ | `f` |
| ㄇ | `a` | ㄋ | `s` | ㄏ | `c` | ㄒ | `v` |
| ㄈ | `z` | ㄌ | `x` | — | — | — | — |
| ㄓ | `5` | ㄧ | `u` | ㄚ | `8` | ㄢ | `0` |
| ㄔ | `t` | ㄨ | `j` | ㄛ | `i` | ㄣ | `p` |
| ㄕ | `g` | ㄩ | `m` | ㄜ | `k` | ㄤ | `;` |
| ㄖ | `b` | — | — | ㄝ | `,` | ㄥ | `/` |
| ㄗ | `y` | — | — | ㄞ | `9` | ㄦ | `-` |
| ㄘ | `h` | — | — | ㄟ | `o` | — | — |
| ㄙ | `n` | — | — | ㄠ | `l` | — | — |

声调键：`6`（ˊ）、`3`（ˇ）、`4`（ˋ）、`7`（˙），阴平一声省略。
区段 1 中记录的有效首字符字母表（41 字符）为 `,-./0123456789;abcdefghijklmnopqrstuvwxyz`。

### 3.4 仓颉键位字根（本词库实测观测）

- 实际编码使用字母 `a`～`y`（`z` 在 38,986 条记录中未出现；`x` 在 402 条记录中出现于特殊拆码中）。
- 观测主键对应字根：`a`日、`b`月、`c`金、`d`木、`e`水、`f`火、`g`土、`h`竹、`i`戈、`j`十、`k`大、`l`中、`m`一、`n`弓、`o`人、`p`心、`q`手、`r`口、`s`尸、`t`廿、`u`山、`v`女、`w`田、`y`卜。

## 4. 仓库目录说明

```text
.
├── README.md                        # 本说明（含版本、日期、位置标注与版权声明）
├── LICENSE                          # 本仓库原创脚本与文档的许可证（MIT）
├── NOTICE                           # 第三方（微软）权利声明
├── data/                            # 纯文本解析结果（无任何二进制文件）
│   ├── shared_words_winpho_wincha.tsv  # 25,909 个共享词语的注音/仓颉双编码对照（推荐）
│   ├── winpho_words.tsv               # 25,933 条注音词组记录（含原表索引与注音重建）
│   ├── winpho_words_unique.tsv        # 25,909 个去重注音词组
│   ├── winpho_words.txt               # 去重注音词组纯文本（格式：编码 空格 词组）
│   ├── winpho_single_chars.tsv        # 14,143 条单字/注音符号记录（含同码候选序）
│   ├── winpho_char_codes.tsv          # 13,097 个单字/符号的全部编码列表
│   ├── wincha_words.tsv               # 25,933 条仓颉词组记录
│   ├── wincha_words_unique.tsv        # 25,909 个去重仓颉词组
│   ├── wincha_words.txt               # 去重仓颉词组纯文本（格式：编码 空格 词组）
│   ├── wincha_single_chars.tsv        # 13,053 个单字仓颉码
│   ├── report.json                    # 机器可读统计、区段偏移、键位映射、SHA-256 与 Evidence ID
│   ├── chs-cht-compare/               # 扩展研究一：CHS 与 CHT 输入法同源比对数据（纯文本 TSV/TXT/JSON）
│   └── sensitive-words/               # 扩展研究二：CHS 词库敏感词全量 API 检测结果（纯文本 TSV/TXT/JSON）
├── docs/
│   ├── format-and-reversing.md        # .mb 二进制结构、.ime 反编译证据与函数地址附录
│   ├── format-and-reversing.en.md     # English format and reversing appendix
│   ├── chs-cht-comparison.md          # CHS 与 CHT 输入法版本、机制、词库来源对比（中文）
│   ├── chs-cht-comparison.en.md       # CHS 与 CHT 输入法对比（英文）
│   ├── independent-review-k3-1.md     # 独立模型（K3.1 Pro）对同源比对的原始二进制复核报告
│   ├── sensitive-words-analysis.md    # CHS 词库敏感词全量 API 检测报告（中文）
│   └── sensitive-words-analysis.en.md # 敏感词检测报告（英文）
└── scripts/
    ├── extract_fat12_cab.py           # 从自有 FAT12 软盘镜像只读提取 .cab（纯 Python 标准库）
    ├── decompile_mb_lexicon.py        # CHS .mb 词库解析器（带结构断言与编码规则回放验证）
    ├── decompile_tw_lexicons.py       # CHT 繁体注音/仓颉 .tbl 与 LCPHRASE 联想库解析器
    └── check_sensitive_api.py         # 敏感词 API 复现脚本（断点续跑、小批省积分、环境变量读 Key）
```

所有 `.tsv` 文件均为 **UTF-8 with BOM**，可直接用 Excel 打开而不会出现繁体中文乱码。“原表记录索引”列是区段 7 内从 `0` 开始的原始记录序号，可回溯到原文件的精确位置。

## 5. 使用自有合法样本复现（全程本地操作，不提供也不链接任何软件下载）

你需要自行合法持有上述 Windows 95 简体中文版 OSR1 安装软盘镜像，并安装 `cabextract`（macOS 可用 Homebrew 安装，或任何提供 CAB 解压的系统工具）与 Python 3（仅标准库）：

```bash
# 1) 从你自己的软盘镜像中提取跨卷相关的 CAB 到仓库外的本地目录（例如 ./local_work/cabs）
python3 scripts/extract_fat12_cab.py /path/to/your/Disk15.img /path/to/your/Disk16.img \
    /path/to/your/Disk17.img /path/to/your/Disk18.img --out ./local_work/cabs

# 2) 利用 cabextract 从多卷 CAB 链中只解压两个词库文件到你自己的本地目录 ./local_work/extracted
cd ./local_work/cabs
cabextract -y -L -F winpho.mb -d ../extracted win95_16.cab
cabextract -y -L -F wincha.mb -d ../extracted win95_16.cab
cd ../..

# 3) 运行解析脚本生成全部词表（脚本会先核对文件结构并断言记录数与字节边界）
python3 scripts/decompile_mb_lexicon.py --input-dir ./local_work/extracted --out-dir ./local_work/rebuilt
```

`.gitignore` 已屏蔽所有常见微软二进制、软盘镜像、CAB 和压缩包扩展名，避免误将本地解压出的原件提交到公开仓库。请勿将你自己的原始二进制文件提交或上传至任何公开仓库。

## 6. 分析与证据方法说明

本研究使用 PE 版本资源/导入/导出读取、FAT12 文件系统解析、Microsoft CAB 解压工具 `cabextract`、以及 REA（Reverse Engineer Anything）驱动的 Ghidra 12.2 静态反编译定位读取 `.mb` 的代码逻辑，再用独立 Python 脚本对全量字节流进行交叉验证。静态反编译给出的是伪代码（非原始源代码），词表字段含义均经过字节级边界断言与全量记录重放验证。详细函数地址、Evidence ID 与结构说明见 [`docs/format-and-reversing.md`](docs/format-and-reversing.md)。

---

## 7. 扩展研究一：简体版（CHS）与繁体版（CHT）输入法对比及词库来源关系

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**

除原 OSR1 软盘样本外，本研究新增分析了 **CHS RTM 光盘版（`4.00.950`）** 与 **CHT RTM 光盘版（繁体中文版 `4.00.950`）** 的原生注音与仓颉输入法。详细论证见文档 **[`docs/chs-cht-comparison.md`](docs/chs-cht-comparison.md)**（英文版：[`chs-cht-comparison.en.md`](docs/chs-cht-comparison.en.md)），另有独立的原始二进制复核报告 **[`docs/independent-review-k3-1.md`](docs/independent-review-k3-1.md)**。

核心结论（经第三方模型 K3.1 Pro 从原始字节独立复核，采纳其全部修正）：

1. **CHS RTM 与 CHS OSR1 的繁体输入法文件逐字节相同**：CHS RTM 光盘里的 8 个输入法文件（`.ime`、`.mb`、`.hlp`、`.cnt`）与 OSR1 软盘版原件 **SHA-256 完全一致**。它们链接于 **`1995-12-01`**（`winpho.ime` `15:14:51 UTC`，`wincha.ime` `15:35:52 UTC`），与同光盘简体双拼、郑码、全拼、智能ABC属同一构建日批次，比 CHT 原生注音（`1995-09-25` 链接）晚约 **66.70 天**。
2. **仓颉单字表**：CHS 的 **13,053** 个字全部包含在 CHT 的 **13,168** 字内，共有字编码 **100% 相同**，**12,520** 个同码组的候选字集合与先后顺序 **100% 一致**。CHT 多出的 115 字（7 汉字 + 108 符号）是 115 个不混入既有组的额外编码。
3. **注音单字表**：CHT 的 **13,083** 个字符全部包含在 CHS 的 **13,097** 字内；共有字 **99.51%（13,019）** 读音集合完全相同。其余 64 个差异字严格为 **58 个 CHS 多收读音的严格超集**（体现大陆变调/轻声审音习惯）+ **6 个完全不相交**（含两岸标准音不同的字）。
4. **多字词来源关系**：CHS 的 **25,909** 个不重复多字词 **100% 能在 CHT 联想词库中找到（CHS 独有词 = 0）**。精确地说，**CHS 唯一词文本集合等于 CHT 有序联想流前 25,912 条记录的唯一组合集合**（前 1,840 组全收，第 1,841 组“逐”收到第 11 个后缀“逐級”为止，其后 2,177 组全不收）。原始条目数上 CHS 为 `25,933 = 25,912 + 21 个额外重复副本`；这 21 个副本在哪一步产生存在两种不可分辨模型（已在文档中如实说明）。
5. **同一底稿、两种用法、两套外壳**：CHT 用 Big5 的 `LCPTR`/`LCPHRASE` 表做“打完一个字后的后续词联想”（由微软台湾 `UNIIME.DLL` 提供）；CHS 把这批词转成 GBK 并按规则重算词组编码装入 `.mb`，用于**按编码打词组**（外加复用该词库的“词语联想”开关），程序为微软与北京中易合作的 `MBIme` 框架。
6. **方向性严谨表述**：数据严格证明词集与码表的包含/同源关系；结合较早的 PE 链接时间，“CHS 利用既有 CHT 或共同上游资料并截取前段”是较合理简洁的解释，但“共同上游按同一顺序分别生成两边数据”也不能仅凭成品二进制严格排除。

相关数据在 `data/chs-cht-compare/`（逐字注音/仓颉对照 TSV、共有与 CHT 独有组合清单、机器可读汇总 JSON），可用 `scripts/decompile_tw_lexicons.py` 配合你自己合法提取的繁体版 `.tbl` 文件复现。

## 8. 扩展研究二：CHS 繁体输入法词库的敏感词全量 API 检测

> **原始软件版权归微软所有，本仓库仅包含个人研究分析成果，不提供软件下载。**

详细说明见 **[`docs/sensitive-words-analysis.md`](docs/sensitive-words-analysis.md)**（英文版：[`sensitive-words-analysis.en.md`](docs/sensitive-words-analysis.en.md)）。

由于 CHS 相对 CHT 的**独有词为 0**，不存在“CHS 独有词”子集需要单独检测；我们对简体版复用的全部 **25,909** 个多字词调用第三方文本审核 API（uapis.cn `sensitive-word/analyze`）完成了 **100% 全量覆盖**检测：

| 判定 / 分类（核心口径 `label`） | 数量 | 占比 |
| --- | --- | --- |
| 正常 `normal` | 24,216 | 93.47% |
| **敏感合计 `sensitive`** | **1,693** | **6.53%** |
| ├ 辱骂类 `insult` | 745 | 2.88% |
| ├ **政治敏感 `political`** | **541** | **2.09%** |
| ├ 欺诈类 `fraud` | 222 | 0.86% |
| ├ 色情类 `porn` | 98 | 0.38% |
| └ 威胁类 `threat` | 87 | 0.34% |

- **政治敏感词置信度高**：541 个政治类词中 **526 个（97.23%）置信度 ≥ 0.9**（仅 15 个在 0.7～0.9），且按 `label` 与按 `category` 筛出的政治词集完全相同。其余类别（尤其 `insult`）可能存在模型误报，请人工复核。
- **交叉验证吻合**：早期随机抽样（2,306 个随机样本）给出的 95% 置信区间（敏感 5.49%～7.49%、政治 1.20%～2.25%）完整包含了后续全量真值（6.53%、2.09%）。
- **完整分析文件**：全部结果在 `data/sensitive-words/` 中，包括：
  - `political_sensitive_words_only.txt`：**541 个政治敏感词纯列表**
  - `political_sensitive_all.tsv`：**541 个政治敏感词明细（含注音码与置信度）**
  - `full_sensitive_hits.tsv`：全部 1,693 个敏感命中明细
  - `full_results_all.tsv`：全部 25,909 词完整标签结果
  - 随机抽样阶段完整结果 `random_sample_results.tsv` 与汇总 JSON
- **安全与复现**：所有结果仅为本地研究产生的文本标签，不含微软二进制。复现脚本 `scripts/check_sensitive_api.py` 只从环境变量 `UAPI_KEY` 读取 Key（**本仓库不含任何 API Key**），默认小批（15 词）防超时截断计费、返回即落盘断点续跑、积分双保险上限。
