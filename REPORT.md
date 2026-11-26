# StemSig Solo 实验报告

## 结果

在 CKB 主网共识的离线交易脚本验证器中，`gls254-zbc-glv` 完成 32 笔一进二出的单人转账。全部低于 500,000 cycles，最低 192,964，最高 198,441，中位数 195,978.5。该中位数比同一交易的原版 GLS254 低 95.0%，比本实验的 CKB 标准可恢复 ECDSA 低 88.1%。

每笔交易有一个资金输入、一个接收输出和一个找零输出，金额分别为 200、100 和 99 CKB。每个资金与输出 Cell 均使用 20 字节 Lock args、无 Type Script 和空数据，占用 **61 CKB**。Witness 是单个序列化 `WitnessArgs` 的字节数，Lock payload 和签名的长度见下表。交易总字节数及代码和依赖 Cell 的占用容量均单独记录。

| 实现 | cycles 最低 | cycles 中位数 | cycles 最高 | 低于 500,000 | Witness / Lock / 签名，字节 | 资金或输出 Cell，CKB |
|---|---:|---:|---:|---:|---:|---:|
| GLS254 原版 | 3,845,943 | 3,944,604 | 4,022,847 | 0/32 | 100 / 80 / 48 | 61 |
| GLS254 Zbc 乘法 | 342,252 | 346,605.5 | 350,372 | 32/32 | 100 / 80 / 48 | 61 |
| GLS254 加 Zbc 平方 | 194,674 | 197,750 | 200,243 | 32/32 | 100 / 80 / 48 | 61 |
| GLS254 加合并约简 | 193,618 | 196,632.5 | 199,095 | 32/32 | 100 / 80 / 48 | 61 |
| GLS254 合并约简加点运算候选 | 194,150 | 197,323 | 200,748 | 32/32 | 100 / 80 / 48 | 61 |
| **GLS254 合并约简加 RV64 GLV** | **192,964** | **195,978.5** | **198,441** | **32/32** | 100 / 80 / 48 | 61 |
| GLS254 合并约简加点运算及 RV64 GLV | 194,519 | 197,685 | 201,111 | 32/32 | 100 / 80 / 48 | 61 |
| jq255e | 1,122,678 | 1,166,119 | 1,186,736 | 0/32 | 100 / 80 / 48 | 61 |
| Ed25519 | 1,636,420 | 1,674,525 | 1,705,907 | 0/32 | 116 / 96 / 64 | 61 |
| secp256k1 Schnorr | 3,049,083 | 3,049,083 | 3,049,083 | 0/32 | 116 / 96 / 64 | 61 |
| CKB 标准可恢复 ECDSA | 1,600,217 | 1,644,855.5 | 1,657,903 | 0/32 | 85 / 65 / 65 | 61 |

| 实现 | 宿主签名，µs | 宿主密码学验证，µs | VM 完整 Lock 验证，µs | 完整交易，字节 | 代码 ELF，字节 | 代码 Cell / 全部依赖占用，CKB |
|---|---:|---:|---:|---:|---:|---:|
| GLS254 原版 | 55.082 | 99.301 | 7,428.101 | 475 | 104,880 | 104,986 / 104,986 |
| GLS254 Zbc + RV64 GLV | 54.914 | 98.201 | 1,559.659 | 475 | 60,104 | 60,210 / 60,210 |
| jq255e | 13.625 | 25.404 | 3,146.435 | 475 | 96,768 | 96,874 / 96,874 |
| Ed25519 | 32.779 | 42.637 | 2,186.028 | 491 | 61,504 | 61,610 / 61,610 |
| secp256k1 Schnorr | 18.836 | 39.806 | 7,714.627 | 491 | 112,536 | 112,642 / 112,642 |
| CKB 标准可恢复 ECDSA | 24.200 | 41.094 | 2,005.047 | 460 | 52,048 | 52,154 / 1,100,888 |

三类耗时均为中位数。签名和密码学验证对已准备的 32 字节摘要计时，每笔各执行 64 次并取均值，再对 32 笔取中位数。签名用已生成密钥，计入签名序列化和返回值分配。密码学验证计入公钥和签名解码，标准 ECDSA 计入恢复公钥和比较 Blake160。各 GLS254 变体均使用同一个宿主 CRRL 0.9.0 通用后端，宿主时间差属于重复测量的波动。VM 耗时从交易及依赖解析完成后的 `TransactionScriptsVerifier::verify` 开始，包含 ELF 加载、脚本执行及系统调用。它受宿主 AMD EPYC 与 VM 的 x86_64 汇编后端影响。共识 cycles 由 VM 账本返回，与宿主耗时独立。

标准 ECDSA 的全部依赖占用包含主网创世块中的代码 Cell、secp256k1 预计算数据 Cell 和 dep-group Cell。表中记录的是按 Cell 结构及数据长度计算的最低占用容量。

## 测量边界

- 宿主使用 CKB 主网链规范构建共识，在本地合成的 epoch 12,294 头部下解析消费 Cell 与代码依赖。每笔交易断言只有一个 Lock 脚本组，并断言其脚本版本为 VM2。测量覆盖完整 Lock 路径，包括 ELF 装载、Witness 解析、交易摘要、公钥承诺和签名验证。交易构造在计时区间外，实验未广播交易。依赖由 `Cargo.lock` 固定至 `ckb-script 1.2.1`、`ckb-vm 0.24.15`。 [CKB-VM2 RFC](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0049-ckb-vm-version-2/0049-ckb-vm-version-2.md) · [CKB 主网激活信息](https://github.com/nervosnetwork/ckb/releases/tag/v0.200.0)
- CKB 标准 Lock 直接执行发布的 RV64 ELF，使用主网真实 Type ID、创世 dep-group 和 secp256k1 数据。构建器核对代码数据哈希。自定义 Lock 使用同一个本地 Type ID 和代码 OutPoint，在隔离的解析上下文中替换 ELF。因此七种 GLS254 构建使用逐字节相同的交易摘要和签名。 [主网创世脚本 RFC](https://github.com/nervosnetwork/rfcs/blob/master/rfcs/0024-ckb-genesis-script-list/0024-ckb-genesis-script-list.md) · [标准 Lock 源码](https://github.com/nervosnetwork/ckb-system-scripts/blob/master/c/secp256k1_blake160_sighash_all.c)
- 原版 GLS254 基准使用 CRRL 的通用 64 位后端及 RV64 的 `no_std` 构建适配，优化特性全部关闭。宿主差分参考使用 crates.io 的 CRRL 原始发布包。 [CRRL 0.9.0](https://crates.io/crates/crrl/0.9.0)
- 自定义 Lock 的 args 为 20 字节 CKB Blake160，Witness 的 Lock 字段是公钥后接签名。摘要为 CKB Blake2b-256，输入包括交易哈希、清零 Lock 字段后的首 Witness、组内后续 Witness 和额外 Witness，每个 Witness 带 8 字节小端长度。GLS254 和 jq255e 用 CRRL 的原消息接口签 32 字节 CKB 摘要。Ed25519 使用 dalek 严格验证，secp256k1 Schnorr 使用 k256 BIP340 原消息验证，宿主另用 libsecp256k1 交叉验证。表中比较的是这些具体实现。 [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) · [BIP340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
- 自定义 Lock 和探针 ELF 以 Rust 1.95.0 的 `riscv64imac-unknown-none-elf` target 编译，标准 ECDSA 使用官方发布 ELF。构建脚本核验 ELF64、RISC-V 机器类型和优化变体 `.text` 内的 Zbc 指令。VM 继续使用上游 `estimate_cycles` 与系统调用计费，`clmul` 和 `clmulh` 各计 1 cycle，整数 `mul` 和 `mulhu` 各计 5 cycles。 [VM 指令计费源码](https://docs.rs/ckb-vm/0.24.15/src/ckb_vm/cost_model.rs.html) · [RISC-V Zbc 指令](https://docs.riscv.org/reference/isa/unpriv/b-st-ext.html)

## 消融实验

各行按相同的 32 笔转账计算后者减前者的配对差。负值代表 cycles 下降。

| 改动 | 配对中位差，cycles | 更快笔数 |
|---|---:|---:|
| 用六条 Zbc 指令和 XOR 重建 GF(2¹²⁷) 的 128×128 位 Karatsuba 乘积 | −3,597,998.5 | 32/32 |
| 用四条 Zbc 指令计算 GF(2¹²⁷) 的平方，利用平方奇数系数为零 | −149,037 | 32/32 |
| 将 GF(2²⁵⁴) 塔域的三个中间乘积合并为两个系数后再约简 | −1,108.5 | 32/32 |
| 首窗口跳过零数字，并按公开数字直接索引、调整变基表点 | +721 | 3/32 |
| 在合并约简基础上，以 64 位 limbs 计算精确 GLV 四舍五入与借位 | −654 | 32/32 |
| 在 RV64 GLV 基础上叠加点运算候选 | +1,742.5 | 0/32 |

基础域表示沿用 CRRL 的冗余 128 位多项式。高位按 `z¹²⁸ = z + z⁶⁴` 折叠，输出编码仍按 `z¹²⁷ + z⁶³ + 1` 规范化。合并约简利用 GF(2) 上约简的线性性，将三个基域乘积的约简次数减为两次。GLV 采用原格基、同一模数和舍入公式，仅改变整数乘加的位宽。GLV 和点运算变体只进入公开签名验证路径。

点运算候选保留在补丁和原始数据中。它缩小了 ELF，却增加了完整 Lock 的 cycles，因此最低 cycles 的构建保留原点运算调度。两个早期构建问题也在实验中出现过。CRRL 的 SHA 依赖默认引入 `std`，RV64 GLV 首次构建缺少 Rust 2018 的 `TryInto` 导入。两类构建错误均发生在生成可测 ELF 之前。

含两个同组输入和多段大 Witness 的边界交易，在最快构建上消耗 652,302 cycles。500,000 的达标结论适用于报告所列的一进二出交易与常规 Witness。

## 差分与边界验证

- 每个优化变体分别用独立的 RV64 探针执行 256 条记录，共 1,536 条。探针校验基域和塔域乘法与平方、GLV 有符号分解和公开多标量运算。宿主同时用未打优化补丁的 CRRL、独立的逐位二元多项式乘法和分开的标量乘法计算期望值。探针在第一个期望值被翻转后返回预期错误，确认比对确实执行。
- 覆盖基域零值、最大值、跨字边界、冗余表示的零，GLV 的 `0`、`1`、`r−1`、`±μ` 及两组舍入分界值，以及中性点、零挑战和最大 64 位挑战。
- Lock 负例覆盖签名位翻转、非规范标量、交易输出变更、未签名的额外 Witness、缺失或截断的 Witness，以及适用的错误公钥、低阶或中性公钥、Molecule 偏移和可选字段长度错误、无效 ECDSA 恢复 ID。另覆盖 GLS254 签名的 `s=0`、`s=r−1`、`s=r`。多 Witness 测试包含跨 4 KiB 边界的字段、组内 Witness、空及非空额外 Witness。
- 所有优化沿用 CRRL 的群参数、标量范围、完整公式、编码和 128 位挑战，宿主签名也沿用现成实现。优化的变量时间路径只处理公开信息。实验记录验证覆盖范围，密码学审计需独立开展。

## 数据与构建指纹

- [352 条逐笔测量](results/samples.tsv)、[汇总](results/summary.tsv)、[180 条验证记录](results/validation.tsv)、[部署占用和 CKB 数据哈希](results/deployments.tsv)。
- [17 个 ELF 的 SHA-256 与静态 Zbc 指令计数](results/elf.tsv)、[工具链与宿主](results/toolchain.txt)、[源文件 SHA-256](results/source.sha256)、[结果文件 SHA-256](results/results.sha256)。
- [一键复跑](scripts/run.sh)从校验 SHA-256 的 CRRL 0.9.0 发布包还原 RV64 补丁，构建所有变体和测试探针，由上游 VM 执行并写出原始行。
- 在另一个绝对路径的干净检出中复跑，共 17 个 ELF 逐字节一致，352 笔的 cycles 和尺寸、180 条验证记录、部署容量均一致。保留符号表的初版在不同路径生成了不同的符号名。最终部署 ELF 去除符号表，所有样本的 cycles 与初版一致。
- CRRL 锁定到发布包源码提交 `c46946514b5118a12341a62f15651b6ab93185be`，授权条款随补丁收录。 [CRRL 源码](https://github.com/pornin/crrl/tree/c46946514b5118a12341a62f15651b6ab93185be) · [MIT 许可](patches/CRRL-LICENSE)

## 论文

- Thomas Pornin，*Efficient and Complete Formulas for Binary Curves*，ePrint 2022/1325。GLS254 群表示和完整运算公式。 [论文](https://eprint.iacr.org/2022/1325)
- Marius A. Aardal、Diego F. Aranha，*2DT-GLS: Faster and exception-free scalar multiplication in the GLS254 binary curve*，ePrint 2022/748。GLS254 上的标量乘法对照。 [论文](https://eprint.iacr.org/2022/748)
- Robert Gallant、Robert Lambert、Scott Vanstone，*Faster Point Multiplication on Elliptic Curves with Efficient Endomorphisms*，CRYPTO 2001。GLV 分解。 [论文](https://www.iacr.org/archive/crypto2001/21390189.pdf)
- Thomas Pornin，*Double-Odd Jacobi Quartic*，ePrint 2022/1052。jq255e 群及短签名。 [论文](https://eprint.iacr.org/2022/1052)
