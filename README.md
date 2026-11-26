# StemSig Solo

独立的 CKB 单签 Lock 性能实验。最快的 GLS254 变体在 32 笔完整单人转账中消耗 **192,964–198,441 CKB-VM cycles**，中位数为 **195,978.5 cycles**。

[实验报告](REPORT.md) · [逐笔原始数据](results/samples.tsv) · [验证记录](results/validation.tsv) · [ELF 指纹](results/elf.tsv)

## 复跑

使用 Linux、Rustup、系统 C 编译器及链接器、Python 3、GNU Coreutils、`curl`、`tar` 和 `patch`。首次构建需要能访问 crates.io 和 Rust 工具链下载站。工作目录采用 `rust-toolchain.toml` 中固定的 Rust 和 RV64 target。

```bash
./scripts/run.sh
sha256sum -c build/results/source.sha256
(cd build/results && sha256sum -c results.sha256)
```

复跑输出位于 `build/results/`，RV64 ELF 位于 `build/elf/`。可以给脚本传入单独的结果目录。比较 `elf.tsv` 中的 ELF 指纹和 `samples.tsv` 中的 cycles。计时列受宿主机和系统负载影响。

测试密钥由公开种子生成。实验 Lock 和本地 Type ID 用于性能研究。
