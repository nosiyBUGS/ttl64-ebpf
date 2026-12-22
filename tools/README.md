# 编译工具链

## 使用的工具

| 工具 | 版本 | 用途 |
|------|------|------|
| Zig | 0.15.2 | 交叉编译静态 aarch64 Linux loader |
| Python | 3.12.10 | 运行 `make_ttl64_bpf.py` 生成 eBPF ELF |
| tc (iproute2) | `iproute2-ss171113`（手机端） | 挂载 eBPF filter |
| Magisk | 手机端已有 | 开机启动 `service.sh` |

## Zig 0.15.2

本仓库在 GitHub Release `v1.0.0` 中附带 Windows x86_64 版本的 Zig 0.15.2 压缩包：

- 附件名：`zig-0.15.2.zip`
- 大小：92,614,574 字节
- 来源：`https://ziglang.org/download/0.15.2/zig-x86_64-windows-0.15.2.zip`
- SHA-256：`3a0ed1e8799a2f8ce2a6e6290a9ff22e6906f8227865911fb7ddedc3cc14cb0c`
- 许可证：`tools/zig-0.15.2.LICENSE`（MIT）

由于压缩包约 88 MiB，直接放进 git 仓库会让 clone 很重，因此作为 Release 附件发布。可以用仓库里的脚本自动下载并校验到 `tools/zig-0.15.2.zip`：

```powershell
powershell -ExecutionPolicy Bypass -File tools\fetch-zig.ps1
```

也可以手动从 GitHub Release 或 Zig 官方地址下载，放到 `tools/zig-0.15.2.zip`。

解压后目录为：

```text
tools/zig-0.15.2/zig-x86_64-windows-0.15.2/zig.exe
```

`scripts/build.ps1` 会自动解压并调用它。解压后的目录已加入 `.gitignore`，不会提交进仓库。

如果使用 Linux/macOS，可以安装对应平台的 Zig 0.15.2，并把它加入 `PATH`，然后执行 `scripts/build.sh`。

## 编译命令

```sh
# 生成 eBPF ELF
python src/make_ttl64_bpf.py src/ttl64.o

# 交叉编译 aarch64 静态 loader
zig cc -target aarch64-linux-musl -static -Os -s \
    -o module/ttl64_loader src/ttl64_loader.c
```

说明：

- `-target aarch64-linux-musl`：目标为 Android 手机可执行的 aarch64 Linux（musl）静态程序；
- `-static`：不依赖手机上的动态库；
- `-Os -s`：优化体积并去掉符号；
- 编译结果应与仓库中 `module/ttl64_loader` 的 SHA-256 一致：

```text
A9B827205A35F8BF909CC05524A73EB3C021F5E06DD1BEA7ADADB033F072B006
```

`src/ttl64.o` 由 Python 脚本生成，SHA-256：

```text
3D235D5F1D617B4AC92EEC9D45F2C31B89DD4BEDC6CEBFCBB7FA759F4862E5C4
```

## 为什么没有使用 clang / libbpf

- 原测试环境没有 clang / gcc / go / rust；
- 手机端 `tc` 没有 libelf，`tc pedit` 不可用；
- 因此用纯 Python 直接构造最小 eBPF ELF，再由自己写的 loader 通过 `bpf()` 系统调用加载并 pin 到 bpffs；
- loader 内嵌了同一份 51 条 eBPF 指令，因此手机端不需要额外的 ELF 文件或 libbpf。
