# svbox Layer 1 性能、零 Seccomp 拦截与高并发/兼容性演进方案

> 状态：设计记录（供后续分阶段细化与实施）  
> 目标：在不违背 `svbox`「尽量不依赖内核特殊能力、跨 Linux / Android / HarmonyOS 通用」原则的前提下，系统性解决**超大二进制（>128 MiB）无 seccomp 拦截**、**大进程启动拷贝耗时与内存膨胀**、**高频内存系统调用慢路径税**、**高频子进程 VFS 重复查找**，并与 [NAMESPACE_PARALLEL_ISOLATION.md](./NAMESPACE_PARALLEL_ISOLATION.md) 协同落地。

---

## 0. 背景与本机实测基线（HarmonyOS PC, HAD-W32, API 26, AArch64）

### 0.1 宿主内核 W^X / XPM 实测结论
2026-12-18 在本机 HarmonyOS PC（HongMeng Kernel 1.13.0，含 `ALLOW_WRITABLE_CODE_MEMORY`）实测：

| 映射方式 | 实测结果 | 说明 |
|---|---|---|
| HMDFS 文件 `mmap(PROT_READ\|PROT_EXEC, MAP_PRIVATE)` | `EACCES (13)` | HMDFS 挂载 `noexec` 且受 XPM 拦截 |
| 应用私有 `el2` 文件 `mmap(RX)` / `mmap(RW)→mprotect(RX)` / `mmap(R)→mprotect(RX)` | 全部 `EACCES (13)` | 未签名文件页不允许转为可执行 |
| `memfd_create` `mmap(RX)` / `RW→RX` / `R→RX` | 全部 `EACCES (13)` | memfd 同样受 XPM 拦截 |
| **匿名内存 `mmap(PROT_NONE)` → `mprotect(RW)` → `mprotect(RX)`** | **全部成功（`rc = 0`）** | `ALLOW_WRITABLE_CODE_MEMORY` 放行匿名页 |
| 预留 **288 MiB** 匿名 `PROT_NONE` | **`0.014 ms`** | 物理内存占用 `0 KB` |
| 单次 **64 KiB** 块 `PROT_NONE → RW → 填充 → RX` | **`0.088 ms`** | 每次缺页不到 90 µs |

**架构硬结论**：
- 在标准 Linux 宿主上，`elf_load.c` 可继续保留文件直接 `MAP_PRIVATE | PROT_EXEC`（`g_loader_direct_exec_map`）+ 仅 COW 含 `svc` 的页；
- 在 HarmonyOS（及类似 XPM 宿主）上，未签名 guest 代码页**必须落在匿名内存**中，因此优化的方向不是强行文件 `PROT_EXEC`，而是**按需缺页装载（Demand Paging）**，只把真正执行到的代码块懒拷贝进匿名内存。

### 0.2 真实应用启动耗时基线（ChatGPT Linux ARM64 `26.1215.22330` + 288 MB `codex`）
实测单次启动（`pid=30562`，HAP 绑定窗口为 `T=0`）：
- `0.00s → 0.14s`（**142 ms**）：HAP 绑窗 + Maleoon 916 gfxstream 就绪（`+99 ms`）+ Wayland/D-Bus/Portal 启动并 `fork/exec` `svbox`（`+43 ms`）。
- `0.14s → 0.88s`（**~734 ms**）：`svbox` 装载 200 MB `chatgpt` ELF + `ld.so` + 动态库加载到 Chromium 首条日志。
- `0.88s → 2.40s`（**~1.52 s**）：Electron 主/GPU 进程树、GTK3、首次 spawn `codex`、`bootstrap handoff`（`461 ms`）。
- `2.40s → 6.18s`（**~3.78 s**）：二次 spawn 288 MB `codex app-server` + `local app-server sqlite initialized`（**`3,376 ms`**）+ `startup window created`（`1,438 ms`）→ **`6.18s` 首帧上屏（`FirstFrame`）**。
- `6.18s → 12.7s`（**~6.5 s**）：Renderer 加载水合 + `codex initialize_handshake`（`1,374 ms`）→ 完全可交互（`executable_entry_to_app_ready = 12.73s`）。

单进程热缓存微基准：
- 极简静态 ELF（`svbox-portal-cli`）：**`17.5 ms`**（`svbox` 底噪极低）
- 288 MB 静态 `codex --version`（`--no-inline-patch-prefix` + `--seccomp-backstop`）：**`284 ms`**（冷启动 `334 ms`）——绝大部分是把 288 MB `.text` 整段 `memcpy` 到匿名内存。
- 200 MB `chatgpt --version`：inline-patch **`380 ms`** vs no-inline-patch **`402 ms`**——`svc_cache` 命中后扫描几乎零开销，大头同样在整段拷贝 + 动态库路径查找。

---

## 1. 模块 0（前置工具）：轻量 `svc` 运行时热点 Profiler

当前 `svbox` 仅有静态优先级表（`src/loader/backstop.c` 的 `hot_io[]`/`hot_allowed[]`）与静态位点缓存（`src/loader/hook.c` 的 `svc_cache`），**缺乏运行时热点计数与耗时观测**。动手优化前先补齐基线观测：

### 1.1 设计要点
- **零默认开销**：通过环境变量或配置开关（如 `SVBOX_PROF_PATH=/tmp/svbox_prof.%d` 或 `g_payload_config.prof_enabled`）开启；默认关闭时快路径仅 0 或 1 条预测必不跳转的条件分支。
- **统计维度**（按 `sys_no` 0..511 固定数组，原子自增避免锁）：
  1. `fast_count[512]`：`entry.S` 快路径直通次数；
  2. `slow_count[512]` 与 `slow_ns[512]`：`syscall_dispatcher` 慢路径进入次数与累计纳秒（`cntvct_el0` 时钟周期，比调 `clock_gettime` 快两个数量级）；
  3. `sigsys_count[512]` / `brk_count[512]`：通过 seccomp `SIGSYS` 或 `BRK` `SIGTRAP` 捕获的次数与耗时；
  4. `lazy_fault_chunks` / `lazy_fault_ns` / `lazy_fault_bytes`：按需缺页装载统计；
  5. `vfs_cache_hit` / `vfs_cache_miss` / `vfs_neg_hit`：VFS 只读层查找命中率。
- **输出时机**：在 `__NR_exit_group` 拦截点与 `atexit`/loader 回收点把 Top-20 热点汇总写入文件（不污染 guest `stdout`/`stderr`）。

---

## 2. 模块 1：统一延迟装载与「`BL` + 超距 `BRK`」混合拦截引擎

将**「方案 1+3 混合 `svc` 拦截」**与**「纯用户态 `PROT_NONE + SIGSEGV` 按需缺页装载」**合并设计为同一套代码段生命周期管理，避免两套代码重复扫描和状态同步。

### 2.1 为什么必须合二为一？
1. **消除 ±128 MiB 分支限制与 seccomp 依赖**：
   - AArch64 单条 `BL <island>` 只能跳转 ±128 MiB；当单个 `PT_LOAD` 超过 256 MiB（如 288 MiB 的 `codex`），正中间 32 MiB 死区内的 `svc #0` 够不到段外跳板岛。
   - 对死区内的 `svc #0` 原地替换为同样 **4 字节** 的 `BRK #SVBOX_BRK_IMM`（例如 `0xD4200000 | (0x5B00 << 5)`），由 `svbox` 的 `SIGTRAP` handler 识别后直接进入现有 `syscall_dispatcher`。
   - **覆盖率**：288 MiB 段中，前 128 MiB 跳段头岛、后 128 MiB 跳段尾岛（共 256 MiB = **89%** 走 ~0.1 µs 原生 `BL` 跳板），仅正中 ~32 MiB（11%）里的 `svc #0` 走 ~2–5 µs 的 `BRK → SIGTRAP`，且**彻底免去全局 seccomp BPF 过滤税**（无需再给大二进制手配 `--no-inline-patch-prefix` / `--seccomp-backstop`）。
2. **消除启动时整段 `memcpy`**：
   - 仅当可执行 `PT_LOAD` 达到阈值（如 `>= 4 MiB` 或 `>= 8 MiB`）时启用延迟装载（小库如 `libc.so.6`、`ld.so` 直接全量装载，避免频繁缺页）。
   - 装载时：
     - `mmap(seg_start, seg_size, PROT_NONE, MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)` 占位（0.014 ms，0 KB RAM）；
     - 同时用只读 `mmap(NULL, file_view_len, PROT_READ, MAP_PRIVATE, fd, file_off_aligned)` 保留源文件视图（只读，不触发 XPM；也可保留 `dup` 后的内部高号 fd 供 `pread`，但保留只读 `mmap` 访问更省一次 syscall 且可直接 `memcpy`）；
     - 预先在段头/段尾附近保留跳板岛地址（供后续 `BL` 使用）。
   - 首次执行落入未装载的 **Chunk（建议 128 KiB 或 256 KiB 对齐，可配）** 触发 `SIGSEGV`：
     1. `svbox` 的 `SIGSEGV` handler 检查 `si_addr`（或故障 PC `uc_mcontext.pc`）是否命中延迟装载段表；
     2. 定位该 chunk，走原子状态机加载：
        - `mprotect(chunk_addr, chunk_len, PROT_READ | PROT_WRITE)`；
        - 从只读文件视图 `memcpy` 该 chunk 字节（跨 `p_filesz` 尾部零填充）；
        - **只在该 chunk 内** 扫 `svc #0`（若命中 `svc_cache` 的 per-chunk 偏移列表，连扫描都省掉；未命中用 **AArch64 NEON SIMD** 16 字节并行扫 `0xD4000001`）；
        - 对命中的每条 `svc #0`：
          - 距段头或段尾跳板岛 ≤ 128 MiB → 写入 `BL <stub>`；
          - 距两端均 > 128 MiB → 写入 `BRK #SVBOX_BRK_IMM` 并登记到该段的 `brk_sites` 有序表/哈希表；
        - `mprotect(chunk_addr, chunk_len, PROT_READ | PROT_EXEC)` + `__builtin___clear_cache`（AArch64 `DC CVAU` + `DSB ISH` + `IC IVAU` + `DSB ISH` + `ISB`）；
        - 将 chunk 状态原子置为 `READY`，直接从 `SIGSEGV` 返回，CPU 重执行原指令！

### 2.2 关键工程边界与不变量（必须严格保证）

1. **与 Guest 自身 `SIGSEGV` / `SIGTRAP` 处理器共存**（极其关键）：
   - V8/Electron（Wasm trap handler、油漆/保护页）、JVM、Rust/Go 都会通过 `rt_sigaction` 注册自己的 `SIGSEGV` / `SIGTRAP` 处理器。
   - **规则**：
     - `svbox` 必须拦截 `rt_sigaction(SIGSEGV / SIGTRAP)`（参照现有 `SIGSYS` 拦截逻辑），将 guest 注册的 handler 记入虚拟表，宿主内核实际安装的始终是 `svbox` 自己的 trampoline handler（带 `SA_SIGINFO | SA_ONSTACK | SA_NODEFER`）；
     - 收到 `SIGSEGV` 时：`svbox` 优先检查 `si_addr` 是否落在某个 `lazy_exec_seg` 的 `UNLOADED/LOADING` chunk 中 → **命中则装页并静默返回，guest 完全无感知**；**未命中则按 guest 的 `sigaction` 原样转发**（注意如果 guest 未装 handler，则恢复 `SIG_DFL` 重新触发以保留正常 crash dump）。
     - 收到 `SIGTRAP` 时：`svbox` 优先检查 `*(uint32_t *)pc == BRK_MAGIC_INSN` **且** `pc` 在 `brk_sites` 登记表中 → **命中则按 `ucontext` 寄存器调用 `syscall_dispatcher`，将返回值写回 `x0`，`pc += 4` 返回**；**未命中（如调试断点、Rust `__builtin_trap`、`BRK #1`）则原样转发给 guest**！
     - 同时注意 `rt_sigprocmask`：禁止 guest 把 `SIGSEGV`/`SIGTRAP` 屏蔽掉（与现有防止屏蔽 `SIGSYS` 一致）。
   - **备用信号栈（`SA_ONSTACK`）**：每线程维护独立信号栈或切到 payload 私有栈，避免 guest 栈溢出或栈接近页边界时 `SIGSEGV` 双重崩溃。

2. **多线程并发缺页同一 Chunk 的竞态安全**：
   - 场景：线程 A 和线程 B 同时跳入同一个 `UNLOADED` chunk。
   - 状态机：每个 chunk 一个 `atomic_uint8_t state`：
     - `0 = UNLOADED`
     - `1 = LOADING`
     - `2 = READY`
   - 线程 A `CAS(UNLOADED → LOADING)` 成功：执行 `mprotect(RW) → memcpy → patch → mprotect(RX) → icache_flush → atomic_store_release(READY)`；
   - 线程 B `CAS` 失败看到 `LOADING`：短暂 `yield` / 自旋等待 `atomic_load_acquire(state) == READY`（因为 64–256 KB 装载仅 ~88–250 µs），看到 `READY` 后直接返回信号处理器重试指令！
   - **绝对禁止**任何线程对已经 `READY` 的 chunk 再改回 `RW`（因此并发执行完全无锁、无崩页风险）。

3. **数据读落在可执行段内（字面量池 / `.rodata` 混排 / 异常表）**：
   - AArch64 某些 ELF 的 `.text` 和只读常量池在同一个 `PF_R | PF_X` 段里；如果 guest 用普通 `LDR` 读取该段的未装载 chunk，同样触发 `SIGSEGV`（`si_addr` 落在段内），走同一套缺页装页路径（变 `RX`，可读可执行），天然兼容！
   - 若 guest 显式调用 `munmap` 卸载整个或部分 `lazy_exec_seg`（如 `dlclose`）：在 `munmap` 慢路径清理对应段的 `lazy_exec_seg` 描述符、释放只读文件视图、清理对应区间的 `brk_sites`；同理，若 guest 对某 chunk 调用 `mprotect(RW)` 修改代码，需先确保目标 chunk 已装载（materialized）再放行。

4. **动态 `dlopen` 与 `userspace_exec` 一致性**：
   - 不仅主程序走 `elf_load.c`，`dlopen`（guest 自己调 `mmap(PROT_EXEC, fd)`）和 `userspace_exec`（`vfs_exec.c`）装载大 `.so` / 子进程 ELF 时，共用同一套 `lazy_exec` 引擎，彻底消灭双套实现漂移。

5. **平台分层**：
   - 标准 Linux 宿主（支持 file-backed `PROT_EXEC`）：可选直接文件 `MAP_PRIVATE | PROT_EXEC`，仅对含 `svc` 的极少数 4 KiB 页 COW/替换匿名页；
   - HarmonyOS / XPM 宿主（仅允许匿名 `PROT_EXEC`）：自动走 `PROT_NONE + SIGSEGV` 匿名按需缺页装载。

---

## 3. 模块 2：内存系统调用热点快路径（`entry.S` + NEON JIT 扫描）

### 3.1 问题定位（对照源码）
当前 `src/payload/arch/aarch64/slow_syscalls.inc` 把以下 5 个高频内存 syscall **无条件**送入 `slow_path`：
- `__NR_mmap`、`__NR_mprotect`、`__NR_munmap`、`__NR_madvise`、`__NR_mremap`

每次进入 `slow_path` 都要保存全部通用寄存器、切 payload 栈、跑 `integrity_check`、`dispatch.c` 检查 `hybrid_arena`/`vma_track`/`hybrid_exec`/`file_priv_vma`/`offline_svc` 等多张表。而在 Chrome/Electron（PartitionAlloc + V8）、Rust（jemalloc/mimalloc）、glibc 下，**95%+ 的内存 syscall 是纯粹的非执行数据页操作**。

### 3.2 `entry.S` 汇编级快路径设计（零栈切换、零锁）
前提：在 `g_payload_config` 低偏移处维护一个只读/极少变更的全局快路径掩码 `mem_fastpath_flags`（例如 bit0 = `has_hybrid_arena`、bit1 = `has_offline_svc`、bit2 = `has_isolate_fd_rt`）以及 `payload_range [lo, hi)` 和 `tracked_vma_bounds [min_addr, max_addr)`（原子更新）。

1. **`__NR_mmap` 汇编快路径**：
   满足以下全部条件时，**直接在 `entry.S` 执行 `svc #0` 返回**：
   - `mem_fastpath_flags == 0`（非 hybrid_arena / 非 offline_svc / 非 isolate）；
   - `(x2 & PROT_EXEC) == 0`（非可执行页）；
   - `(x3 & MAP_ANONYMOUS) != 0` 且 `(x3 & (MAP_FIXED | MAP_FIXED_NOREPLACE | MAP_EXECUTABLE)) == 0`；
   - `x1 < (1UL << 28)`（`< 256 MiB`，无需触发鸿蒙 39-bit 大区 `0x0800000000` hint）。
2. **`__NR_mprotect` 汇编快路径**：
   满足以下全部条件时，直接 `svc #0` 返回：
   - `(x2 & PROT_EXEC) == 0`（非转可执行）；
   - `x0..x0+x1` 不与 `payload_range` 重叠，且不与 `lazy_exec_bounds` 重叠（若存在延迟代码段，防止 guest 在未装载的 `PROT_NONE` 代码 chunk 上直接改权限）；
   - `offline_svc` 未激活。
3. **`__NR_madvise` 汇编快路径**：
   - 若 `advice` 不属于破坏性回收（`4/8/9/24`），**或者** `x0..x0+x1` 不与当前线程活跃 `sp` 附近的保护窗口重叠，且不碰 `payload_range` → 直接 `svc #0` 返回。
4. **`__NR_munmap` 汇编快路径**：
   - 若 `x0..x0+x1` 不与 `payload_range` 重叠，且落在 `tracked_vma_bounds`（所有已跟踪 exec / lazy_exec / file_priv_vma / hybrid_arena 区间的包络）之外 → 直接 `svc #0` 返回，跳过 4 张表的加锁与遍历。
5. **高频 JIT `mprotect(RW → RX)` 优化（V8 / Wasm）**：
   - 在 `hook` / `island` 的扫描路径引入 **AArch64 NEON SIMD**（`vld1q_u32` + `vceqq_u32(v, 0xD4000001)` + `vmaxvq_u32`，16 字节/拍，20–40 GB/s）；
   - 对已知多次切换 W^X 的匿名 JIT 区域记录页级写脏标记（如果连续 `RX → RW → RX` 期间页内容哈希或范围未变更/无 `svc`，快速跳过冗余重扫与重复跳板分配）。

---

## 4. 模块 3：高频子进程优化（共享只读 `vfs_cache` + `clone` 快路径 + Zygote 决策）

### 4.1 跨进程共享只读 `--lower` `vfs_cache`（消灭 `ld.so` 搜索风暴）
- **痛点**：动态链接程序（`sh`/`git`/`rg`/`node`/`clang`/`chatgpt` 子进程）启动时，`ld.so` 会对 30–100 个 `.so` 按搜索路径逐层 `openat`（大量 `ENOENT`）。在 3 层 `--lower` + HMDFS 上，每次 `execve` 都会丢弃单进程 `vfs_cache` 并重新对 HMDFS 发起数百次 `stat`/`openat`。
- **方案**：
  - `--lower` 层在容器生命周期内是**只读不可变**的；
  - 由根 `svbox`（或首个进程）在匿名 `memfd` / 共享内存里构建一份**跨进程共享的只读层 dentry 缓存**（开源轻量开放定址哈希表 + 无锁读/顺序锁写，或启动时按需填充）：
    - 正缓存：`guest_path_hash → { layer_idx, host_rel_path, is_symlink, stat_cache }`；
    - 负缓存：`guest_path_hash → NOT_IN_ANY_LOWER`（快速跳过全部 `--lower` 层的 `stat` 探测，只查上层可写层/挂载点！）；
  - 通过 `SVBOX_VFS_CACHE_FD`（不设 `FD_CLOEXEC`，由内部保留高号 fd 继承，对 guest 隐藏）在 `fork` 和 `userspace_exec` 间无缝继承。
- **预期收益**：高频派生短命子进程（编译、Agent 调工具、Electron 多进程）的启动路径解析在 HMDFS 上提速 **2–5 倍**。

### 4.2 保住 `clone` 快路径 + 挂载表 Copy-on-Write
- 与 [NAMESPACE_PARALLEL_ISOLATION.md](./NAMESPACE_PARALLEL_ISOLATION.md) 协同：
  - `entry.S` 对 `clone` 的快路径必须保留：**仅当 `flags & CLONE_NEW*` 非零**（或处于 `--isolate` FD-runtime 模式）时才进 `slow_path`；普通线程创建（`CLONE_THREAD`）与普通 `fork`/`vfork` 维持零开销 `fast_passthrough`。
  - 并行隔离域的挂载表采用 **引用计数 + COW（Copy-on-Write）**：普通 `fork` 0 拷贝，仅在 `unshare(CLONE_NEWNS)` 后首次修改挂载（`mount`/`umount2`/`pivot_root`）时才复制一份私有挂载表。

### 4.3 架构决策记录（ADR）：是否需要创建通用的 `svbox` Zygote？

**结论：现阶段（Layer 1 通用容器层）不需要、也不建议做透明劫持 `execve()` 的通用 Zygote。**

**核心原因**：
1. **`fork()` 的 COW 红利只在“不 `execve`”时成立**：
   - `fork()` 天然让子进程零拷贝共享父进程已缺页加载并打完补丁的匿名 `RX` 代码页；
   - **但只要子进程调用 `execve(new_elf)`，新映像就会替换整个地址空间**，无法保留旧进程的匿名 `RX` 页。
   - **Chrome / Electron 自身已经内置了 Linux Zygote**（`--type=zygote`）来派生 Renderer/Utility 进程，它们在 `svbox` 下已经**自动、零改动**享受匿名 `RX` 页的内核 COW 零拷贝共享。
2. **在 Layer 1 强行劫持任意 `execve()` 转发到外部 Zygote 会破坏大量 POSIX 语义**：
   - `PID`/`PPID` 变更导致父进程 `waitpid(child_pid)` 失效，必须引入代理进程、退出码转发、信号转发、进程组/会话（job control）代理；
   - 所有未设 `FD_CLOEXEC` 的管道/socket/文件描述符必须经 `SCM_RIGHTS` 跨进程传输，且 `vfork()` 冻结语义、`cwd`/`umask`/信号掩码/rlimit 都要完整同步，维护复杂度极高、边界 bug 极多。
3. **收益已被「按需缺页 + 共享 `vfs_cache` + 共享 `svc_cache`」吃掉 90%+**：
   - 做完模块 1 + 模块 3.1 后，原版 100% POSIX 精确的 `userspace_exec`：
     - 中小工具（`sh`/`git`/`rg`/`sed`）：预计 **~3–8 ms**；
     - 288 MB 超大二进制（`codex --version`）：从 284 ms 降至 **~15–25 ms**；
     - 浏览器多进程：继续走 Chromium 原生 Zygote（**0 ms ELF 拷贝 + COW 共享**）。
4. **唯一将来适合引入 Zygote 的场景（放在 Layer 3，而非 Layer 1）**：
   - 仅当未来在 Layer 3 做“多应用共享容器桌面（如 Flatpak / Ubuntu 桌面环境）”时，由上层桌面启动器**显式**维护一个预加载 `ld.so + libc.so + 公共 GUI 库` 的 **App Launcher Zygote**（类似 Android Zygote，仅用于启动独立顶层应用，不介入普通父子进程 `execve` / `waitpid` / 管道语义）。

---

## 5. 模块 4：用户态 Namespace ABI → 并行 `svbox` 隔离域（分期对接）

详细协议与 6 种 namespace 映射见 [NAMESPACE_PARALLEL_ISOLATION.md](./NAMESPACE_PARALLEL_ISOLATION.md)，这里明确与上述性能模块的衔接与分期：

- **Phase 4A（MVP，覆盖 ~80% 刚需）**：
  - `CLONE_NEWUSER` + `CLONE_NEWNS` + `CLONE_NEWUTS` + `CLONE_NEWIPC`；
  - `clone`/`clone3`/`unshare` 剥离 `CLONE_NEW*` 位后再调宿主内核，触发单层并行域切换（COW 挂载表 + 独立 `uid_map`/`gid_map` + 独立 `ipc_domain_id`/abstract socket 前缀 + 独立 `hostname`）；
  - 完善 `mount(MS_BIND)` / `pivot_root` / `umount2(MNT_DETACH)` / `chroot` 语义（保持 `svbox` 内部宿主通道与共享 `vfs_cache`/`svc_cache` fd 不受 guest 换根影响）。
  - 验收目标：原版 Linux `bwrap` 核心隔离流程、Agent/CLI 沙箱、Flatpak 基础挂载隔离直接跑通。
- **Phase 4B（完整兼容）**：
  - `CLONE_NEWPID`（非对称轻量设计：父域无翻译，子域根 `vpid=1` + 域内 `proctab` 双向映射 + `/proc` 作用域过滤 + `SCM_CREDENTIALS`/`SO_PEERCRED` 凭据 PID 翻译）；
  - `CLONE_NEWNET`（域内禁网/仅 `AF_UNIX`/loopback，可选叠加内核 BPF 拒绝 `AF_INET`/`AF_INET6`）；
  - 客体自装 `seccomp-BPF` 与 `svbox` 协同（支撑 Chrome 去掉 `--no-sandbox` 警告与完整 Flatpak 沙箱）。

---

## 6. 推荐实施排期与验收指标

| 阶段 | 内容 | 核心验收指标 |
|---|---|---|
| **Stage 0** | `svc` 热点 Profiler（环境变量开关） | 输出 `chatgpt` / `codex` / `chrome` Top-20 拦截 syscall 次数与总耗时基线 |
| **Stage 1** | `entry.S` 内存 syscall 快路径 + NEON `svc` 扫描 | 非 `PROT_EXEC` 匿名 `mmap`/`mprotect`/`madvise`/未跟踪 `munmap` 慢路径命中下降 >90%；V8/Chrome 回归全绿 |
| **Stage 2** | 统一延迟装载（`PROT_NONE + SIGSEGV`）+ `BL`/`BRK` 混合拦截 | ① `codex --version` 从 ~284 ms 降至 <40 ms；② 去掉 `--seccomp-backstop` 与 `--no-inline-patch-prefix` 后 `codex`/`chatgpt`/`chrome` 全程可运行；③ guest 自注册 `SIGSEGV`/`SIGTRAP` 回归用例全通过；④ 多线程并发缺页压测 0 崩溃 |
| **Stage 3** | 只读 `--lower` `vfs_cache` 跨进程/跨 `userspace_exec` 共享 | 连续 100 次 `fork+execve` 动态链接二进制在 HMDFS 上耗时降低 ≥50% |
| **Stage 4A/4B** | 用户态 Namespace ABI → 并行 `svbox` 隔离域 | ① 原版 `bwrap` 隔离用例全绿；② 普通 `clone`/`fork` 零回归；③ Chrome / Flatpak 沙箱验证通过 |
