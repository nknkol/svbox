# 架构说明

当前版本的总览（2026-12-18，`svbox` 单二进制，payload ABI 34，纯 MIT 许可）。各子系统的设计与验收在专门文档里：隔离模式
[ISOLATION.md](ISOLATION.md)、Docker/OCI [OCI.md](OCI.md)、性能与零 Seccomp 拦截演进方案 [PERF_AND_INTERCEPT_ROADMAP.md](PERF_AND_INTERCEPT_ROADMAP.md)、并行隔离命名空间设计 [NAMESPACE_PARALLEL_ISOLATION.md](NAMESPACE_PARALLEL_ISOLATION.md)、agent 启动器 `tools/agent/README.md`，
历史进度归档见 [archive/STATUS.md](archive/STATUS.md)。

## 设计核心：不依赖特权内核能力

`svbox` 的核心原则是**最小宿主内核假设**——不依赖 root、Linux Namespace、FUSE、Loop 设备、OverlayFS、Kernel Binder 或 Kernel DRM，从而让同一套底座在 **Linux、HarmonyOS、Android** 三端一致运行：
- **默认 / `--guard` / `--trap-sigsys` 模式**：纯靠用户态 `svc` 改写与桩岛拦截，甚至不调用宿主 `seccomp`。
- **强模式（`--seccomp-backstop` / `--isolate`）**：唯一强依赖的进阶内核特性是非特权 cBPF `seccomp(SECCOMP_SET_MODE_FILTER)`。
- **宿主差异收口**：所有宿主特异补偿（HarmonyOS `PR_HM_JIT` / TBID0 / `hmdfs st_dev==0`、Android/SELinux 沙箱拦截与 `memfd` `fstat` 兜底等）集中到 `src/payload/logic/platform.c` 的能力位探测层（`platform_caps()`）。

## 进程模型

```
build/svbox [选项] -- 程序 参数
  ├─ 装载 payload（内嵌，strip 后约 400 KiB，固定地址 0x3f80000000；带符号版保存在 build/payload.debug）
  ├─ 装载程序与解释器：可执行段复制为匿名页，svc 改写为跳到桩岛，再设为可执行
  ├─ 把配置（guard、root、bind、下层、身份、策略、挂载表、网络、vdev、guest auxv、保护区）写入 payload
  ├─ --isolate：先 fork 出 broker（不受过滤），再打开自身为 FD 898，装 guest 过滤器
  └─ 重建初始栈，跳到程序入口
guest 的每次 exec → payload 通过 memfd 二进制 handoff（--__handoff-fd）重新执行同一个 svbox
                    （--userspace-exec 下直接原地用户态重装载，经 FD 903 proctab 维护进程表；
                      --isolate 下只能是 execveat(898, 常量页空串, AT_EMPTY_PATH)）

          ┌──────────── guest 进程（同一地址空间）────────────┐
          │ 程序 ──svc──▶ 桩 ──▶ payload（VFS 语义、视图）    │
          │                        │ 直接系统调用（默认/guard）│
          │                        │ 按路径与改元数据的调用      │
          │                        ▼ （--isolate：过滤器强制）   │
          └────────────── 私有 SOCK_SEQPACKET 通道 ─────────────┘
                                   │
                         broker 进程（不受过滤）：按 root/bind/下层的
                         deny/ro/rw 打开、检查、执行，回传结果或 FD
```

三种运行强度（同一 `build/svbox` 二进制运行时切换）：
- **默认快路径（`--guard none`）**：VFS 语义视图（root、bind、身份、挂载表、写时复制、网络、vdev），`entry.S` 跳过 FD 追踪表，零追踪开销，不是安全边界。
- **进程内策略（`--guard track|observe|paths|files|access` 或 `--sandbox`）**：payload 内启用 FD 溯源与按挂载的 `deny`/`ro`/`rw` 检查，对合作程序有效，与 guest 同地址空间，不是对抗边界。
- **`--isolate`**：guest 过滤器拒绝所有按路径访问文件与改元数据的调用，payload 只能请 broker 代办；
  执行可信链保证每个受过滤进程都在运行 loader 映像。剩余风险见 ISOLATION.md。agent 启动器默认用它。

loader 是静态、非 PIE 的二进制，固定在 `0x3f00000000`；guest 进程里没有宿主动态链接器。
loader 与 payload 地址固定，seccomp 兜底与 guest 过滤器才能按地址比较（常量页、自身系统调用）。

宿主侧工具：`tools/oci/`（Docker 兼容命令、compose、build、Engine API）、`tools/agent/`（默认 `--isolate` 的 agent 启动器）、`tools/net/`（通用用户态虚拟网络与 TUN 守护进程 `build/svbox-net`）。

## 一次系统调用的路径

```
guest svc → 桩（stub.c 模板，按 w8 判断 rt_sigreturn/clone；帧在 SP 下方 64 字节之外）
  → entry.S（w8 规范化，读取 g_payload_config.guard[offset 0]；guard=0 时跳过 fd_runtime_syscalls.inc 快路径透传；
             慢路径在 guest 栈上只存通用寄存器，重入检查与认领 payload 栈后切过去，SIMD 与之后的 C 帧都在 payload 栈上）
  → syscall_disp.c: syscall_dispatcher
       1. integrity_check           自身完整性：保护区封印、兜底下的 W^X 与 SIGSYS
       2. pre_dispatch_device_hooks 用户态设备/网络/loop 代理（vdev、net_stack、loop ioctl）
       3. guard != none:            fd_runtime_dispatch（FD 来源记录与访问策略）
       4. dispatch_syscall          VFS 语义（vfs_bridge/vfs_exec/vfs_auxv）、fake_ids、
                                    async_io、bpf_emu、可执行内存补钩、hybrid_exec、透传
       5. 结果加工                  getdents64 合并/过滤、platform stat 修正、属主/uname/socket 名
```

guest 程序对 SP 附近与寄存器的前提照 Linux 保留（Go 运行时全部依赖它们，`test/vfs/test_go_abi.py`）：
- 桩不写 SP 下方 64 字节（`STUB_RED_ZONE`）；clone 子进程的新栈下方同样保留 64 字节（`CLONE_CHILD_KEEP`）：Go 的
  runtime.clone 把 m、g、fn 与魔数放在那里，子进程先 gettid 再读。
- guest 栈只放桩帧与通用寄存器（vfork 子进程最深 1 KiB，`small_stack.py` 上限 1280 字节）：goroutine 在系统调用处
  SP 下方只有几百字节，再往下是别的 goroutine 的栈。payload 栈每个 64 KiB，按线程认领、首次用时映射。
- 每个停在调用里的线程占一个重入槽、一个 payload 栈，`--isolate` 下还有一个 broker 通道（线程退出前一直保留）。
  三者都是 1024 个，扫描只到曾同时用到的最多个数（`test/vfs/test_many_blocked.py`：300 个线程同时阻塞）。
- payload 编译时 `-ffixed-x28`：线程在 payload 里时到达的信号，guest 处理器看到的 x28 仍是 guest 的（Go 的 g）。

## 目录与模块

| 模块 | 内容 |
| --- | --- |
| `src/path/` | 纯 MIT Clean-room 路径核心（`path_helpers.c`、`binding_core.c`、`canon_core.c`、`resolve_core.c`） |
| `src/loader/main.c` | 编排：选项 → payload → 程序/解释器 → 配置 → 启动栈 → 跳转 |
| `src/loader/options.c` | 命令行解析、`--help`/`--version` 与内部二进制 handoff 读取（`--__handoff-fd`） |
| `src/loader/elf_load.c` | ELF 整体校验、装载与补钩、payload 装载与重定位 |
| `src/loader/paths.c` | 宿主路径规范化、大小写别名标记、PT_INTERP 解析 |
| `src/loader/hook.c` | 桩岛的 loader 端实现（共用 `stub_island.h`） |
| `src/loader/backstop.c`、`signals.c` | seccomp 兜底；信号工具与崩溃转储 |
| `src/loader/broker.c` | `--isolate` 的 broker：树表（root/bind/下层/glue/scratch）与访问检查、按 FD 授权、执行可信链的文件保护 |
| `src/loader/guest_filter.c`、`devices.c` | guest 过滤器（经典 BPF 生成）；常量页（空串与设备路径） |
| `src/loader/lazy_layer.c` | 层镜像（EROFS）按需展开，loader 侧（broker 代办 `BROKER_LAZY_MOUNT`） |
| `src/payload/include/elf_abi.h` | loader、payload、测试共用的固定数字（ABI 版本、固定地址、私有 prctl） |
| `src/payload/include/integrity.h` | 自身完整性规则（loader 与 payload 共用 W^X 判定） |
| `src/payload/include/payload_util.h` | payload 内部共享无 libc 微工具与 UAPI 常量宏 |
| `src/payload/logic/platform.c` | 宿主平台能力位探测（Linux/HarmonyOS/Android）、`PR_HM_JIT`、memfd/hmdfs stat 补偿、uevent 回退 |
| `src/payload/logic/dispatch.c` | 通用系统调用分发、可执行内存补钩与离线 SVC 快路径、嵌套 seccomp 包装 |
| `src/payload/logic/vfs_bridge.c`、`vfs_walk.c`、`vfs_ops.c`、`vfs_cache.c` | VFS 路径翻译、dentry/路径缓存、系统调用实现与 Bridge 生命周期（统一 `vfs_*` 命名） |
| `src/payload/logic/vfs_mounts.c`、`vfs_glue.c` | R4 挂载表（mount/umount2）、tmpfs、R6 overlay 与 loop 设备、`/proc/filesystems`、合成胶水目录 |
| `src/payload/logic/vfs_procfs.c`、`proctab.c`、`vfd_table.c`、`proc_maps.c` | `/proc` 伪造、userspace-exec 共享进程表（FD 903）、虚拟 FD 路径追踪表、`/proc/<pid>/(s)maps` 重写 |
| `src/payload/logic/vfs_exec.c`、`vfs_auxv.c` | 二进制 handoff / userspace-exec 链、binfmt 多架构分发、auxv |
| `src/payload/logic/vdev_core.c`、`vdev_binder.c`、`vdev_compat32.c` | 通用用户态字符设备/TUN 代理框架（`--vdev`）及可选 Binder / Compat32 子驱动 |
| `src/payload/logic/net_view.c`、`net_stack.c` | 容器回环地址池 NAT（`--net-addr`）与用户态虚拟网络/TUN 栈（`--net-sock`） |
| `src/payload/logic/ro_file_map.c`、`hybrid_exec.c` | 只读文件覆盖/切片映射（`--ro-file-map`）与外部桥接/低 VA Arena 混合执行（`--ro-exec-policy hybrid`） |
| `src/payload/logic/bpf_emu.c`、`async_io.c` | 用户态 `bpf(2)` map 模拟与异步 I/O 兼容 |
| `src/payload/logic/fd_*.c`、`fs_policy.c`、`vm_write_guard.c` | FD 运行时与文件系统访问策略（按 `cfg->guard` 运行时启用） |
| `src/payload/logic/broker_client.c` | `--isolate` 下按路径的调用改由 broker 执行（协议 `broker_proto.h`） |
| `src/payload/logic/container_state.c` | 共享挂载表（FD 901）、属主库（FD 902）、loop 设备槽 |
| `src/payload/logic/union_view.c`、`lazy_layer.c` | 写时复制的合并视图；EROFS 层镜像缓存的按需展开与填充 |
| `tools/oci/`、`tools/agent/`、`tools/net/` | 宿主侧 OCI 工具、Agent 启动器、用户态网络守护进程 |

## 功能与 `--isolate` 兼容矩阵

| 子系统 / 选项 | 默认 / `--guard` | `--isolate`（broker 强制） | 说明 |
| --- | :---: | :---: | --- |
| `--root` / `-v` / `--lower` / EROFS 懒展开 | 支持 | 支持 | broker 树表与 payload 共享验收用例 |
| `--owner-db` / `--emulate-mounts` / `--glue-dir` | 支持 | 支持 | broker 同步保护保留 FD 898–903 |
| `--allow-device` / `--pass-fd` / `--seccomp-backstop` | 支持 | 支持 | 面向隔离模式的设备/FD 白名单与补钩兜底 |
| `--userspace-exec` / `--proctab` | 支持 | 部分 | `broker_client.c` 保护 `proctab_fd`，但隔离执行链仍依赖 `execveat(898)` |
| `--vdev` / `--net-sock` / `--abstract-ns` | 支持 | 未接入 | 目前面向 `svboxa`/`svboxL` 非隔离容器场景 |
| `--binfmt` / `--ro-file-map` / `--hybrid-*` | 支持 | 未接入 | 目前面向跨架构与 0-WCM 混合执行场景 |

## 约定

- **单构建与产物分离**：`make build`（`tools/build.py`）将所有中间 `.o`/`.d` 输出到 `build/obj/`，最终产出 `build/svbox`、`build/svbox-exec`、`build/svbox-net` 以及 `build/payload.bin`（strip 版）与 `build/payload.debug`（保留 DWARF 调试符号），源码树 `src/` 保持干净。
  `payload_config_t` 的 `guard` 字段位于偏移 0 供 `entry.S` 零开销快路径判定；改动 `payload_config_t`
  或桩约定时必须递增 `PAYLOAD_ABI_VERSION`。
- **系统调用号**：一律用内核的 `__NR_*`，判断时按 32 位（内核以 int 解释 w8）。
- **错误**：payload 函数返回 `-errno`；loader 内部函数返回 0/-1，致命错误统一 `z_errx`
  （失败即退出，绝不留下未改写的系统调用指令）。
- **日志**：loader 用 `z_printf`，仅在 `--log-level` 非零时输出，默认对 guest 完全静默；payload 不打印。
- **常量**：私有 prctl、固定地址、陷阱标记只定义在 `elf_abi.h`（Python 侧经 `tools/elf_abi.py` 读取）；
  通用 UAPI 宏与微工具集中在 `payload_util.h`，不写裸数字。
- **注释**：代码注释用英文，文档用中文/双语。
- **测试**：用 `test/lib.py`（`lib.loader()`、`lib.build_probe()`、`lib.guest()`）；
  修复必须附带在修复前构建上会失败的用例。

## 同一语义的多套实现

运行环境不同，以下几处各有两套实现，不能简单合并；改动其中一处必须同时改另一处，并由共享的验收用例
覆盖：

| 语义 | 实现 | 共享的验收 |
| --- | --- | --- |
| 写时复制合并视图（whiteout、opaque、复制上来） | payload `union_view.c`；宿主 `tools/oci/union.py`、`guestfs.py` | `test/oci/run.py` 的 `--cow` 与层镜像用例（同一容器内外对照） |
| 层镜像（erofs）读取与按需展开 | loader/payload `lazy_layer.c`；宿主 `tools/oci/erofs.py` | `test/oci/erofs_check.py`、`test/vfs/test_loop.py`、`test_union.py` |
| 路径到权限的解析 | payload `vfs_bridge.c` + `fs_policy.c`；broker `broker.c` 树表 | 进程内 guard 与 `--isolate` 跑同一组用例（`test/fs_policy/agent_launch.py` 比较两种后端输出一致） |
