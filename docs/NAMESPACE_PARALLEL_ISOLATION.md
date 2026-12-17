# Linux Namespace ABI → 并行 svbox 隔离域设计备忘

> 状态：设计记录（待排期实施）  
> 背景：在 HarmonyOS PC（HongMeng Kernel 1.13.0）及无特权 Linux 沙箱环境中，宿主 seccomp 会直接以 `SIGSYS` 拒绝内核级 `unshare` / `setns` / `clone(CLONE_NEW*)`，导致大量依赖 `bubblewrap (bwrap)` 或 Linux namespace 的应用（Flatpak、WebKitGTK、GTK4 `glycin`、各类 CLI/Agent 沙箱、Chrome/Electron `NamespaceSandbox` 等）无法直接运行。

---

## 1. 核心架构思想

**对外提供标准 Linux Namespace Syscall ABI，对内落地为单层、并行的 `svbox` 隔离域（Parallel svbox Domain）。**

```
Guest App (原版 bwrap / Flatpak / WebKitGTK / unshare / Chrome Sandbox)
        │  clone(CLONE_NEW*) / unshare(CLONE_NEW*) / mount / pivot_root / uid_map / seccomp
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│  svbox Syscall Frontend (dispatch.c)                                 │
│  • 剥离 CLONE_NEW* 位后再调宿主 clone()，避免鸿蒙内核 SIGSYS          │
│  • 触发单层并行隔离域切换（分配新 domain_id，绝不叠加双层 SIGSYS）     │
└──────────────────────────────────────────────────────────────────────┘
        │
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│  Parallel svbox Domain (每域独立、单调收紧、零热路径翻译)              │
│  • 独立私有挂载表 (CLONE_NEWNS)                                       │
│  • 独立虚拟 uid/gid 映射与域内 capability (CLONE_NEWUSER)             │
│  • 独立网络策略 / 叠加真内核 seccomp-BPF 禁网 (CLONE_NEWNET)          │
│  • 独立 ipc_domain_id：/dev/shm + abstract AF_UNIX (CLONE_NEWIPC)     │
│  • 独立 hostname (CLONE_NEWUTS)                                       │
│  • 非对称轻量域 PID 视图 + /proc 作用域过滤 (CLONE_NEWPID)            │
└──────────────────────────────────────────────────────────────────────┘
```

### 为什么不走传统“全局用户态模拟 namespace”
- 传统全局模拟需要在运行期持续维护跨进程全局虚实映射与锁，导致高开销与复杂边界。
- **并行 `svbox` 隔离域**把状态构建前置到 `clone`/`unshare`/`mount`/`pivot_root` 初始化阶段；进入业务执行后，`read`/`write`/`mmap`/`futex`/IPC/Wayland/GPU 等热路径**零翻译、零额外锁、仍保持单层拦截**。
- **安全边界单调收紧**：子并行域的可见路径、网络、IPC、进程可见性只能是父域的子集，不允许借 `CLONE_NEWUSER` 逃逸父 `svbox` 边界或鸿蒙 HAP 沙箱。

---

## 2. 六种 Linux Namespace 的映射设计

| Namespace | 截获的 Linux ABI | 并行 `svbox` 域实现 | 已有地基（`svbox/src/`） | 热路径开销 |
|---|---|---|---|---|
| **`CLONE_NEWNS`** | `clone`/`unshare` + `mount`/`umount2`/`pivot_root`/`chroot` | 复制父挂载表为子域私有挂载表，后续绑定/临时挂载/换根仅影响本域 | `dispatch.c`、`container_state.c`（`mounts_unshare()` 已实现） | **0%** |
| **`CLONE_NEWUSER`** | `clone`/`unshare` + `/proc/self/{uid_map,gid_map,setgroups}` + `capget`/`capset` | 每域维护微型 `uid_map`/`gid_map`（常见 ≤ 5 条）及域内虚拟 `CAP_SYS_ADMIN`（仅授权本域内 `mount`/`chroot`/`pivot_root`） | `owner.db` / 凭据处理路径 | **~0%** |
| **`CLONE_NEWNET`** | `clone`/`unshare` | 置 `net_isolated = 1`（默认仅允许 `AF_UNIX` 与按需 loopback），并可选在 `execve` 前叠加**真内核 `seccomp-BPF`** 拒绝 `socket(AF_INET / AF_INET6)` | `guest_filter.c`、`net_view.h` | **0%**（内核强制） |
| **`CLONE_NEWIPC`** | `clone`/`unshare` | 分配新 `ipc_domain_id`，绑定私有 `/dev/shm` 子目录 + abstract AF_UNIX 命名空间前缀隔离 | `vfs_ops.c`（abstract socket 前缀机制已存在） | **0%** |
| **`CLONE_NEWUTS`** | `clone`/`unshare` + `sethostname`/`setdomainname` + `uname` | 每域私有 `hostname`/`domainname` 缓冲 | `dispatch.c`（`uname` 拦截已存在） | **0%** |
| **`CLONE_NEWPID`** | `clone(CLONE_NEWPID)` + `getpid`/`getppid`/`wait*`/`kill`/`tgkill` + `/proc` | **非对称轻量设计**：父域完全不翻译（`clone` 返回宿主真 PID，`waitpid`/`kill` 直传真 PID）；子域内域根进程映射为 `vpid = 1`，通过域内微型 `vpid <-> real_pid` 表与 `proctab` `domain_id` 隔离 `/proc` 和信号 | `vfs_procfs.c`、`proctab`（需解除 `fd_registry.h` 当前“不支持 PID NS”限制） | **~0%**（`getpid` 读内存更快） |

---

## 3. 关键工程边界与避坑点

1. **`pivot_root` + `umount2("/", MNT_DETACH)` 与 `chroot` 语义**
   - `bwrap` 的标准启动流：`unshare(NEWUSER|NEWNS)` → 写 `uid_map`/`gid_map` → `mount(MS_BIND)` 拼出新根 → `pivot_root` → `umount2(oldroot, MNT_DETACH)`。
   - 切换并行域根路径时，必须保留 `svbox` 自身运行所依赖的宿主底座（动态加载器、内部通信 fd、broker 通道），只对 guest 路径解析视角生效，且保证 `..` / 绝对路径 / `openat(AT_FDCWD)` 无法越出新根。

2. **多进程子域与 `SO_PEERCRED` / `SCM_CREDENTIALS`**
   - 单进程 `bwrap` 沙箱（如 `glycin`、WebKitGTK、构建沙箱）中域根即为 `vpid = 1`，几乎无需表查询。
   - 若子域内继续 `fork` 多进程（如 Chrome Zygote）并通过 Unix socket 传递 `SCM_CREDENTIALS` 或 `SO_PEERCRED`，需由域内共享 `proctab` 维护微型双向 `vpid <-> real_pid` 映射，仅在 `fork`/`wait`/`kill`/凭据 ancillaries 路径触发转换。

3. **客体自装 `seccomp-BPF` 与 `svbox` 协同**
   - `bwrap --seccomp FD` 与 Chrome 沙箱均会在隔离完成后加载自定义 BPF。
   - 需确保 `dispatch.c` 的 `install_wrapped_seccomp()` 在包装客体 BPF 时，对 `svbox` 内部改写后的路径/FD 系统调用及与 `broker.c` 通信所需的 fd 放行，避免误杀 `svbox` 自身 payload。

4. **全功能虚拟网络栈的边界**
   - `--unshare-net` 的 90% 场景是“断网隔离”（`bwrap --unshare-all`），内核 `seccomp-BPF` 拒 `AF_INET/AF_INET6`（或仅放行 loopback）即可完美低成本解决。
   - 若涉及完整容器网络（独立 IP / 路由 / `veth` / `iptables`，如 `podman`），则需另行接入用户态网络栈（如 `slirp4netns` / `pasta`）。

---

## 4. 分阶段实施路线（建议）

- **Phase 1 — 跑通原版 `bubblewrap (bwrap)` 最小闭环**
  - 以 Debian arm64 原版 `/usr/bin/bwrap` 为靶子，抓取完整 syscall 序列；
  - 在 `dispatch.c` 接通 `clone(CLONE_NEW*)` / `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)` → 切换并行 `svbox` 域；
  - 补齐 `/proc/self/{uid_map,gid_map,setgroups}`、`pivot_root` / `chroot`、断网 `CLONE_NEWNET` 和 `prctl(PR_SET_PDEATHSIG)` 透传。
- **Phase 2 — 轻量 `CLONE_NEWPID` 并行域**
  - 为 `proctab` 增加 `domain_id` 与每域 `vpid` 映射；
  - `/proc` 按 `domain_id` 过滤，跨 `domain_id` 的 `kill`/`tgkill`/`ptrace` 返回 `-ESRCH`/`-EPERM`；
  - 域内 `getpid()` 返回 `vpid`（根进程 = 1），父域维持真 PID 零开销。
- **Phase 3 — 客体 `seccomp` 兼容与 Chrome `NamespaceSandbox` 验证**
  - 核对 `install_wrapped_seccomp()` 与 `bwrap --seccomp` 及 Chrome 渲染进程 BPF 的兼容性；
  - 验证典型生态：原版 `bwrap`、GTK4 `glycin`、WebKitGTK、以及评估 Chrome 去掉 `--no-sandbox` 的可行性。
