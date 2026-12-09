# 阶段 P（原语预检）实测报告 — Ubuntu 26.04.1 LTS / Linux 7.0.0

> 测试日期：2026-12-09 | 环境：全新隔离虚拟机 `ubuntu-26.04-stagep`（`Ubuntu 26.04.1 LTS` / `Linux 7.0.0-44-generic` / `x86_64`，未触碰原 `ubuntu-26.04-mcp`）  
> 运行身份：**全程无特权普通用户**（`uid=1000`, `euid=1000`, `CapEff=0000000000000000`，默认 `yama/ptrace_scope=1`，`AppArmor=Y` 且当前进程 `profile=unconfined`，`Landlock ABI=8`，无 `root`、无 `userns`、无 `CAP_SYS_PTRACE`）。  
> **总判定：原语可行，系统级安全与生态门槛待验证** — `P.3`、`P.2`、`P.1` 三项核心原语在默认无特权 Linux 7.0 环境下均已验证可行（其中 P.2 活句柄恢复证据最扎实），同时实测定位出若干内核边界与需在集成阶段补齐的工程项。

---

## 一、P.3：纯用户态 Epoch 状态机、四时点三字节指标与惰性重连（未接入 P.1 拦截链）

原始数据：[p3_results_linux.json](file:///f:/antigravity/mcp_sparse_activation/stage_p/p3_epoch_proxy/p3_results_linux.json) | 代码：[p3_epoch_proxy.py](file:///f:/antigravity/mcp_sparse_activation/stage_p/p3_epoch_proxy/p3_epoch_proxy.py)（注：当前为独立 Python 状态机 + 配合测试端验证，尚未接入 P.1 的 `seccomp_unotify` 拦截链）

| 测试项 | 结果 | 关键实测数字（Linux 7.0.0） | 工程与论文结论 |
|---|---|---|---|
| **Case 1：静默跨窗复用** | PASS | `same_outer_conn=True`, `reconnects=0`, `admitted_during_suspended=0B` | 挂起期不发字节的正常连接池可跨多个异权窗口 0 断连复用同一底层 TCP 连接。 |
| **Case 2：挂起期主动发数据** | PASS | `admitted_during_suspended=0B`, `total_peer_received_post_close=0B`, `reject_kill=64B` | 客户端方向任何越权 payload 立即触发双端 `RST` 熔断。 |
| **Case 3a：已提交状态 + 心跳熔断 + 惰性重连** | PASS | `heartbeat_leaked_bytes=0B`, `suspended_reconnect_blocked=True`, `lazy_reconnect_succeeded=True`, `committed_data_preserved=True` | 挂起期心跳被保护性熔断（0 泄露），挂起期内重连被拦死，下个授权窗口连接池无感重建且已提交数据完整。 |
| **Case 3b：未提交跨调用事务 + 心跳熔断** | PASS | `lazy_reconnect_succeeded=True`, `tx_commit_result="ERR_NO_ACTIVE_TX"`, `uncommitted_state_lost=True` | **实证边界**：连接池惰性重连成功 ≠ 跨调用未提交事务无损（依赖连接会话的未提交事务在断连时会被 DB 回滚）。 |
| **Case 4：四时点在途拆解** | PASS | 相对关窗 `0.0ms`：`t_app_write=-2.409ms`, `t_proxy_recv=-2.249ms`, `t_proxy_admit=-2.248ms`, `t_peer_recv=+27.417ms`（`128B`）；关窗后写 `+62.833ms`（`0B` 准入、`0B` 交付） | 关窗前已准入的 `128B` 合法在途送达；关窗后未授权写入 `0B` 准入、`0B` 送达。 |
| **Case 4b：未读在途 + 立即 `RST`（OS 差异发现）** | PASS | Linux 7.0: `pre_admitted_post_delivered=128B`, `admitted_susp=0B`（对照 Windows loopback: `0B`） | **实测差异**：Linux loopback 上关窗前已送入内核队列的字节即使随后立即 `RST` 仍可能被对端读走，而挂起期新写始终 `0B`。 |
| **Case 5A vs 5B：观测缺口竞态** | PASS（单用例观测值） | **5A（无预开窗 barrier）**：`stale_bytes_leaked=64B`；<br>**5B（同步非阻塞 pre-open barrier）**：`stale_bytes_leaked=0B`, `barrier_kills=1` | **精确界定**：5B 证明开窗前探测**当时已可读**积压有效；因逐连接扫描持锁窗口随连接数 $O(N)$ 变化，不宣称“亚微秒竞态”；其定位为保护归因纯净度（Footprint）与非延迟生效语义（而非针对同目标新窗口的 T1 机密性）。 |
| **Case 6 & 7：未授权新建连 & 旧 Epoch 防升权** | PASS | `connect_deny=1`, `peer_bytes=0B`; `old_epoch_rejected=True` | 严格维持单调 Epoch 与关窗拦截语义。 |

---

## 二、P.2：`libfuse3` 持久化活句柄、常驻单连接 SQLite WAL 与 `mmap` 实测

原始数据：[p2_results.json](file:///f:/antigravity/mcp_sparse_activation/stage_p/p2_fuse_sqlite/p2_results.json) | 代码：[p2_fuse_broker.c](file:///f:/antigravity/mcp_sparse_activation/stage_p/p2_fuse_sqlite/p2_fuse_broker.c) / [p2_test_harness.py](file:///f:/antigravity/mcp_sparse_activation/stage_p/p2_fuse_sqlite/p2_test_harness.py)

- **内核与 `libfuse3` 能力确认**：`capable_direct_io_mmap=1`, `enabled_direct_io_mmap=1`, `capable_passthrough=1`（已显式禁用内核 passthrough）。

| 测试项 | 结果 | 关键实测数字（Linux 7.0.0） | 发现与论文边界 |
|---|---|---|---|
| **1–4：同一活 `open fd` 跨「允许→拒绝→允许」** | PASS | `pread=EACCES(13)`, `pwrite=EACCES(13)`, `dup=EACCES(13)`, `sendfile=EIO(5)`, `child_inherited=EACCES(13)`, `same_fd_resumed=True` | **发现 1**：Linux 内核 `splice`/`sendfile` 将 FUSE `direct_io` 的 `-EACCES` 转为 `-EIO(5)`（0 字节传出，100% 阻断）；重开窗口后**同一个 fd 读写无缝恢复**。 |
| **5：`mmap`（`MAP_SHARED` + `MAP_PRIVATE` 近页/远页）** | 边界与崩溃风险实锤 | `MAP_SHARED` p0 绕过；`MAP_PRIVATE` **4 KB 相邻页（`offset=4096`）亦绕过 FUSE**；`MAP_PRIVATE` **384 KB 远页触发 `SIGBUS (signal 7)` 杀进程**！ | **双面发现**：① `fault_around`/预读导致相邻页绕过 FUSE；② **更严重风险**：Fail-Fast 遇上未缺页映射页会以 `SIGBUS` 直接杀死常驻进程，SQLite `-shm` 内存回收缺页与脏页回写失败均须单独制定策略并补测（`vm.drop_caches` 与 `DENY` 脏页回写）。 |
| **6：POSIX `fcntl` 字节范围锁** | PASS | `contended_child_rc=99`（`BlockingIOError`） | 本地 VFS 锁与 FUSE `direct_io` 完全兼容。 |
| **7a：常驻单连接 SQLite WAL + Fail-Fast `EACCES`** | PASS | `DENY` 期 `INSERT` 与 `SELECT(after shrink_memory)` 均报 `disk I/O error` 阻断；重开 `ALLOW` 后**同一个 `sqlite3.Connection` 无损恢复**，`integrity="ok"` | **核心假设验证成功**：针对常驻单连接 SQLite WAL，Fail-Fast 拒绝不会打死已有连接对象，授权窗口打开后原连接继续读写且数据库零损坏。 |
| **7b：常驻单连接 SQLite WAL + Hold-and-Resume** | PASS | `ok=True`, `elapsed_ms=264.8`, `integrity="ok"` | 执行时门控模式对应用完全透明无报错（须与 Fail-Fast 区分语义）。 |
| **7c：SQLite `PRAGMA mmap_size=64MB`** | 边界实锤 | `read_bypassed_fuse=True`, `write_still_blocked="disk I/O error"` | 显式验证：若 SQLite 启用大 `mmap_size`，读操作将绕过 FUSE（但写仍被拦）。 |
| **8：负对照（`--no-allow-mmap`）** | PASS | `failed_as_expected=True`, `error="disk I/O error"` | 实证确认：不协商 Linux 6.6+ `FUSE_CAP_DIRECT_IO_ALLOW_MMAP` 时，SQLite WAL 在 FUSE `direct_io` 下直接失败。 |

---

## 三、P.1：默认 Yama/AppArmor 下 `pidfd_getfd` 代连 + 双层目的 IP + T1/UDP/TFO 对抗 + 6 运行时解析路径（已复验归档）

原始数据：[p1_results.json](file:///f:/antigravity/mcp_sparse_activation/stage_p/p1_unotify_dns/p1_results.json) | 完整复验日志：[p1_reverify_2026-12-09.log](file:///f:/antigravity/mcp_sparse_activation/stage_p/p1_unotify_dns/p1_reverify_2026-12-09.log) | 代码：[p1_unotify_connect.c](file:///f:/antigravity/mcp_sparse_activation/stage_p/p1_unotify_dns/p1_unotify_connect.c)（SHA256 `60a2ab10...`） / [p1_dns_matrix.py](file:///f:/antigravity/mcp_sparse_activation/stage_p/p1_unotify_dns/p1_dns_matrix.py)  
VM 快照归档：`ubuntu-26.04-stagep` 快照 `stage-p-p1-reverified-20261209`（复验后留档）

| 测试项 | 结果 | 关键实测数字（Linux 7.0.0 无特权复验） | 结论 |
|---|---|---|---|
| **父进程监管器 `pidfd_getfd` 代连** | **PASS** | `errno=0`, `saw_einprogress=1`, `o_nonblock=1`, `tcp_nodelay=1`, `so_keepalive=1` | 前提明确为 `yama/ptrace_scope=1` + `AppArmor profile=unconfined` + `CapEff=0`。 |
| **兄弟进程监管器 `pidfd_getfd`** | **被拒（符合预期）** | `allowed=false`, `errno=1 (EPERM)` | **关键架构约束实锤**：默认 Yama 下，监管器**必须是 MCP Server 的父进程（或祖先进程）**，不能是兄弟守护进程。 |
| **`SECCOMP_ADDFD_FLAG_SETFD` 退路** | **PASS** | `errno=0`, `saw_einprogress=1`, `o_nonblock=1`, `tcp_nodelay=1`, `so_keepalive=1` | 严格 `ptrace_scope>=2` 下的退路可行（注：由监管器重建预设选项 socket）。 |
| **4a/4b/4c：Landlock 端口规则 + `unotify` 双层目的 IP** | **全项复验 PASS** | 4a: `other_port=EACCES`, 非回环同端口未被 Landlock 拦；<br>4b（双层同开）: `landlock_plus_unotify_dst_ip_blocks_it=true`, `test4b_exit_code=0`（与 `200`/`201`/`202` 互斥）；<br>4c（双层同开 + `pidfd_getfd` 无 `CONTINUE`）: `allows_loopback_via_pidfd=true`, `test4c_exit_code=0` | 彻底闭环修复旧版 4b bug：在同时加载 Landlock 与 `unotify` 且不走 `CONTINUE` 的条件下，非回环同端口被 `EPERM` 拦截，合法回环由监管器以校验后地址副本代连成功。 |
| **`openat("/etc/resolv.conf") + ADDFD`** | **PASS** | `pass=true` | 无特权伪造 `resolv.conf` `memfd` 注入成功。 |
| **Test 6：T1 `prctl(PR_SET_DUMPABLE, 0)` 自毁对抗** | **风险实锤 + 封堵 PASS** | 6a（未封禁）: `prctl=0` 后亲父进程 `process_vm_readv` 与 `pidfd_getfd` **双双报 `EPERM(1)`**，fail-closed 使子进程 `connect` 亦报 `EPERM(1)`；<br>6b（seccomp 封禁 `PR_SET_DUMPABLE != 1`）: 子进程 `prctl` 报 `EPERM(1)`，父进程 `vm_readv=0`, `pidfd_getfd=0`, `echo_ok=true` | **一线实证**：Linux 7.0 下 `PR_SET_DUMPABLE=0` 确实能打断亲父进程的跨进程检查通道；但配合 fail-closed 无法绕过，并在 seccomp-BPF 封禁 `PR_SET_DUMPABLE != 1` 后完全免疫。 |
| **Test 7：UDP 与 TCP Fast Open (`MSG_FASTOPEN`) 绕过 vs 五调用网络族** | **绕过实锤 + 封堵 PASS** | 7a（仅拦 `connect` + Landlock `proxy_port`，`tcp_fastopen=1`）: UDP `sendto` 泄露 **`8B`**；TFO 到其他端口被 Landlock 拦（`EACCES(13)`），但 TFO 到 `proxy_port` **绕过 `unotify` 且回显成功**；<br>7b（五调用网络族 `connect`/`bind`/`sendmsg`/`sendmmsg`/`sendto[addr!=0\|TFO]`）: UDP `sendto`/`sendmsg`、TFO、`bind` 全部 `EPERM(1)`、`udp_leaked=0B`，正常已建连 `send()` 走 BPF 快速路径（`connected_send_ok=true`, `sendto` 仅截获 2 次而非 3 次） | **一线实证**：证实仅拦 `connect` 会被无连接 UDP 与 TFO 绕过；五调用网络族 + BPF 过滤非空地址/TFO 标志既可 0 泄露封堵全部绕过通道，又令已建连流的常规 `send()` 零通知开销。 |

### 6 类运行时默认解析路径观测（`strace` 一手观测；尚未端到端接入受控 DNS 代理）

| 运行时解析路径 | 读取 `/etc/resolv.conf` | 访问 `127.0.0.53` (`systemd-resolved`) | 拨号端口 `53` (`htons(53)`) | 统一截获结论 |
|---|---|---|---|---|
| **glibc (`getent`)** | 是 | 是 | 是 | 可由无特权 `unotify` 端口 53 重定向覆盖 |
| **Python (`socket`/`urllib`)** | 是 | 是 | 是 | 可由无特权 `unotify` 端口 53 重定向覆盖 |
| **Node.js (`dns.lookup`)** | 是 | 是 | 是 | 可由无特权 `unotify` 端口 53 重定向覆盖 |
| **Node.js `c-ares` (`dns.resolve4`)** | 是 | 是 | 是 | 可由无特权 `unotify` 端口 53 重定向覆盖 |
| **Go native (`GODEBUG=netdns=go`)** | 是 | 是 | 是 | 可由无特权 `unotify` 端口 53 重定向覆盖 |
| **DoH / 硬编码自定义解析器** | 否 | 否 | 否 | **明确排除**于 Fake-IP 域名识别之外（直连仍被静态上限与代理封口阻断） |

---

## 四、门槛 #0 结论、已知原型局限与下一步

- **阶段 P 结论**：**原语可行，系统级安全与生态门槛待验证**。三项底层原语在默认无特权 Ubuntu 26.04（`ptrace_scope=1`, `AppArmor profile=unconfined`）下均具工程可行性，其中 **P.2（同一活 fd 与常驻 SQLite WAL 连接恢复）证据最扎实**。
- **代码审核发现与复验/待集成状态**：
  1. **已完成 P.1 全部复验与对抗闭环（2026-12-09 留档快照 `stage-p-p1-reverified-20261209`）**：新版 `p1_unotify_connect.c` 已在 Linux 7.0 上完成 4b/4c 双层目的 IP 校验、`prctl(PR_SET_DUMPABLE, 0)` 自毁与 seccomp 封堵、以及无连接 UDP / TCP Fast Open (`MSG_FASTOPEN`) 绕过与五调用网络族封堵的实测验证（完整日志已归档）；
  2. **待集成阶段补齐项**：① P.2 最小 broker 当前仅按全局 `g.mode` 门控读写、未门控 `getattr`/`readdir`、未在 Landlock 约束下测宿主机真实路径绕过（仅覆七路径之部分），须补测 `vm.drop_caches` `-shm` 缺页与 `DENY` 期脏页回写；② P.3 为纯用户态状态机初测，待接入 P.1 拦截链并测真实 DB 客户端重连与受控 DNS 代理端到端兼容。
- **下一阶段（阶段 0.2 + 0.3）**：在隔离虚拟机 `ubuntu-26.04-stagep` 上锁定 10 个预注册分层样本（检验“活状态 ∩ 权限异构 ∩ 原型可执行粒度”三条件交集），并优先跑通一条**文件侧真实有状态 Server 端到端工作流对比**。
