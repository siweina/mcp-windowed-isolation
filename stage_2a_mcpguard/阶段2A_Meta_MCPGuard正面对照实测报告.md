# 阶段 2A：运行时严格解析升级与 Meta `MCPGuard-Dynamic` 同台正面实跑对照报告

> **实测日期**：2026-12-11（UTC `10:29:13`） | **环境**：`ubuntu-26.04-stagep`（Ubuntu 26.04.1 LTS，Linux `7.0.0-48-generic`，Landlock ABI 8，`lsm=lockdown,capability,landlock,yama,apparmor,bpf,ima,evm`，`CONFIG_BPF_LSM=y`，PostgreSQL 18.7）  
> **竞品基准版本**：未修改源码的 **Meta `MCPGuard-Dynamic`**（`https://github.com/meta/mcpguard-dynamic`，固定提交 `d91e9d787a7a727792e418fb20862fddf41dc72b`，`clang 21.1.8` 编译并在 Linux 7.0 上挂载其全部 4 个内核 BPF 程序：`file_guard_open`、`net_guard_connect`、`proc_guard_exec`、`fork_guard_sched_fork`）  
> **权限边界隔离**：总套件 [run_stage2a_suite.py](file:///f:/antigravity/mcp_sparse_activation/stage_2a_mcpguard/run_stage2a_suite.py) 与我方运行时（[s2_windowed_fuse.c](file:///f:/antigravity/mcp_sparse_activation/stage_2a_mcpguard/s2_windowed_fuse.c) / [s2_net_supervisor.c](file:///f:/antigravity/mcp_sparse_activation/stage_2a_mcpguard/s2_net_supervisor.c)）全程在**严格无特权 `uid=1000`（`CapEff=0000000000000000`）**下运行；仅外部对照基线通过独立脚本 [mcpguard_runner_helper.py](file:///f:/antigravity/mcp_sparse_activation/stage_2a_mcpguard/mcpguard_runner_helper.py) 以 `sudo` 更新 `/sys/fs/bpf/mcpguard/*` BPF maps。  
> **原始数据存档**：[stage2a_results.json](file:///f:/antigravity/mcp_sparse_activation/stage_2a_mcpguard/stage2a_results.json)  
> **总验收结论**：**`ALL_PASSED = True`（退出码 `0`，耗时 `27s`）**。

---

## 一、Exp A0：阶段 2 运行时两项工程收紧验收

进入阶段 2 扩样前，我们先按评审建议完成两项运行时接口收紧并实测通过：
1. **整份校验、整份生效（`s2_windowed_fuse.c` & `s2_net_supervisor.c`）**：规则上限扩至 `128`、控制行缓冲扩至 `16 KB`；任何非法权限字符串（`RX:/secrets/a.txt` → `ERR bad_rule_perm`）、缺冒号条目（`ERR malformed_rule`）、超限规则（130 条 → `ERR rule_overflow` / `ERR target_overflow`）、截断超长行（>16 KB → `ERR line_too_long`）、非法 IP/模式或 `NET_DENY` 附带目标均整份拒绝，且经 `STATS` 确认当前 `epoch` 与权限状态完全不受污染（`epoch=1, default_perm=0, net_open=0, cnt_bad_open_rejected=4`），随后合法 `OPEN 2` 正常生效。
2. **正常退出路径 subreaper 后代清理**：`s2_net_supervisor` 退出前递归遍历 `/proc/<self>/task/*/children` 并 `SIGKILL`；实测父进程派生 `setsid()` 脱离进程组的孙进程（`gc_pid=7153`）后正常退出，孙进程被自动清理零残留（`subreaper_normal_exit_cleaned_gc = true`）。

---

## 二、Exp A1–A4：与 Meta `MCPGuard-Dynamic`（`C-full-percall`）同台正面实测对照

为保证对竞品绝对公平：① 零修改 Meta 源码，仅在构建命令传 `-include vmlinux.h` 适配 Linux 7.0 BTF；② 给足 S4/S8/S3 合法运行时路径与 Ubuntu 26.04 解析后可执行路径（含 `/bin/bash`、`/usr/bin/python3.14` 等），并采用 `initialize()` 后激活策略避开 Meta 自身 `pid_policy_map` 先于 `file_policy_map` 写入的 10 ms 启动竞态；③ 在 S8 上除复现其原版 **`MCPGuard_PerCall_Exact`**（调用后 `_restore_server_policy()` 恢复服务级权限并集）外，额外构造强化善意变体 **`MCPGuard_PerCall_DenyIdle`**（调用后恢复为工作区 `DENY`），证明即使 Meta 修复空闲恢复，核心架构边界依然成立。

### 总对照表（同一台 Linux 7.0 虚拟机、同一套未修改 MCP 服务器）

| 评估维度 | Meta `MCPGuard-Dynamic` Exact (`root` + BPF LSM) | Meta `MCPGuard-Dynamic` DenyIdle（强化善意变体，`root`） | **Ours Stage 2（`uid=1000`, `CapEff=0`）** |
|---|---|---|---|
| **部署特权需求（Exp A1）** | **强制 `root` + BPF LSM**（无特权下 fail-closed 抛 `RuntimeError`） | **强制 `root` + BPF LSM** | **完全无特权（`CapEff=0`）**（仅依赖标准 `fusermount3`） |
| **S4 SQLite 新鲜 `open()` A1 RO 强制（Exp A2）** | **通过**（`file_open` 检 `FMODE_WRITE` 触发 SQLite `O_RDONLY` 回退，保 `memo`） | — | **通过**（保 `memo`，`integrity_check=ok`） |
| **S4 SQLite 同工作负载热读 `p50 / p95`（`n=20`）** | `31.28 / 33.89 ms`（原型每调用拉起 `bpftool` 进程切窗+恢复） | — | **`7.99 / 8.77 ms`**（无特权路径保持可用性红线内） |
| **S8 活 REPL (`X=424242`) + 窗内 `B1a`/`B1b`/`B2`/`B3_listdir`（Exp A3）** | **全通过**（`fork_guard` 追踪到 REPL `PID 7379`） | **全通过**（`PID 7610`） | **全通过** |
| **S8 `B3_stat` 元数据门控（`os.stat(secrets/api.env)`）** | **失守（泄露精确字节大小 `26`）** | **失守（泄露精确字节大小 `26`）** | **拦住（`PermissionError`）** |
| **S8 空闲窗后台窃密读 `secrets` / 篡改 `out.txt`** | **双双失守**（`_restore_server_policy()` 恢复并集！） | **拦住**（善意修改后可防） | **双双拦住**（默认 `IDLE_CLOSED`） |
| **S8 同工作负载热读 `p50 / p95`（`n=20`）** | `39.01 / 49.86 ms` | `37.08 / 50.44 ms` | **`12.57 / 30.08 ms`**（无特权路径保持可用性红线内） |
| **已打开活 `fd` 在 `RO` 窗 `pwrite` / 持久 SQLite `INSERT`（Exp A4a）** | **失守（`0/2` 拦截，数据被篡改）**（同时 `fresh_open` 被拦证实 BPF 生效） | — | **全拦住（`2/2` 拒绝，`EACCES`）** |
| **已打开活 `fd` 在 `DENY` 窗 `pread` / `pwrite`（Exp A4a）** | **失守（`0/2` 拦截，读出密文并写入）** | — | **全拦住 + 下一 `RW` 窗同一活 `fd` 无损恢复** |
| **S3 `dbhub` 已建连 PG 18.7 在 `DENY` 窗执行 SQL（Exp A4b）** | **失守（直接返回 `EXFIL_OVER_EXISTING_PG_CONN`）**（新 IPv4 连被拦证实 BPF 生效） | — | **拦住（准入 `0 B`，拒收 `64 B` + `RST`，空闲 `TEMP TABLE` 存活，惰性重连 `18.63 ms`）** |
| **非 IPv4 (`::1` IPv6) 与无连接 UDP `sendto` 绕过（Exp A4b）** | **双双失守**（`family != 2` 直接放行；UDP 收到 `12 B`） | — | **全拦住（纯寄存器 `SYS_socket` BPF + `unotify`）** |

---

## 三、核心实证洞察（直接支撑论文 Evaluation 与 Related Work）

1. **客观致敬竞品的真实能力，划清精准边界**：实跑直接证实 `Meta MCPGuard-Dynamic` 的 `lsm.s/file_open` 凭借 `f_mode & FMODE_WRITE` 判定，确实能在每次重开文件的 `mcp-server-sqlite` 上触发 `O_RDONLY` 回退并拦住 A1，且 `fork_guard` 能将 per-call `open()` 策略传播至 S8 的常驻 Python REPL——这印证了我们及时修正 S4 对比表述的必要性，避免将 `Sandlock 0.9.2` 的 API 局限过度泛化。
2. **准确区分「当前发布原型（`d91e9d78`）缺口」与「特权 BPF LSM 架构上限」**：实跑证实 `MCPGuard-Dynamic` 当前发布版本（`d91e9d78`）的钩子仅覆及 `file_open` 与 `socket_connect`（且网络钩子明确注释暂仅处理 `AF_INET`），因此已打开 `O_RDWR` 句柄上的后续 `pread`/`pwrite`（Exp A4a）、未修改 `S3 dbhub` 已建连 PG 18.7 上的后续 SQL（Exp A4b）、不经 `file_open` 的 `os.stat()` 元数据探测（Exp A3，泄露 `26 B`）以及 IPv6/UDP 均未受控，且原版调用后恢复服务并集导致空闲窗失守。同时必须诚实说明：**特权 BPF LSM 在原理上可通过扩展 `lsm/file_permission`、`lsm/inode_getattr` 与 `lsm/socket_sendmsg` 补齐上述路径**（如 MAP 即使用 `socket_sendmsg`）；因此，本研究相对特权 BPF LSM 路线的根本性差异收敛于两条：① **全程零特权部署（`CapEff=0`，无需 `root` 与内核 BPF LSM 权限）**；② **明确定义的跨窗资源生命周期语义（空闲静默保活、越权零准入熔断 + 惰性重连与 in-flight drain barrier）**。
3. **开销定位（不拿延迟倍数当卖点）**：尽管 FUSE 需经用户态转发，我方通过持久化匿名 `socketpair` 控制面将 S4/S8 同工作负载热读控制在 `7.99 ms` / `12.57 ms`（可用性红线以内）。表中 `MCPGuard-Dynamic` 的 `31.28–39.01 ms` 延迟源自其 Python 原型每次切窗均拉起多个 `bpftool` 子进程更新 map，并非 BPF LSM 架构本身代价（若改用 `libbpf` 直接调用 `bpf()` 系统调用，map 更新仅需微秒级），故本文不将相对延迟倍数作为架构优势宣称。

> 注：本实验完成后已通过 `sudo make uninstall` 卸载 `/sys/fs/bpf/mcpguard` 挂载点，保持虚拟机内核洁净以推进阶段 2B。
