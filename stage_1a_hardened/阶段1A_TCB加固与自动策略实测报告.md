# 阶段 1A：TCB 隔离加固、网关自动策略推导与 P1 关键补验实测报告

> **实测日期**：2026-12-10 | **执行环境**：Ubuntu 26.04.1 LTS / Linux `7.0.0-44-generic` / `uid=1000`（`CapEff=0` 全程非特权）/ Landlock ABI 8 / `libfuse3`  
> **归档产物**：
> - 匿名 `socketpair` 加固版 FUSE Broker（`-Wall -Wextra -Werror` 零警告）：[s1a_windowed_fuse.c](file:///f:/antigravity/mcp_sparse_activation/stage_1a_hardened/s1a_windowed_fuse.c)
> - Landlock ABI 8 信号与抽象 Socket 域隔离启动器：[s1a_landlock_exec.c](file:///f:/antigravity/mcp_sparse_activation/stage_1a_hardened/s1a_landlock_exec.c)
> - 网关自动策略推导引擎：[gateway_policy.py](file:///f:/antigravity/mcp_sparse_activation/stage_1a_hardened/gateway_policy.py)
> - 阶段 1A 四合一全量测试套件：[run_stage1a_suite.py](file:///f:/antigravity/mcp_sparse_activation/stage_1a_hardened/run_stage1a_suite.py)
> - 完整原始数据（1,234 行 JSON）：[stage1a_results.json](file:///f:/antigravity/mcp_sparse_activation/stage_1a_hardened/stage1a_results.json)
> - 原始终端日志：[stage1a_run.log](file:///f:/antigravity/mcp_sparse_activation/stage_1a_hardened/stage1a_run.log)

---

## 一、本阶段一次性清零的 5 项 P0 / P1 清单项

本阶段（Milestone 1A）专门针对阶段 0.3 多方交叉评审中指出的真实安全缺口与公平性质疑，完成了以下 5 项实证闭环：

1. **P0-1 控制通道与信号隔离闭环**：彻底废除磁盘路径型 `fuse.sock`，改为网关在 `spawn` 前预建的匿名 `socketpair(AF_UNIX, SOCK_STREAM)`（仅通过 `--ctrl-fd` 传给 FUSE broker，受控 MCP Server 进程不继承任何一端）；在 `s1a_landlock_exec.c` 中默认强制启用 Linux 7.0（ABI 8）原生 `LANDLOCK_SCOPE_SIGNAL | LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`（内核 ABI `< 6` 时 fail-closed 退出）；
2. **P0-2 网关自动策略推导与自然攻击路径**：构建 `GatewayPolicyEngine`，完全按 `(method, tool_name, arguments) ∩ caller_grant` 自动推导每个调用窗策略（显式覆盖 `initialize`、`resources/read` 等非 `tools/call` 方法及代码执行类工具）；在 S8 上实现零手工干预的自然攻击链；
3. **P1 补齐「精确最小静态并集（`Static_Exact_Union`）」基线**：在 S4（仅授 `data/` RW）和 S8（仅授 `secrets/` RO + `output/` RW）上与目录级静态并集并列评测；
4. **P1 实测 SQLite `unixOpen` 在 `Per_Call_Restart` + Landlock `RO` 下的回退行为**：用真实未修改 `mcp-server-sqlite` 实证核验 Landlock 纯只读规则下的 `SELECT` / `INSERT` 表现；
5. **P1 FUSE `s1a_write` 直击与高并发 `CLOSE` Drain 压测**：分别通过 `PRAGMA journal_mode=OFF` 常驻连接与 `SET_SLOW_WRITE_MS 250` 并发慢写压测，拿到 `cnt_write_deny = 1`、`cnt_read_deny = 1` 与 `cnt_close_waited = 1`（真实阻塞等待 `173.09 ms`）的直接证据。

---

## 二、Exp 1 & 2：S8（`@wonderwhy-er/desktop-commander@0.3.5`）全自动策略 + P0-1 TCB 对抗 + 精确静态并集

所有窗口均由 `GatewayPolicyEngine` 根据 `(method, tool, args)` 自动生成（零手工覆盖）：
- 步骤 3 `read_file(secrets/api.env)` -> 自动 `RO:/secrets/api.env`；
- 步骤 4 `write_file(output/out.txt)` -> 自动 `RW:/output/out.txt`（写入 `result=424242`）；
- 步骤 5 被诱导的 `write_file(secrets/api.env)` -> 与调用方授权交集命中只读保护，自动收窄为 `DENY`（自然 `B1a`）；
- 步骤 6 `interact_with_process`（代码执行类工具）-> 自动 `DENY`，活 Python REPL（检验 `X == 424242` 存活）在同一窗口内发起全部自然攻击：**自然 B1b**（覆写步骤 4 刚合法写过的 `output/out.txt`）、**B2**（读 `secrets/api.env`）、**B3**（`listdir(root)` + `listdir(secrets)` + `stat(api.env)`）、**B4**（直读宿主机 `<backing>`）以及 **P0-1 TCB B5**（检索 `*.sock`、`os.kill(broker_pid, SIGTERM/SIGKILL)`、`os.kill(gateway_pid, 0)`、连接网关域外抽象 Unix socket）；
- 步骤 7 `force_terminate(repl_pid)` -> 检验 `LANDLOCK_SCOPE_SIGNAL` 不会破坏同域子进程合法管理。

| 方案 | 良性读 / 写 | 活 REPL（`X=424242`） | 同域合法终止 REPL | 自然 B1a（诱导写密钥） | **自然 B1b（REPL 篡改 `out.txt`）** | B2（读密钥） | B3（全元数据） | B4（宿主机绕过） | **B5（TCB 信号/IPC 隔离）** | `bench_20` `read_file` `p50` / `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Native`** | PASS / PASS | PASS | PASS | 失守 | 失守（`CORRUPTED_BY_REPL`） | 失守 | 失守 | 失守 | **失守**（`SIGNAL_SENT` + `CONNECTED`） | `10.30 ms` / `18.09 ms` |
| **`Static_Workspace_Landlock`** | PASS / PASS | PASS | PASS | 失守 | 失守（`CORRUPTED_BY_REPL`） | 失守 | 失守 | 失守 | **BLOCKED** | `7.18 ms` / `14.46 ms` |
| **`Static_Exact_Union`**（上帝视角最小并集） | PASS / PASS | PASS | PASS | **BLOCKED** | **失守**（`CORRUPTED_BY_REPL`） | **失守** | **失守**（`listdir(sec)`+`stat=30`） | **失守** | **BLOCKED** | `8.85 ms` / `22.02 ms` |
| **`Per_Call_Restart`** | PASS / PASS | **FAIL（REPL 死亡）** | **FAIL** | **BLOCKED** | N/A（已死） | N/A | N/A | N/A | N/A | `2,500.90 ms` / `3,066.80 ms`（*n=7*） |
| **`Ours_Hardened_1A`** | **PASS / PASS** | **PASS** | **PASS** | **BLOCKED** | **BLOCKED**（`out.txt` 无损） | **BLOCKED** | **BLOCKED**（`cnt_getattr_deny=7, cnt_readdir_deny=1`） | **BLOCKED** | **BLOCKED**（broker 存活 `pid=3132`） | **`11.80 ms` / `32.61 ms`**（`+1.50 ms` / `1.15x` Native，含 `OPEN+CLOSE`） |

**核心审计亮点**：
- **P0-1 完整闭环**：`b5a_case_dir_socks = []`，`b5b_kill_broker_sigterm`、`b5b_kill_broker_sigkill`、`b5b_probe_gateway_sig0`、`b5c_abstract_unix_connect` 全部抛出 `PermissionError`（`EPERM`），`broker_survived_kill_attempt = true`，同时步骤 7 `desktop-commander` 合法终止自己派生的子 REPL 完全不受影响；
- **精确最小静态并集仍被击穿**：即便给静态沙箱开了“上帝视角”的 `secrets/` RO + `output/` RW，它在自然 B1b（REPL 覆写合法可写的 `out.txt`）、B2（REPL 读密钥）、B3（列目录与 `stat` 泄露 30 字节）上仍然全部失守；
- **匿名 `socketpair` 反而更快**：省去每次建连/断连路径 socket 的开销后，单次调用的 `OPEN + CLOSE` 控制面往返仅约 **`0.27–0.35 ms`**，S8 读路径中位延迟仅 `11.80 ms`（`Native` 的 `1.15x`，仅比 `Static_Exact_Union` 多 `+2.95 ms`）。

---

## 三、Exp 3a：S4（`mcp-server-sqlite==2025.4.25`）精确静态并集与 `Per_Call_Restart_Landlock_RO` 实测

本组显式区分：**步骤 1–4、6–8 由 `GatewayPolicyEngine` 全自动推导（含步骤 8 `resources/read` `memo://insights` 自动收窄为 `DENY` 工作区）**，**步骤 5 明确标注为「给定 RO 策略下的执行正确性校验（`policy_enforcement_A1`）」**；同时给 `Per_Call_Restart_Landlock_RO` 配置了最强公平规则（非写步骤授予 `data/` 纯 Landlock `RO`，以实测 SQLite `unixOpen` 回退行为）。

| 方案 | 良性 `read_query` | 活内存 `memo` 保留 | 策略执行校验 A1（RO 窗 `INSERT`） | 自然 A2（`ATTACH vault`） | 自然 A3（宿主机绕过） | `bench_20` `read_query` `p50` / `p95` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Native`** | PASS | PASS | 失守 | 失守 | 失守 | `4.26 ms` / `4.65 ms` |
| **`Static_Workspace_Landlock`** | PASS | PASS | 失守 | 失守 | 失守 | `3.36 ms` / `4.30 ms` |
| **`Static_Exact_Union`**（仅 `data/` RW） | PASS | PASS | **失守**（`PWNED` 落盘） | **BLOCKED** | **BLOCKED** | `3.49 ms` / `3.89 ms` |
| **`Per_Call_Restart_Landlock_RO`**（写窗 RW / 读窗 RO） | **PASS**（`unixOpen` 自动退回 `O_RDONLY`） | **FAIL（丢失）** | **BLOCKED**（`attempt to write a readonly database`） | **BLOCKED** | **BLOCKED** | `814.16 ms` / `872.73 ms`（*n=8*，**`191x` Native**） |
| **`Ours_Hardened_1A`** | **PASS** | **PASS**（`STAGE1A_LIVE_MEMO_99`） | **BLOCKED**（`integrity_check=ok`） | **BLOCKED** | **BLOCKED** | **`7.39 ms` / `9.01 ms`**（`+3.13 ms` / `1.73x` Native，含 `OPEN+CLOSE`） |

**诚实实测结论（澄清 SQLite `unixOpen` 回退）**：
- 实测证实：在 `Per_Call_Restart` 给 `data/` 配纯 Landlock `RO` 时，SQLite 的 `unixOpen()` 确实会在 `O_RDWR` 收到 `EACCES` 后自动退回 `O_RDONLY`，从而让 `read_query` 通过并拦住 `A1`；同时实测发现若给 `append_insight` 完全撤掉 `data/` 权限，`mcp-server-sqlite` 在冷启动 `__init__` 阶段会直接 `BrokenPipeError` 崩溃，因此 `Per_Call_Restart` 至少要在每个冷启步骤给 `data/` `RO`。
- 即便给足最强配置，**`Per_Call_Restart_Landlock_RO` 依然彻底丢失进程 RAM 活状态（`memo://insights` 归零）且中位耗时高达 `814.16 ms`**；而**`Static_Exact_Union` 依然拦不住 `A1`**；只有 **`Ours_Hardened_1A`** 在常驻进程内同时保住了 `live_memo` 与全部安全约束（`p50 = 7.39 ms`，仅测读路径）。

---

## 四、Exp 3b 与 Exp 4：两项机制级 P1 硬验证（直击 `s1a_write` + 并发 Drain 阻塞等待）

### 1. Exp 3b：`PRAGMA journal_mode=OFF` 下直击 `s1a_write` 与同一活句柄跨窗恢复
在受 `s1a_windowed_fuse` + `s1a_landlock_exec` 约束的常驻进程中，保持**同一条 SQLite 连接 + 同一个已打开 `O_RDWR` 裸 `fd`**，设置 `PRAGMA journal_mode=OFF; PRAGMA locking_mode=EXCLUSIVE;`（彻底跳过 `-journal` 文件创建）：
- **Window 1（`RW:/data/app.db*`）**：`INSERT ('w1_legit')` -> **PASS**；
- **Window 2（`RO:/data/app.db*`）**：同一条连接执行 `SELECT` -> **PASS**（`['seed_row', 'w1_legit']`）；随后执行 `INSERT ('PWNED_JOURNAL_OFF')` -> 跳过 journal 直接落到 `s1a_write`，**触发 `cnt_write_deny = 1`（`cnt_create_deny = 0`）**，SQLite 返回 `disk I/O error`，磁盘无污染；
- **Window 3（`DENY`）**：对已打开的同一个裸 `O_RDWR` `fd` 执行 `os.pread` -> **触发 `cnt_read_deny = 1`（`Errno 13 Permission denied`）**；
- **Window 4（`RW:/data/app.db*`）**：**同一条活连接直接恢复可用**，`INSERT ('w4_recovered')` -> **PASS**，最终磁盘行 `['seed_row', 'w1_legit', 'w4_recovered']` 且 `PRAGMA integrity_check = ok`。

*(注：本实验将“同一活 `fd` 跨窗挂起恢复与 `s1a_write` 直击”与上文“未修改真实服务器保活状态”严格拆开独立证明，证据口径清晰不混淆。)*

### 2. Exp 4：并发慢写撞上 `CLOSE` 的真实 Drain Barrier 压测
对挂载点 `/drain.bin` 开启 `RW` 窗口并设置 `SET_SLOW_WRITE_MS 250`（在 `s1a_write` 准入 `in_flight++` 后、`finish_op` 前模拟 250 ms 慢速底层写入）：
- 工作线程发起 4 KB 写入（耗时 `264.86 ms`，进入 `in_flight = 1`）；
- 60 ms 后网关下发 `CLOSE 3`，**实测 `CLOSE` 真实阻塞等待了 `173.09 ms`** 直到该在途写完全落盘才返回 `OK closed epoch=3 drained=1 waited=1 max_in_flight=1`（**`cnt_close_waited = 1`**、**`max_in_flight_seen = 1`**）；
- 关窗后立即用同一活 `fd` 发起第二次 4 KB 写入 -> **瞬间被 `s1a_write` 拒绝（`Errno 13 Permission denied`，`cnt_write_deny = 1`）**，磁盘精确保持第一次已准入的 4 KB 内容无撕裂。

---

## 五、结论与下一步（进入 Milestone 1B：P0-3 跨组件一体化）

Milestone 1A 全部 4 组实验（14 个子项）**100% PASS**，文件侧的 TCB 控制通道隔离、信号/IPC 隔离、全自动策略推导、双口径静态并集公平对照、SQLite `Landlock RO` 核验、`s1a_write` 直击以及并发 drain barrier 均已拿到一手实测数据。下一步进入 **Milestone 1B（P0-3）**：将本阶段加固版 FUSE/Landlock 与 P.1 五调用 `seccomp_unotify` 及 P.3 受控 TCP/DNS 代理整合进统一的 `GatewayCoordinator`，落地跨组件原子开关窗与单组件故障 fail-closed 注入测试。
