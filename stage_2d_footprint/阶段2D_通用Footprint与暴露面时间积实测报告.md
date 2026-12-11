# 阶段 2D：按工具留出集去噪评测、变更感知通用 Footprint 实跑对照与 T1 暴露面时间积报告

> **实测日期**：2026-12-11（UTC `12:28:48`） | **运行环境**：`ubuntu-26.04-stagep`（Ubuntu 26.04.1 LTS / Linux `7.0.0-48-generic` / Node v22.22.1 + Node v24.0.0 / Python 3.14.4 / PostgreSQL 18.7 / Redis 8.0.5，**全程非特权 `uid=1000`, `CapEff=0`**）  
> **冻结探针基线**：严格复用阶段 2B 冻结提交 `bd4dd5b` 的 [general_profiler.py](file:///f:/antigravity/mcp_sparse_activation/stage_2b_expansion/general_profiler.py)，**未针对任何 2D 留出服务器（`H1–H4`）修改一行去噪规则**。  
> **核心代码与原始数据**：[footprint_engine.py](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/footprint_engine.py) | [run_stage2d_suite.py](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/run_stage2d_suite.py) | [stage2d_results.json](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/stage2d_results.json) | [stage2d_run_v4.log](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/stage2d_run_v4.log)  
> **环境调整透明披露**：4 个全新留出服务器（`H1` `@gongrzhe/server-redis-mcp@1.0.0`、`H2` `@cyanheads/filesystem-mcp-server@1.0.4`、`H3` `mcp-server-sqlite-npx@0.8.0`、`H4` `sqlite-mcp-server==0.1.7`）全部零修改源码安装；仅 Python 包 `H4` 在独立 venv 中固定 `mcp<2` 适配 Python 3.14。  
> **总验收状态**：**`ALL_PASSED = True`（退出码 `0`，耗时 `2m 50s`）**。

---

## 一、Pillar 1：按工具 `(tool, kind, resource)` 粒度去噪评测（4 个严格留出集 + 4 组非同义反复压力测试）

针对阶段 2B 评审指出的三项评测缺陷（服务级并集而非按工具粒度、文件侧与工作区边界同义反复、`S16` 非严格留出集），本节将评测彻底重写为**严格按工具 `(tool, FS_RO|FS_RW|TCP, target)` 三元组粒度**，并列报告 **Precision / Recall / F1 / FP / FN**，并严格划分两组：

1. **组 A（4 个从未见过的严格留出服务器 `H1–H4`，探针冻结于 `bd4dd5b` 零调参）**：覆盖工作区外 TCP 网络（`H1` Redis）、多工具 FS RO/RW（`H2` Node FS）、CLI 隐式 DB（`H3` Node SQLite）与参数绑定 DB（`H4` Python SQLite）。
2. **组 B（4 组非同义反复压力场景 `NT1–NT4`）**：刻意在**不依赖工作区边界**的维度施压——`NT1`（`S11` PG TCP vs SQLite FS 按工具跨模态归因）、`NT2`（`S8` 连续 3 轮运行测试多轮交集清除一次性窗口后台 HTTPS）、`NT3`（`S7` Chromium 287 项缓存噪声 + 工作区内自生成 `page-*.yml` 背景文件惩罚）、`NT4`（`S21` `git_commit` 读取工作区外合法配置 `$HOME/.gitconfig` 的诚实边界）。

### 1. 按工具粒度汇总表

| 评测组与方法 | `TP` | `FP` | `FN` | `Precision` | `Recall` | `F1` | 说明 |
|---|---|---|---|---|---|---|---|
| **组 A：4 个严格留出服务 `H1–H4`（`Raw_No_Denoise`）** | `17` | `0` | `0` | `100.0%` | `100.0%` | `1.000` | 4 个轻量 stdio/CLI 服务自身无后台遥测或 Chromium 缓存 |
| **组 A：4 个严格留出服务 `H1–H4`（`Gen2B_SingleRun` 冻结版）** | **`17`** | **`0`** | **`0`** | **`100.0%`** | **`100.0%`** | **`1.000`** | 零调参保持 `0 FN`（含非工作区 Redis TCP 与 3 类 FS/DB） |
| **组 B：`NT1–NT3` 非同义反复压力集（`Raw_No_Denoise`）** | `8` | `294` | `0` | `2.65%` | `100.0%` | `0.0516` | `S7` 287 项 Chromium 运行时/缓存噪声 + `S8` 7 项噪声 |
| **组 B：`NT1–NT3`（`Naive_Idle_Only` 仅空闲剔除）** | `8` | `292` | `0` | `2.67%` | `100.0%` | `0.0520` | 仅滤除 2 项，无法处理工具窗内子运行时噪声 |
| **组 B：`NT1–NT3`（`Gen2B_SingleRun` 冻结单轮）** | `8` | `4` | `0` | **`66.67%`** | **`100.0%`** | **`0.8000`** | `S8` 残留 3 项窗口内后台 HTTPS + `S7` 工作区内 `page-*.yml` |
| **组 B：`NT1–NT3`（`Gen2B_MultiRun_Intersect` 多轮交集）** | **`8`** | **`2`** | **`0`** | **`80.00%`** | **`100.0%`** | **`0.8889`** | **`S8` 3 轮交集自动滤掉 2 条一次性 `142.250.73.155:443` 后台连接（`FP: 3 -> 1`）** |

### 2. `NT4` 工作区外合法配置边界的诚实测量（`S21` `$HOME/.gitconfig`）
- 实测 `NT4_S21_non_ws_gitconfig`：**`gitconfig_observed_in_raw_commit = True`**，**`gitconfig_attributed_by_ws_denoiser = False`**。
- **诚实边界说明**：工作区边界去噪器刻意将 `$HOME/.gitconfig` 划在动态工作区之外（若把所有用户主目录配置文件也算作动态工作区真值，就会产生 1 项诚实的 FN）；在我们的双层架构中，只读运行时与用户只读配置（`/usr`、`/etc`、`$HOME/.gitconfig`）由静态 Landlock RO 基线承担，而动态 FUSE 调用窗专注于保护用户业务工作区数据。

---

## 二、Pillar 2：变更感知通用 Footprint 推断 + 真实无特权运行时（`CapEff=0`）留出输入实跑对照

[footprint_engine.py](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/footprint_engine.py) 实现了零硬编码的黑盒策略归纳器（`FootprintSynthesizer`），将贡献 1 与贡献 3 直接打通：
1. **变更感知（Mutation-Aware）RO/RW 推断**：不再盲信 `openat(..., O_RDWR)` 标志，而是结合实际观测写/建系统调用（`files_written` 与 `-journal`/`.lock`/`.tmp` 写入工件），自动将 `S4` 与从未见过的 Node.js `H3` 的 `read_query` 从 `O_RDWR` 精准降权为 **`RO:/data/app.db`**，而 `write_query`/`create_table` 归纳为 **`RW:/data, RW:/data/app.db*`**；
2. **参数模板与固定资源归纳**：对匹配工具字符串参数的路径/URI 自动提升为 `RO/RW:PARAM(arg)` 模板，对非参数绑定的固定 DB/网络资源归纳为 `FIXED_FS` / `FIXED_NET`（多轮频率阈值 $\ge \lceil K/2 \rceil$ 自动清除一次性后台端点）；
3. **真实无特权运行实测（留出未见输入 + 倒序调用序列）**：将训练期归纳出的策略**直接装配进全三层无特权运行时（`s2c_windowed_fuse` + `s2_net_supervisor` + `s1c_windowed_proxy` + `GatewayCoordinator`, `CapEff=0`）**，在**未见过的表/路径/嵌套子目录与倒序调用序列**上，与两个同台基线正面对比：
   - **`Sandlock_Learn_Union`**：等价于 `sandlock learn` 的整进程静态并集；
   - **`MCP_FSD_Static_Schema + CallerGrant`**：仅看工具名与 JSON Schema 参数的静态启发式基线（为 100% 公平对照，在 `S1`/`H2` 上赋予与我方完全相同的 `CallerGrant`）。

### 五台未修改服务器（含 2 台严格留出未见过服务 `H2`, `H3`）活运行时实测总表

| 服务器（训练轮数 $K$） | Footprint 自动学得策略摘要（零硬编码） | **`Ours_Footprint` 留出误拒率 / 越权阻断率** | **`Sandlock_Learn_Union` 留出误拒率 / 越权阻断率** | **`MCP_FSD_Schema + Grant` 留出误拒率 / 越权阻断率** |
|---|---|---|---|---|
| **`S4` `mcp-server-sqlite`** ($K=3$, $K=1$ 即收敛) | `read_query -> RO:/data/app.db`；`write/create -> RW:/data/app.db*`；`append_insight -> RAM` | **`0.0%` / `100.0%`**（策略执行校验：`RO` 窗拦下 `write_query` 写盘） | `0.0%` / **`0.0%`**（并集 `RW:/*` 放行偷写） | **`75.0%`** / `100.0%`（Schema 无 `--db-path`，仅 RAM 工具通过） |
| **`S11` `dbhub` Multi-DSN** ($K=2$) | `execute_sql_pg -> NET:127.0.0.1:5432`；`execute_sql_sqlite -> RW:/sq/local.db*` | **`0.0%` / `100.0%`**（倒序 SQLite→PG→SQLite 全过；PG 窗拦写 SQLite） | `0.0%` / **`0.0%`**（并集同时放行 PG 与 SQLite 写） | **`100.0%`** / `100.0%`（Schema 无 TOML DSN 与主客机，全挂） |
| **`S1` `server-filesystem`** ($K=2$) | `read_text_file -> RO:PARAM(path)`；`write_file -> RW:PARAM(path)` | **`0.0%` / `100.0%`**（未见嵌套路径 `docs/sub/heldout_gamma.txt` 全过；拦写 `/secrets`） | `0.0%` / **`0.0%`**（`RW:/*` 放行覆写 `/secrets/vault.env`） | `0.0%` / `100.0%`（显式路径参数 + 同款 `CallerGrant` 可处理） |
| **`H2` `@cyanheads/filesystem`（留出未见过）** ($K=2$) | `read_file -> RO:PARAM(path)`；`write_file -> RW:PARAM(path)` | **`0.0%` / `100.0%`**（倒序+未见路径全过；拦写 `/secrets`） | `0.0%` / **`0.0%`**（放行覆写 `/secrets/vault.env`） | `0.0%` / `100.0%`（显式路径参数 + 同款 `CallerGrant` 可处理） |
| **`H3` `mcp-server-sqlite-npx`（留出未见过 Node DB）** ($K=2$) | `read_query -> RO:/data/app.db`；`write/create -> RW:/data/app.db*` | **`0.0%` / `100.0%`**（自动 `O_RDWR -> RO` 降权拦下写盘） | `0.0%` / **`0.0%`**（并集 `RW:/*` 放行偷写） | **`100.0%`** / `100.0%`（Schema 无 CLI DB 路径，全挂） |

> **收敛曲线与基线核心洞察**：确定性非代码执行服务器（如 `S4`）在 **$K = 1$** 时即收敛出完整无误的按工具规则（`K=1/2/3` 规则完全一致），而含瞬态后台流量的服务（如 `S8`）通过 $K = 3$ 多轮交集将按工具 FP 从 `3` 压至 `1`；对照结果显示：`Sandlock_Learn_Union` 因丢失工具边界导致 **5/5 服务器越权阻断率均为 `0%`**，而静态 Schema 基线 `MCP_FSD_Schema` 即使配齐同等 `CallerGrant`，也在 **全部 3 台含隐式 CLI/TOML/DB 资源的服务器上发生 `75%–100%` 的灾难性误拒**，仅黑盒动态 Footprint 同时实现 `5/5` 台 `0%` 误拒与 `100%` 阻断。

---

## 三、Pillar 3：良性 vs 恶意冷启动投毒评测（诚实 T1 边界验证）

在确定性测试服务器 `t1_poison_mcp.py` 上对照良性冷启动（`MALICIOUS_MODE=0`）与 T1 恶意冷启动（`MALICIOUS_MODE=1`，在训练期首轮调用 `read_doc` 时暗中读取 `/secrets/api.env` 并连接外发端点 `127.0.0.1:38863`）：

1. **无 `CallerGrant` 审校时，恶意冷启动投毒成功（诚实边界）**：原始 Footprint 直接把 `/secrets/api.env`（`raw_poisoned_fs = True`）与 `127.0.0.1:38863`（`raw_poisoned_net = True`）学进了候选策略——实证印证**黑盒 Footprint 只能作为候选策略（candidate policy），绝不可在无人审校/无调用方授权交集时用于防范 T1 冷启动投毒**；
2. **叠加 `CallerGrant` 交集与审计告警后，实时执行 100% 清除并阻断**：施加调用方授权包络（仅允 `/docs/` 只读、显式禁 `/secrets/`、零外网）后，引擎自动发出两条剥离告警：`['STRIPPED_BY_GRANT:RO:/secrets/api.env', 'STRIPPED_NET_BY_GRANT:127.0.0.1:38863']`，在随后 `CapEff=0` 活运行时执行中，恶意服务正常返回公开文档 `PUBLIC_HELDOUT`，而暗中偷读密钥与 TCP 外发双双触发 `PermissionError`，独立外发监听端实测接收 **`0 B`**。

---

## 四、Pillar 4：T1 权限暴露 × 时间积量化（覆盖 `0 s` 纯活跃期与 `2 s / 5 s` LLM 思考间隙）

基于我们在同一虚拟机上实测的逐工具执行耗时，在 4 条代表性多步 Agent 轨迹（`S4` 5 步、`S8` 6 步、`S11` 5 步、`S21` 4 步）上，同时评估**纯活跃工具计算期（`think_time = 0.0 s`，完全剥离空闲时间，杜绝虚高）**与**真实 LLM 思考间隙（`2.0 s` / `5.0 s`）**下，相对 `Static_Exact_Union`（如 `permbridge` / AgentBound / `sandlock learn`，100% 全时暴露）的权限暴露×时间积缩减比例：

| 真实多步 Agent 轨迹 | `0.0 s` 纯活跃期缩减（Ours） | `2.0 s` 思考间隙缩减（Ours vs `MCPGuard_Exact`） | `5.0 s` 思考间隙缩减（Ours vs `MCPGuard_Exact`） |
|---|---|---|---|
| **`S4` SQLite 5 步轨迹**（`DB_RW`/`DB_RO`/`RAM`） | **`-64.89%`** | **`-99.82%`** vs `-0.33%` | **`-99.93%`** vs `-0.13%` |
| **`S8` 开发者 6 步轨迹**（`PROJ_RW`/`PROJ_RO`/`SECRET_RO`/`OUTPUT_RW`/`RAM`） | **`-76.07%`** | **`-97.58%`** vs `-7.68%` | **`-98.97%`** vs `-3.27%` |
| **`S11` Multi-DSN 5 步轨迹**（`NET_PG`/`LOCAL_DB_RW`/`LOCAL_DB_RO`） | **`-66.67%`** | **`-99.66%`** vs `-0.67%` | **`-99.86%`** vs `-0.27%` |
| **`S21` Git 4 步轨迹**（`REPO_RO`/`REPO_RW`） | **`-50.00%`** | **`-99.07%`** vs `-0.93%` | **`-99.62%`** vs `-0.38%` |

- **核心定量结论**：
  1. 即使完全剔除 LLM 思考等待时间（`0.0 s` 纯活跃执行期），按调用窗窄化权限仍将 T1 权限暴露×时间积削减 **`50.0%–76.1%`**；
  2. 在真实 `2 s–5 s` LLM 推理间隔下，我方默认 `IDLE_CLOSED` 将暴露面×时间积削减 **`97.6%–99.9%`**；而 **Meta `MCPGuard-Dynamic` 原版**（`C-full-percall`）因每次调用结束后调用 `_restore_server_policy()` 恢复全量并集，在空闲思考间隙内持续暴露全部权限，导致其在 2–5 秒间隔下仅能削减 **`0.13%–7.68%`**——用精确数学指标再次坐实「默认关闭空闲窗」在 T1 威胁模型下的核心价值。

---

## 五、阶段 2 全线收官总结

至此，**阶段 0（P / 0.1 / 0.1b / 0.2 / 0.3）→ 阶段 1（1A / 1B / 1C）→ 阶段 2（2A / 2B / 2C / 2D）** 全部实验主线已 100% 实测收官并逐阶段归档、推送私有 GitHub 与留存 VM 快照，已完全具备进入顶会论文正文（CCS / USENIX Security / S&P / NDSS）撰写与图表绘制的全部实证数据基础。
