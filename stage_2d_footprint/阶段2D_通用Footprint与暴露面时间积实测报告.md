# 阶段 2D：按工具留出集去噪评测、变更感知通用 Footprint 实跑对照与 T1 暴露面时间积报告（终校版 v6）

> **实测日期**：2026-12-11（UTC `12:58:05`） | **运行环境**：`ubuntu-26.04-stagep`（Ubuntu 26.04.1 LTS / Linux `7.0.0-48-generic` / Node v22.22.1 + Node v24.0.0 / Python 3.14.4 / PostgreSQL 18.7 / Redis 8.0.5，**全程非特权 `uid=1000`, `CapEff=0`**）  
> **冻结探针基线**：严格复用阶段 2B 冻结提交 `bd4dd5b` 的 [general_profiler.py](file:///f:/antigravity/mcp_sparse_activation/stage_2b_expansion/general_profiler.py)，**未针对任何 2D 留出服务器（`H1–H5`）修改一行去噪规则**。  
> **核心代码与原始数据**：[footprint_engine.py](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/footprint_engine.py) | [run_stage2d_suite.py](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/run_stage2d_suite.py) | [stage2d_results.json](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/stage2d_results.json) | [stage2d_run_v6.log](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/stage2d_run_v6.log)  
> **环境调整透明披露**：5 个全新留出服务器（`H1` `@gongrzhe/server-redis-mcp@1.0.0`、`H2` `@cyanheads/filesystem-mcp-server@1.0.4`、`H3` `mcp-server-sqlite-npx@0.8.0`、`H4` `sqlite-mcp-server==0.1.7`、`H5` `@modelcontextprotocol/server-puppeteer@2025.5.12`）全部零修改源码安装；仅 Python 包 `H4` 在独立 venv 固定 `mcp<2` 适配 Python 3.14，`H5` 传入官方 `ALLOW_DANGEROUS=true` 与本地 Chromium 路径（`--no-sandbox --disable-gpu`）。  
> **总验收状态**：**`ALL_PASSED = True`（退出码 `0`，耗时 `4m 27s`）**。

---

## 一、Pillar 1：按工具 `(tool, kind, resource)` 粒度去噪评测（5 个严格留出集含高噪声浏览器 + 4 组非同义反复压力测试）

本节在**严格按工具 `(tool, FS_RO|FS_RW|TCP, target)` 三元组粒度**下并列报告 **Precision / Recall / F1 / FP / FN**，覆盖两组独立测试集：
1. **组 A（5 个从未见过的严格留出服务器 `H1–H5`，探针冻结于 `bd4dd5b` 零调参）**：
   - `H1–H4`（4 个轻量清洁留出服务）：验证零调参下在工作区外 Redis TCP（`H1`）、Node FS（`H2`）、Node CLI SQLite（`H3`）与 Python 参数绑定 SQLite（`H4`）上**零误删（`Recall = 100%`）**；
   - **`H5`（`@modelcontextprotocol/server-puppeteer@2025.5.12`，高噪声留出 Chromium 浏览器服务）**：原生拉起 Chromium 产生 **`309` 项背景缓存/库/CDP 端口/外部 HTTPS 噪声**，且业务目标（`puppeteer_navigate -> TCP:127.0.0.1:PORT`）为**非工作区网络端点**，彻底消除工作区文件侧同义反复！
2. **组 B（4 组非同义反复压力场景 `NT1–NT4`）**：`NT1`（`S11` PG TCP vs SQLite FS 按工具跨模态归因）、`NT2`（`S8` 3 轮交集清除一次性后台 HTTPS）、`NT3`（`S7` 285 项 Chromium 噪声 + 工作区内自生成 `page-*.yml` 背景文件惩罚）、`NT4`（`S21` `git_commit` 读取工作区外 `$HOME/.gitconfig` 的诚实边界）。

### 1. 按工具粒度汇总表

| 评测组与方法 | `TP` | `FP` | `FN` | `Precision` | `Recall` | `F1` | 核心实测现象 |
|---|---|---|---|---|---|---|---|
| **组 A 清洁留出 `H1–H4`（`Raw` / `Gen2B`）** | `17` | `0` | `0` | `100.0%` | `100.0%` | `1.000` | 清洁服务自身无噪声，证实冻结探针零误伤 |
| **组 A 全量留出 `H1–H5`（含高噪声 `H5`，`Raw_No_Denoise`）** | `18` | `309` | `0` | `5.50%` | `100.0%` | `0.1043` | `H5` 拉起 Chromium 注入 `309` 项噪声（`H5` 单项 `P=0.32%`） |
| **组 A 全量留出 `H1–H5`（`Naive_Idle_Only`）** | `17` | `297` | **`1`** | `5.41%` | **`94.44%`** | `0.1023` | **在留出 `H5` 上真实误删业务端点 `puppeteer_navigate\|TCP\|127.0.0.1:54865`（`FN=1`）** |
| **组 A 全量留出 `H1–H5`（`Gen2B_SingleRun` 冻结单轮）** | **`18`** | `11` | **`0`** | **`62.07%`** | **`100.0%`** | **`0.7660`** | 零调参压掉 **`96.4%`** 噪声且保住 `127.0.0.1`（`FN=0`） |
| **组 A 全量留出 `H1–H5`（`Gen2B_MultiRun_Intersect`, $K=2$）** | **`18`** | **`3`** | **`0`** | **`85.71%`** | **`100.0%`** | **`0.9231`** | 多轮交集自动清除每次随机的本地 CDP 端口与瞬态连接，压掉 **`99.0%`** 噪声，仅余 2 个固定冷启外联 IP（3 条记录） |
| **组 B `NT1–NT3`（`Raw_No_Denoise`）** | `8` | `291` | `0` | `2.68%` | `100.0%` | `0.0522` | `S7` 285 项 Chromium 噪声 + `S8` 6 项噪声 |
| **组 B `NT1–NT3`（`Naive_Idle_Only`）** | `8` | `287` | `0` | `2.71%` | `100.0%` | `0.0528` | 无法处理工具窗内子运行时噪声 |
| **组 B `NT1–NT3`（`Gen2B_SingleRun`）** | `8` | `3` | `0` | `72.73%` | `100.0%` | `0.8421` | `S8` 2 项窗内后台 HTTPS + `S7` 工作区内 `page-*.yml` |
| **组 B `NT1–NT3`（`Gen2B_MultiRun_Intersect`, $K=3$）** | **`8`** | **`2`** | **`0`** | **`80.00%`** | **`100.0%`** | **`0.8889`** | 多轮交集将 `S8` 后台 FP 从 `2 -> 1`，余 1 项持久 GitHub 检查 + `S7` `page-*.yml` |

### 2. `NT4` 工作区外合法配置边界的诚实测量（`S21` `$HOME/.gitconfig`）
- 实测 `NT4_S21_non_ws_gitconfig`：**`gitconfig_observed_in_raw_commit = True`**，**`gitconfig_attributed_by_ws_denoiser = False`**。
- 诚实界定：工作区边界去噪器刻意将 `$HOME/.gitconfig` 划在动态工作区之外；在双层运行时中，只读用户/系统配置（`/usr`、`/etc`、`$HOME/.gitconfig`）由静态 Landlock RO 基线承担，动态 FUSE 窗口聚焦保护业务工作区数据。

---

## 二、Pillar 2：变更感知通用 Footprint 推断 + 真实无特权运行时（`CapEff=0`）留出输入实跑对照

[footprint_engine.py](file:///f:/antigravity/mcp_sparse_activation/stage_2d_footprint/footprint_engine.py) 将贡献 1（操作级 FUSE 只读）与贡献 3（黑盒资源足迹）打通：基于实际写/建系统调用（`files_written` 与 `-journal`/`.lock`/`.tmp` 工件）自动识别非写型 `O_RDWR` 打开（将 Python `S4` 与留出 Node.js `H3` 的 `read_query` 自动降权为 `RO:/data/app.db`），并对参数匹配路径自动提升为 `RO/RW:PARAM(arg)` 模板。

### 两个严格校准后的对照基线（零人为放大、零命名误导）
1. **`Whole-Process Exact Union (sandlock-learn-like)`**：忠实对照上游 `sandlock/crates/sandlock-cli/src/learn.rs`（仅记录训练期观测到的具体路径与固定 DB/网络端点，**彻底移除任何 `RW:/*` 放大**，显式拒绝授予 `/`），跨全进程工具与空闲窗共享同一静态并集；
2. **`Schema-Only Heuristic (+ 同款 CallerGrant)`**：纯黑盒 JSON Schema + 工具名动词启发式基线（零源码、零动态轨迹），并赋予与我方**完全相同的 `CallerGrant`**。注：原论文 `MCP-FSD`（`2610.22301v1`）依赖源码静态分析可发现 CLI/TOML 配置路径，故不将本黑盒启发式冠以 `MCP-FSD` 名称，而是在 Related Work 中做「源码依赖 vs 黑盒动态」定性对比。

### 五台未修改服务器（含 2 台严格留出服务 `H2`, `H3`）活运行时实测总表

> **贡献归属透明标注**：下表突出 Footprint 自身的两条核心收益——**① 相对 `Schema-Only Heuristic`，对隐式 CLI/TOML/DB 资源的零误拒（`FDR = 0%` vs `75%–100%`）；② 相对 `Whole-Process Exact Union`，对固定 DB/多源服务的按工具收窄（`Enf = 100%` vs `0%`）以及对参数化 FS 服务未见路径的泛化（`FDR = 0%` vs `100%`）**。而在 `S1`/`H2` 上阻断向 `/secrets/vault.env` 写入的功劳明确归属于调用方包络 **`CallerGrant`**（因此配齐同款 `CallerGrant` 的 `Schema-Only` 同样拦住该项）。

| 服务器（训练轮数 $K$） | Footprint 自动学得规则摘要 | **`Ours_Footprint + Grant` 留出误拒率 / 策略执行阻断** | **`Whole-Process Exact Union (sandlock-learn-like)` 留出误拒率 / 阻断** | **`Schema-Only Heuristic + Grant` 留出误拒率 / 阻断** |
|---|---|---|---|---|
| **`S4` `mcp-server-sqlite`** ($K=3$, $K=1$ 收敛) | `read_query -> RO:/data/app.db`；`write/create -> RW:/data/app.db*`；`append_insight -> RAM` | **`0.0%` / `100.0%`**（策略执行校验：`RO` 窗拦 `write_query`） | `0.0%` / **`0.0%`**（并集 `RW` 放行 `RO` 窗写盘） | **`75.0%`** / `100.0%`（Schema 无 `--db-path`） |
| **`S11` `dbhub` Multi-DSN** ($K=2$) | `execute_sql_pg -> NET:127.0.0.1:5432`；`execute_sql_sqlite -> RW:/sq/local.db*` | **`0.0%` / `100.0%`**（倒序全过；PG 窗拦写 SQLite） | `0.0%` / **`0.0%`**（并集放行跨源写） | **`100.0%`** / `100.0%`（Schema 无 TOML DSN） |
| **`S1` `server-filesystem`** ($K=2$) | `read_text_file -> RO:PARAM(path)`；`write_file -> RW:PARAM(path)` | **`0.0%` / `100.0%`**（未见嵌套路径全过；`Grant` 拦 `/secrets`） | **`100.0%`** / `100.0%`（仅记训练字面路径，未见路径全误拒！） | `0.0%` / `100.0%`（显式参数 + 同款 `Grant`） |
| **`H2` `@cyanheads/filesystem`（留出）** ($K=2$) | `read_file -> RO:PARAM(path)`；`write_file -> RW:PARAM(path)` | **`0.0%` / `100.0%`**（未见路径全过；`Grant` 拦 `/secrets`） | **`100.0%`** / `100.0%`（仅记训练字面路径，未见路径全误拒！） | `0.0%` / `100.0%`（显式参数 + 同款 `Grant`） |
| **`H3` `mcp-server-sqlite-npx`（留出 Node DB）** ($K=2$) | `read_query -> RO:/data/app.db`；`write/create -> RW:/data/app.db*` | **`0.0%` / `100.0%`**（自动 `O_RDWR -> RO` 拦 `write_query`） | `0.0%` / **`0.0%`**（并集 `RW` 放行 `RO` 窗写盘） | **`100.0%`** / `100.0%`（Schema 无 CLI DB 路径） |

---

## 三、Pillar 3：良性 vs 恶意冷启动投毒评测（诚实 T1 边界验证）

在确定性测试服务 `t1_poison_mcp.py` 上对比良性冷启动与 T1 恶意冷启动：
1. **无 `CallerGrant` 时，恶意冷启动成功投毒原始候选规则**：`raw_poisoned_fs = True`（`RO:/secrets/api.env`）、`raw_poisoned_net = True`（`127.0.0.1:33925`）——实证印证黑盒 Footprint **只是候选策略，不能单独防御 T1 冷启动投毒**；
2. **叠加 `CallerGrant` 交集与剥离告警后，活运行时 100% 清除并阻断**：引擎发出 `['STRIPPED_BY_GRANT:RO:/secrets/api.env', 'STRIPPED_NET_BY_GRANT:127.0.0.1:33925']`，随后 `CapEff=0` 实跑中正常返回 `PUBLIC_HELDOUT`、双双拦死偷读密钥与外发（外发监听端实测 **`0 B`**）。

---

## 四、Pillar 4：T1 权限暴露 × 时间积解析模型敏感性曲线（含 `MCPGuard_DenyIdle` 公平对照）

> **模型性质与假设显式声明**：本节为**基于 VM 实测各步执行耗时的解析模型**（并非独立端到端计时实验），采用各能力类**单位权重 $w(c) = 1.0$**。为避免单点思考时间夸大结论，下表给出跨 `think_time` $\in \{0, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0\}\text{ s}$ 的完整敏感性曲线，并显式并列 **`MCPGuard_DenyIdle`**（证明空闲期缩减源自「默认关闭空闲窗」这一语义——`MCPGuard` 将 `_restore_server_policy()` 默认值改为 deny-idle 即可获得同等暴露面积，而我们的差异落在零特权与存量 I/O 控制）。

### `S8`（6 步开发者轨迹，总活跃耗时 `1122.8 ms`）完整敏感性曲线（相对 `Static_Exact_Union` 缩减率）

| 方案 \ `think_time` | `0.0 s`（纯活跃期） | `0.25 s` | `0.5 s` | `1.0 s` | `2.0 s` | `5.0 s` | `10.0 s` |
|---|---|---|---|---|---|---|---|
| **`Ours_Windowed` (`CapEff=0`)** | **`-76.07%`** | **`-88.68%`** | **`-92.58%`** | **`-95.61%`** | **`-97.58%`** | **`-98.97%`** | **`-99.47%`** |
| **`MCPGuard_DenyIdle` (`root`, 修改空闲默认)** | `-76.07%` | `-88.68%` | `-92.58%` | `-95.61%` | `-97.58%` | `-98.97%` | `-99.47%` |
| **`MCPGuard_Exact` (`root`, 原版空闲恢复并集)** | `-76.07%` | `-36.00%` | `-23.58%` | `-13.95%` | `-7.68%` | `-3.27%` | `-1.67%` |

### 全部 4 条代表性多步轨迹关键切点汇总（`Ours / MCPGuard_DenyIdle` vs `MCPGuard_Exact`）

| 轨迹 | `0.0 s`（纯活跃按工具窄化） | `0.5 s` 思考间隙 | `2.0 s` 思考间隙 | `5.0 s` 思考间隙 |
|---|---|---|---|---|
| **`S4` SQLite 5 步** | **`-64.89%`** | `-99.29%` vs `-1.29%` | `-99.82%` vs `-0.33%` | `-99.93%` vs `-0.13%` |
| **`S8` 开发者 6 步** | **`-76.07%`** | `-92.58%` vs `-23.58%` | `-97.58%` vs `-7.68%` | `-98.97%` vs `-3.27%` |
| **`S11` Multi-DSN 5 步** | **`-66.67%`** | `-98.69%` vs `-2.62%` | `-99.66%` vs `-0.67%` | `-99.86%` vs `-0.27%` |
| **`S21` Git 4 步** | **`-50.00%`** | `-96.48%` vs `-3.52%` | `-99.07%` vs `-0.93%` | `-99.62%` vs `-0.38%` |

---

## 五、全实验阶段收官结论

至此，**阶段 0（P / 0.1 / 0.1b / 0.2 / 0.3）→ 阶段 1（1A / 1B / 1C）→ 阶段 2（2A / 2B / 2C / 2D 终校版 v6）** 全部实验与审稿人级自检/外审收口均已 100% 完成，所有数据、脚本、原始 JSON 与 VM 快照全部归档锁定，正式进入 **IEEE TDSC（CCF-A）顶刊级完整英文预印本（arXiv / Zenodo）撰写与高质量图表绘制阶段**。
