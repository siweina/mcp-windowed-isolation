# 阶段 P（原语预检）实验运行手册（顺序：`P.3 → P.2 → P.1`）

> 目录：`f:\antigravity\mcp_sparse_activation\stage_p\`  
> 目标机：Ubuntu 26.04.1 LTS（Linux 7.0.0，无 root、无 userns、无 `CAP_SYS_PTRACE` 默认配置）

---

## 一、P.3：Epoch 代理、四时点三字节指标、陈旧缓冲竞态与惰性重连（已在本地 Windows 跑通，也可在 Linux 复验）

```bash
python3 p3_epoch_proxy/p3_epoch_proxy.py
```

- 结果存档：`p3_epoch_proxy/p3_results.json`
- 本机实测已全部 PASS（8/8 用例），核心结论：
  - **静默跨窗复用**：`same_outer_conn=True`，`reconnects=0`，`admitted_during_suspended=0B`；
  - **挂起期客户端写熔断**：`admitted_during_suspended=0B`，`total_peer_received_post_close=0B`；
  - **心跳熔断 + 惰性重连 vs 事务连续性**：已提交数据 100% 保留且惰性重连成功（`0B` 心跳泄露）；未提交跨调用事务虽惰性重连成功，但 `COMMIT` 返回 `ERR_NO_ACTIVE_TX`（直接证明“连接重建成功 ≠ 事务无损”）；
  - **四时点拆解（Case 4）**：关窗前 `-2.014 ms` 准入的 `128B` 在关窗后 `+24.460 ms` 交付对端，关窗后 `+60.416 ms` 发起的未授权写 `0B` 准入、`0B` 交付；
  - **观测缺口竞态对比（Case 5A vs 5B）**：无预开窗 barrier 时，挂起期写入缓冲的 **`64B` 在重开窗口后泄露到对端**；加入同步非阻塞 pre-open barrier 后，在 Epoch 2 开启前即触发 `barrier_kill=1`，**泄露降至 `0B`**。

---

## 二、P.2：`libfuse3` 持久化活句柄 SQLite WAL + `mmap` + `fcntl` 锁实测（Ubuntu 26.04）

### 安装依赖（仅一次）
```bash
sudo apt-get update && sudo apt-get install -y build-essential pkg-config libfuse3-dev fuse3 strace
```

### 编译并运行（全程普通用户无 root！）
```bash
cd stage_p/p2_fuse_sqlite
make
python3 p2_test_harness.py
```
- 产出：`p2_fuse_sqlite/p2_results.json`
- 覆盖：同一 `open fd` 跨「允许→拒绝→允许」、`dup`/`sendfile`/子进程继承、`MAP_SHARED` 与驻留/未缺页 `MAP_PRIVATE`、POSIX `fcntl` 锁、**常驻单连接 SQLite WAL**（`mmap_size=0` vs `>0`、Fail-Fast `EACCES` 恢复检验、Hold-and-Resume 检验、`PRAGMA integrity_check`）以及 `--no-allow-mmap` 负对照。

---

## 三、P.1：默认 Yama/AppArmor 下 `pidfd_getfd` 代连 + 目的 IP 约束 + DNS 矩阵（Ubuntu 26.04）

### 编译并运行（全程普通用户无 root！）
```bash
cd stage_p/p1_unotify_dns
make
python3 p1_dns_matrix.py
```
- 产出：`p1_unotify_dns/p1_results.json`
- 覆盖：自动记录宿主机内核、`CapEff`、`ptrace_scope`、AppArmor 与 Landlock ABI；实测父进程 vs 兄弟进程 `pidfd_getfd()` + `O_NONBLOCK`/`EINPROGRESS`/`TCP_NODELAY`/`SO_KEEPALIVE` 保真、`SECCOMP_ADDFD_FLAG_SETFD` 退路、Landlock 仅按端口不校验目的 IP 的实证漏洞 vs `unotify connect` 补验 `127.0.0.1`、`openat("/etc/resolv.conf") + ADDFD` 注入，以及 6 类运行时 DNS 实测矩阵。
