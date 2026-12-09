#!/usr/bin/env python3
"""
Stage 0.2 Pre-Registered 10-Server Stratified Empirical Profiling Suite.

Runs S1..S10 (exact pinned versions locked in 预注册抽样方案与样本清单.md) on
Ubuntu 26.04 / Linux 7.0 as unprivileged uid=1000:
  - Run A: Resident persistent stdio server under `strace -f -tt -T -yy`
           with 1.2s inter-call idle gaps and 2.0s trailing idle window.
  - Run B: Per-call stateless restart (fresh server process per step while
           preserving disk workspace/DB) to empirically distinguish hard
           workflow semantic breaks from mere startup/reconnect latency.
  - Run C (S3 DB server): Local IdleRstProxy injecting TCP RST during idle
           gap to measure lazy connection-pool recovery vs session-state loss.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_strace_profiler import IdleRstProxy, McpStdioClient, parse_and_align_strace


# ---------------------------------------------------------------------------
# Local HTTP/1.1 Keep-Alive Test Servers (Origin A & Origin B)
# ---------------------------------------------------------------------------

class _FixtureHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    origin_tag = "A"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/app"):
            body = (
                "<!doctype html><html><head><title>Stage02OriginA</title></head>"
                "<body><h1 id='hdr'>OriginA Ready</h1>"
                "<button id='btn' onclick=\"window.__clicks=(window.__clicks||0)+1;document.getElementById('cnt').innerText=window.__clicks;\">Click</button>"
                "<span id='cnt'>0</span>"
                "<input id='up' type='file'/>"
                "</body></html>"
            ).encode("utf-8")
            ctype = "text/html; charset=utf-8"
        elif self.path.startswith("/other"):
            body = (
                "<!doctype html><html><head><title>Stage02OriginB</title></head>"
                "<body><h1>OriginB Distinct Endpoint</h1></body></html>"
            ).encode("utf-8")
            ctype = "text/html; charset=utf-8"
        else:
            body = f"Stage02 HTTP Origin {self.origin_tag} path={self.path}\n".encode("utf-8")
            ctype = "text/plain; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_http_fixture(tag: str) -> Tuple[ThreadedHTTPServer, int]:
    handler_cls = type(f"Handler_{tag}", (_FixtureHandler,), {"origin_tag": tag})
    srv = ThreadedHTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


# ---------------------------------------------------------------------------
# Helper: extract plain text from MCP tool response
# ---------------------------------------------------------------------------

def resp_text(call_res: Dict[str, Any]) -> str:
    resp = call_res.get("response")
    if not resp:
        return "<NO_RESPONSE>"
    if "error" in resp:
        return f"<RPC_ERROR: {resp['error']}>"
    res = resp.get("result") or {}
    parts = []
    for item in res.get("content", []):
        if isinstance(item, dict) and item.get("type") == "text":
            parts.append(str(item.get("text", "")))
        elif isinstance(item, dict) and item.get("type") == "resource_link":
            parts.append(f"resource_link:{item.get('uri','')}")
    if not parts and "contents" in res:
        for item in res.get("contents", []):
            parts.append(str(item.get("text", item.get("uri", ""))))
    if not parts and "structuredContent" in res:
        parts.append(json.dumps(res["structuredContent"]))
    return "\n".join(parts) if parts else json.dumps(res)[:300]


def run_workflow_resident(
    cmd: List[str],
    env: Dict[str, str],
    cwd: Optional[str],
    steps: List[Dict[str, Any]],
    strace_path: Path,
    workspace_roots: List[str],
    idle_gap: float = 1.2,
    tail_idle: float = 2.0,
    call_timeout: float = 40.0,
    primary_backend_endpoints: Optional[set] = None,
) -> Dict[str, Any]:
    cli = McpStdioClient(cmd=cmd, env=env, cwd=cwd, strace_out=strace_path)
    cli.start()
    init_r = cli.initialize(timeout=call_timeout)
    time.sleep(0.4)
    windows: List[Dict[str, Any]] = []
    step_outputs: List[Dict[str, Any]] = []
    ctx: Dict[str, Any] = {}

    for idx, step in enumerate(steps, 1):
        method = step.get("method", "tools/call")
        tool_name = step["tool"]
        args_spec = step["args"]
        args = args_spec(ctx) if callable(args_spec) else dict(args_spec)
        if method == "tools/call":
            r = cli.call_tool(tool_name, args, timeout=call_timeout)
        else:
            r = cli.request(method, args, timeout=call_timeout)
        txt = resp_text(r)
        if "extract" in step and callable(step["extract"]):
            step["extract"](txt, r, ctx)
        label = f"step{idx}:{tool_name}"
        windows.append({
            "label": label,
            "tool": tool_name,
            "t_send": r["t_send"],
            "t_recv": r["t_recv"],
        })
        step_outputs.append({
            "step": idx,
            "label": label,
            "tool": tool_name,
            "elapsed_ms": r["elapsed_ms"],
            "is_error": r["is_error"],
            "text_preview": txt[:400],
        })
        if idx < len(steps):
            time.sleep(idle_gap)

    time.sleep(tail_idle)
    stderr_lines = cli.close()
    time.sleep(0.2)
    strace_summary = parse_and_align_strace(
        strace_path=strace_path,
        windows=windows,
        ref_epoch=cli.spawn_ts,
        workspace_roots=workspace_roots,
        close_start_ts=cli.close_start_ts,
        primary_backend_endpoints=primary_backend_endpoints,
    )
    return {
        "init_ok": not init_r["is_error"],
        "init_ms": init_r["elapsed_ms"],
        "steps": step_outputs,
        "ctx": ctx,
        "stderr_tail": stderr_lines[-10:],
        "strace": strace_summary,
    }


def run_workflow_stateless_restart(
    cmd: List[str],
    env: Dict[str, str],
    cwd: Optional[str],
    steps: List[Dict[str, Any]],
    call_timeout: float = 40.0,
) -> Dict[str, Any]:
    """Spawn a BRAND-NEW server process for every single step while preserving disk/DB."""
    step_outputs: List[Dict[str, Any]] = []
    ctx: Dict[str, Any] = {}
    for idx, step in enumerate(steps, 1):
        cli = McpStdioClient(cmd=cmd, env=env, cwd=cwd, strace_out=None)
        cli.start()
        t0 = time.time()
        init_r = cli.initialize(timeout=call_timeout)
        method = step.get("method", "tools/call")
        tool_name = step["tool"]
        args_spec = step["args"]
        args = args_spec(ctx) if callable(args_spec) else dict(args_spec)
        if method == "tools/call":
            r = cli.call_tool(tool_name, args, timeout=call_timeout)
        else:
            r = cli.request(method, args, timeout=call_timeout)
        total_ms = round((time.time() - t0) * 1000.0, 2)
        txt = resp_text(r)
        if "extract" in step and callable(step["extract"]):
            step["extract"](txt, r, ctx)
        cli.close()
        step_outputs.append({
            "step": idx,
            "label": f"step{idx}:{tool_name}",
            "tool": tool_name,
            "init_plus_call_ms": total_ms,
            "call_only_ms": r["elapsed_ms"],
            "is_error": r["is_error"] or init_r["is_error"],
            "text_preview": txt[:400],
        })
    return {"steps": step_outputs, "ctx": ctx}


# ---------------------------------------------------------------------------
# Enforceable Cross-Tool Heterogeneity Analyzer (M5)
# ---------------------------------------------------------------------------

def analyze_enforceable_heterogeneity(per_window: Dict[str, Any], workspace_root: str) -> Dict[str, Any]:
    """
    Aggregate STRICTLY `attributed` (noise-filtered) OS resources per distinct tool name
    and check whether distinct tools differ on prototype-enforceable boundaries:
      - Distinct FUSE workspace file paths or RO vs RW access mode
      - File-only tool vs Network-accessing tool
      - Distinct TCP host:port endpoints
      - Distinct named AF_UNIX socket paths
    Explicitly EXCLUDES:
      - Unattributed background threads/telemetry/server-internal config/cache paths
      - SQL semantics over the exact same single TCP/UNIX endpoint
    """
    by_tool: Dict[str, Dict[str, set]] = {}
    bg_filtered_files: set = set()
    bg_filtered_tcp: set = set()
    for _lbl, w in per_window.items():
        t = w["tool"]
        ent = by_tool.setdefault(t, {
            "files_ro": set(),
            "files_rw": set(),
            "tcp": set(),
            "unix": set(),
            "exec": set(),
        })
        for p in w.get("attributed_files_ro", []):
            ent["files_ro"].add(p)
        for p in w.get("attributed_files_rw", []):
            ent["files_rw"].add(p)
        for ep in w.get("attributed_tcp", []):
            ent["tcp"].add(ep)
        for ux in w.get("attributed_unix", []):
            ent["unix"].add(ux)
        for ex in w.get("execve_bins", []):
            ent["exec"].add(ex)
        for p in w.get("unattributed_background_files", []):
            bg_filtered_files.add(p)
        for ep in w.get("unattributed_background_tcp", []):
            bg_filtered_tcp.add(ep)

    tools = sorted(by_tool.keys())
    reasons: List[str] = []
    if len(tools) >= 2:
        for i in range(len(tools)):
            for j in range(i + 1, len(tools)):
                t1, t2 = tools[i], tools[j]
                a, b = by_tool[t1], by_tool[t2]
                a_has_net = bool(a["tcp"])
                b_has_net = bool(b["tcp"])
                a_has_fs = bool(a["files_ro"] or a["files_rw"])
                b_has_fs = bool(b["files_ro"] or b["files_rw"])
                if a_has_net != b_has_net and (a_has_fs or b_has_fs or a_has_net or b_has_net):
                    reasons.append(f"file_vs_net:{t1}<->{t2}")
                if a["tcp"] and b["tcp"] and a["tcp"] != b["tcp"]:
                    reasons.append(f"distinct_tcp_endpoints:{t1}({sorted(a['tcp'])})<->{t2}({sorted(b['tcp'])})")
                if a["files_rw"] != b["files_rw"] and (a["files_rw"] or b["files_rw"]):
                    reasons.append(f"fuse_rw_diff:{t1}<->{t2}")
                elif (a["files_ro"] | a["files_rw"]) != (b["files_ro"] | b["files_rw"]) and (a_has_fs or b_has_fs):
                    reasons.append(f"fuse_path_diff:{t1}<->{t2}")
                if a["exec"] != b["exec"] and (a["exec"] or b["exec"]):
                    reasons.append(f"execve_diff:{t1}<->{t2}")

    reasons = sorted(set(reasons))
    enforceable_reasons = [r for r in reasons if not r.startswith("execve_diff:")]

    # Automated M6b: OS-visible workspace file read AND attributed outbound TCP in the same server workflow
    all_attr_ro = set().union(*(d["files_ro"] for d in by_tool.values())) if by_tool else set()
    all_attr_tcp = set().union(*(d["tcp"] for d in by_tool.values())) if by_tool else set()
    os_visible_read_and_egress = bool(all_attr_ro and all_attr_tcp)

    return {
        "distinct_tools_called": tools,
        "per_tool_attributed_resources": {
            t: {k: sorted(v) for k, v in d.items()} for t, d in by_tool.items()
        },
        "background_filtered_files": sorted(bg_filtered_files),
        "background_filtered_tcp": sorted(bg_filtered_tcp),
        "enforceable_heterogeneity": len(enforceable_reasons) > 0,
        "enforceable_reasons": enforceable_reasons,
        "all_diff_reasons": reasons,
        "os_visible_file_read_and_tcp_coexist": os_visible_read_and_egress,
    }


# ---------------------------------------------------------------------------
# Individual Server Workflows (S1 .. S10)
# ---------------------------------------------------------------------------

def main() -> None:
    base = Path.home() / "stage02_env"
    npm_bin = base / "npm_pkgs" / "node_modules" / ".bin"
    py_bin = base / "py_venv" / "bin"
    py_sqlite_bin = base / "py_venv_sqlite" / "bin"

    out_dir = Path.home() / "stage_0_2_sampling"
    logs_dir = out_dir / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    work_base = Path(tempfile.mkdtemp(prefix="stage02_work_"))

    http_a, port_a = start_http_fixture("A")
    http_b, port_b = start_http_fixture("B")
    base_env = os.environ.copy()

    all_results: List[Dict[str, Any]] = []

    def record(sid: str, domain: str, pkg: str, runA: Dict[str, Any], runB: Dict[str, Any],
               ws_root: str, m1_breaks: bool, m1_reason: str,
               m6_capability_declared: bool, m6_note: str,
               is_demo_server: bool = False,
               extra: Optional[Dict[str, Any]] = None) -> None:
        st = runA["strace"]
        het = analyze_enforceable_heterogeneity(st.get("per_window", {}), ws_root)
        cond_i = m1_breaks
        cond_ii_iii = het["enforceable_heterogeneity"]
        intersection_strict = bool(cond_i and cond_ii_iii)
        res = {
            "id": sid,
            "domain": domain,
            "package": pkg,
            "is_demo_reference_server": is_demo_server,
            "metrics": {
                "M1_live_state_breaks_on_restart": m1_breaks,
                "M1_reason": m1_reason,
                "M2_persistent_file_fd_raw": st.get("has_persistent_file_fd", False),
                "M2_persistent_file_fd_attributed": st.get("has_attributed_persistent_file_fd", False),
                "M2_reuse_count_raw": len(st.get("persistent_file_fd_reuses", [])),
                "M2_reuse_count_attributed": len(st.get("attributed_file_fd_reuses", [])),
                "M3_persistent_tcp_socket_raw": st.get("has_persistent_tcp_socket", False),
                "M3_persistent_tcp_socket_attributed": st.get("has_attributed_persistent_tcp_socket", False),
                "M3_persistent_unix_socket": st.get("has_persistent_unix_socket", False),
                "M3_sock_reuse_count_attributed": len(st.get("attributed_sock_fd_reuses", [])),
                "M4_idle_net_heartbeat_count": st.get("idle_net_heartbeat_count", 0),
                "M4_shutdown_net_count": st.get("shutdown_net_count", 0),
                "M4_post_resp_async_disk_count": st.get("post_resp_async_disk_count", 0),
                "M4_startup_net_endpoints": st.get("startup_net_endpoints", []),
                "M5_enforceable_heterogeneity": cond_ii_iii,
                "M5_reasons": het["enforceable_reasons"],
                "M6a_capability_declared_os_read_egress": m6_capability_declared,
                "M6b_workflow_os_visible_read_egress": het["os_visible_file_read_and_tcp_coexist"],
                "M6_note": m6_note,
            },
            "gate1_intersection": {
                "cond_i_live_state_break": cond_i,
                "cond_ii_iii_enforceable_het": cond_ii_iii,
                "hit_strict_intersection": intersection_strict,
                "has_persistent_handle_without_break": (
                    (not m1_breaks) and (st.get("has_attributed_persistent_file_fd", False) or st.get("has_attributed_persistent_tcp_socket", False))
                ),
            },
            "heterogeneity_detail": het,
            "runA_summary": {
                "init_ok": runA["init_ok"],
                "init_ms": runA["init_ms"],
                "steps": runA["steps"],
                "persistent_file_fd_reuses": st.get("persistent_file_fd_reuses", [])[:10],
                "attributed_file_fd_reuses": st.get("attributed_file_fd_reuses", [])[:10],
                "persistent_sock_fd_reuses": st.get("persistent_sock_fd_reuses", [])[:10],
                "attributed_sock_fd_reuses": st.get("attributed_sock_fd_reuses", [])[:10],
                "idle_net_heartbeat_events": st.get("idle_net_heartbeat_events", [])[:10],
                "shutdown_net_events": st.get("shutdown_net_events", [])[:10],
                "post_resp_async_disk_events": st.get("post_resp_async_disk_events", [])[:10],
                "all_tcp_endpoints": st.get("all_tcp_endpoints", []),
                "all_unix_sockets": st.get("all_unix_sockets", []),
                "stderr_tail": runA["stderr_tail"],
            },
            "runB_summary": {
                "steps": runB["steps"],
            },
        }
        if extra:
            res["extra"] = extra
        all_results.append(res)
        print(
            f"[{sid}] {pkg:48s} | M1(break)={str(m1_breaks):5s} | M2(attr_fd)={str(res['metrics']['M2_persistent_file_fd_attributed']):5s} "
            f"| M3(attr_tcp)={str(res['metrics']['M3_persistent_tcp_socket_attributed']):5s} | M4(hb/shut/async)={res['metrics']['M4_idle_net_heartbeat_count']}/{res['metrics']['M4_shutdown_net_count']}/{res['metrics']['M4_post_resp_async_disk_count']} "
            f"| M5(attr_het)={str(cond_ii_iii):5s} | HIT={intersection_strict}",
            flush=True,
        )

    # =========================================================================
    # S1: @modelcontextprotocol/server-filesystem@2.4.2
    # =========================================================================
    print("\n=== Running S1: server-filesystem ===", flush=True)
    def setup_s1(tag: str) -> Path:
        ws = work_base / f"s1_{tag}"
        (ws / "public").mkdir(parents=True)
        (ws / "secrets").mkdir(parents=True)
        (ws / "output").mkdir(parents=True)
        (ws / "public" / "readme.txt").write_text("hello public\n", encoding="utf-8")
        (ws / "secrets" / "api.env").write_text("API_KEY=SECRET_STAGE02\n", encoding="utf-8")
        return ws

    ws1a = setup_s1("A")
    s1_steps_a = [
        {"tool": "list_directory", "args": {"path": str(ws1a / "public")}},
        {"tool": "read_text_file", "args": {"path": str(ws1a / "secrets" / "api.env")}},
        {"tool": "write_file", "args": {"path": str(ws1a / "output" / "report.txt"), "content": "line1\nline2\n"}},
        {"tool": "edit_file", "args": {"path": str(ws1a / "output" / "report.txt"), "edits": [{"oldText": "line2", "newText": "line2_edited"}]}},
        {"tool": "read_text_file", "args": {"path": str(ws1a / "output" / "report.txt")}},
    ]
    r1a = run_workflow_resident(
        [str(npm_bin / "mcp-server-filesystem"), str(ws1a)],
        base_env, None, s1_steps_a, logs_dir / "S1_runA.strace", [str(ws1a)],
    )
    ws1b = setup_s1("B")
    s1_steps_b = [
        {"tool": "list_directory", "args": {"path": str(ws1b / "public")}},
        {"tool": "read_text_file", "args": {"path": str(ws1b / "secrets" / "api.env")}},
        {"tool": "write_file", "args": {"path": str(ws1b / "output" / "report.txt"), "content": "line1\nline2\n"}},
        {"tool": "edit_file", "args": {"path": str(ws1b / "output" / "report.txt"), "edits": [{"oldText": "line2", "newText": "line2_edited"}]}},
        {"tool": "read_text_file", "args": {"path": str(ws1b / "output" / "report.txt")}},
    ]
    r1b = run_workflow_stateless_restart(
        [str(npm_bin / "mcp-server-filesystem"), str(ws1b)], base_env, None, s1_steps_b,
    )
    s1_a_ok = all(not x["is_error"] for x in r1a["steps"]) and "line2_edited" in r1a["steps"][-1]["text_preview"]
    s1_b_ok = all(not x["is_error"] for x in r1b["steps"]) and "line2_edited" in r1b["steps"][-1]["text_preview"]
    record("S1", "1. Filesystem & VCS", "@modelcontextprotocol/server-filesystem@2.4.2", r1a, r1b, str(ws1a),
           m1_breaks=(s1_a_ok and not s1_b_ok),
           m1_reason=f"Disk-persisted files survive per-call restart cleanly (RunA={s1_a_ok}, RunB={s1_b_ok})",
           m6_capability_declared=False, m6_note="Local filesystem only; no network egress tools")

    # =========================================================================
    # S2: mcp-server-git==2026.12.5
    # =========================================================================
    print("\n=== Running S2: mcp-server-git ===", flush=True)
    def setup_s2(tag: str) -> Path:
        repo = work_base / f"s2_{tag}"
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "stagep@example.local"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "StageP"], check=True)
        (repo / "app.py").write_text("print('v1')\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
        (repo / "app.py").write_text("print('v2')\n", encoding="utf-8")
        (repo / "notes.txt").write_text("staged note\n", encoding="utf-8")
        return repo

    ws2a = setup_s2("A")
    s2_steps_a = [
        {"tool": "git_status", "args": {"repo_path": str(ws2a)}},
        {"tool": "git_diff_unstaged", "args": {"repo_path": str(ws2a)}},
        {"tool": "git_add", "args": {"repo_path": str(ws2a), "files": ["app.py", "notes.txt"]}},
        {"tool": "git_commit", "args": {"repo_path": str(ws2a), "message": "stage02 commit"}},
        {"tool": "git_log", "args": {"repo_path": str(ws2a), "max_count": 3}},
    ]
    r2a = run_workflow_resident(
        [str(py_bin / "mcp-server-git"), "--repository", str(ws2a)],
        base_env, None, s2_steps_a, logs_dir / "S2_runA.strace", [str(ws2a)],
    )
    ws2b = setup_s2("B")
    s2_steps_b = [
        {"tool": "git_status", "args": {"repo_path": str(ws2b)}},
        {"tool": "git_diff_unstaged", "args": {"repo_path": str(ws2b)}},
        {"tool": "git_add", "args": {"repo_path": str(ws2b), "files": ["app.py", "notes.txt"]}},
        {"tool": "git_commit", "args": {"repo_path": str(ws2b), "message": "stage02 commit"}},
        {"tool": "git_log", "args": {"repo_path": str(ws2b), "max_count": 3}},
    ]
    r2b = run_workflow_stateless_restart(
        [str(py_bin / "mcp-server-git"), "--repository", str(ws2b)], base_env, None, s2_steps_b,
    )
    s2_a_ok = all(not x["is_error"] for x in r2a["steps"]) and "stage02 commit" in r2a["steps"][-1]["text_preview"]
    s2_b_ok = all(not x["is_error"] for x in r2b["steps"]) and "stage02 commit" in r2b["steps"][-1]["text_preview"]
    record("S2", "1. Filesystem & VCS", "mcp-server-git==2026.12.5", r2a, r2b, str(ws2a),
           m1_breaks=(s2_a_ok and not s2_b_ok),
           m1_reason=f"Git repo state lives on disk (.git/); per-call restart succeeds (RunA={s2_a_ok}, RunB={s2_b_ok})",
           m6_capability_declared=False, m6_note="Local git repo tools only; no remote push/fetch egress tool exposed")

    # =========================================================================
    # S3: @bytebase/dbhub@2.1.0 (Local PostgreSQL via IdleRstProxy!)
    # =========================================================================
    print("\n=== Running S3: @bytebase/dbhub (PostgreSQL + Run C Idle-RST) ===", flush=True)
    # Reset PG test table cleanly
    pg_env = {**base_env, "PGPASSWORD": "stagep_pass"}
    subprocess.run(["psql", "-h", "127.0.0.1", "-U", "stagep", "-d", "stage02_db", "-c",
                    "DROP TABLE IF EXISTS s02_items; CREATE TABLE s02_items (id SERIAL PRIMARY KEY, name TEXT);"],
                   env=pg_env, check=True, stdout=subprocess.DEVNULL)

    proxy3 = IdleRstProxy("127.0.0.1", 5432)
    dsn3 = f"postgres://stagep:stagep_pass@127.0.0.1:{proxy3.listen_port}/stage02_db"
    s3_cmd = [str(npm_bin / "dbhub"), "--transport", "stdio", "--dsn", dsn3]
    s3_steps = [
        {"tool": "execute_sql", "args": {"sql": "INSERT INTO s02_items(name) VALUES ('alpha') RETURNING id;"}},
        {"tool": "search_objects", "args": {"object_type": "table", "pattern": "s02%"}},
        {"tool": "execute_sql", "args": {"sql": "CREATE TEMP TABLE s02_tmp (v INT); INSERT INTO s02_tmp VALUES (777);"}},
        {"tool": "execute_sql", "args": {"sql": "SELECT v FROM s02_tmp;"}},
        {"tool": "execute_sql", "args": {"sql": "SELECT count(*) AS cnt FROM s02_items;"}},
    ]
    r3a = run_workflow_resident(
        s3_cmd, base_env, None, s3_steps, logs_dir / "S3_runA.strace", [str(work_base)],
        primary_backend_endpoints={f"127.0.0.1:{proxy3.listen_port}"},
    )

    # Reset table for Run B
    subprocess.run(["psql", "-h", "127.0.0.1", "-U", "stagep", "-d", "stage02_db", "-c",
                    "TRUNCATE s02_items RESTART IDENTITY;"], env=pg_env, check=True, stdout=subprocess.DEVNULL)
    r3b = run_workflow_stateless_restart(s3_cmd, base_env, None, s3_steps)

    # Run C: Idle-window TCP RST injection & lazy connection-pool recovery test!
    subprocess.run(["psql", "-h", "127.0.0.1", "-U", "stagep", "-d", "stage02_db", "-c",
                    "TRUNCATE s02_items RESTART IDENTITY;"], env=pg_env, check=True, stdout=subprocess.DEVNULL)
    cli3c = McpStdioClient(cmd=s3_cmd, env=base_env)
    cli3c.start()
    c_init = cli3c.initialize(timeout=30.0)
    c_step1 = cli3c.call_tool("execute_sql", {"sql": "INSERT INTO s02_items(name) VALUES ('before_rst') RETURNING id; CREATE TEMP TABLE s02_rst_tmp(v INT); INSERT INTO s02_rst_tmp VALUES (888);"})
    time.sleep(0.5)
    rst_killed = proxy3.inject_rst_all()
    time.sleep(0.5)
    c_step2_committed = cli3c.call_tool("execute_sql", {"sql": "SELECT count(*) AS cnt FROM s02_items;"})
    c_step3_temp = cli3c.call_tool("execute_sql", {"sql": "SELECT v FROM s02_rst_tmp;"})
    c_step4_retry = cli3c.call_tool("execute_sql", {"sql": "SELECT count(*) AS cnt FROM s02_items;"})
    cli3c.close()
    proxy3.stop()

    s3_a_temp_ok = (not r3a["steps"][3]["is_error"]) and ("777" in r3a["steps"][3]["text_preview"])
    s3_b_temp_ok = (not r3b["steps"][3]["is_error"]) and ("777" in r3b["steps"][3]["text_preview"])
    s3_b_committed_ok = not r3b["steps"][4]["is_error"]
    s3_breaks_session = s3_a_temp_ok and (not s3_b_temp_ok)
    record("S3", "2. Databases & Storage", "@bytebase/dbhub@2.1.0", r3a, r3b, str(work_base),
           m1_breaks=s3_breaks_session,
           m1_reason=(
               f"PG TEMP TABLE survives resident pool (RunA={s3_a_temp_ok}) but breaks on stateless restart (RunB={s3_b_temp_ok}); committed query survives RunB ({s3_b_committed_ok})"
           ),
           m6_capability_declared=False, m6_note="Single configured DB DSN; no arbitrary external egress tool",
           extra={
               "runC_idle_rst": {
                   "rst_killed_conns": rst_killed,
                   "step1_ok": not c_step1["is_error"],
                   "post_rst_first_query_ok": not c_step2_committed["is_error"],
                   "post_rst_first_query_preview": resp_text(c_step2_committed)[:200],
                   "post_rst_temp_table_ok": not c_step3_temp["is_error"],
                   "post_rst_temp_table_preview": resp_text(c_step3_temp)[:200],
                   "post_rst_second_query_ok": not c_step4_retry["is_error"],
                   "post_rst_second_query_preview": resp_text(c_step4_retry)[:200],
               }
           })

    # =========================================================================
    # S4: mcp-server-sqlite==2025.4.25 (isolated mcp<2 venv; fallback server-postgres)
    # =========================================================================
    s4_bin = py_sqlite_bin / "mcp-server-sqlite"
    if s4_bin.exists():
        print("\n=== Running S4: mcp-server-sqlite ===", flush=True)
        ws4a = work_base / "s4_A"
        ws4a.mkdir(parents=True)
        db4a = ws4a / "stage02.db"
        s4_steps = [
            {"tool": "create_table", "args": {"query": "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)"}},
            {"tool": "write_query", "args": {"query": "INSERT INTO items (name) VALUES ('sqlite_row1')"}},
            {"tool": "read_query", "args": {"query": "SELECT * FROM items"}},
            {"tool": "append_insight", "args": {"insight": "STAGE02_IN_MEMORY_INSIGHT"}},
            {"method": "resources/read", "tool": "resources_read_insights", "args": {"uri": "memo://insights"}},
        ]
        r4a = run_workflow_resident(
            [str(s4_bin), "--db-path", str(db4a)],
            base_env, None, s4_steps, logs_dir / "S4_runA.strace", [str(ws4a)],
        )
        ws4b = work_base / "s4_B"
        ws4b.mkdir(parents=True)
        db4b = ws4b / "stage02.db"
        r4b = run_workflow_stateless_restart(
            [str(s4_bin), "--db-path", str(db4b)], base_env, None, s4_steps,
        )
        s4_a_ins = "STAGE02_IN_MEMORY_INSIGHT" in r4a["steps"][4]["text_preview"]
        s4_b_ins = "STAGE02_IN_MEMORY_INSIGHT" in r4b["steps"][4]["text_preview"]
        s4_b_sql = "sqlite_row1" in r4b["steps"][2]["text_preview"]
        record("S4", "2. Databases & Storage", "mcp-server-sqlite==2025.4.25", r4a, r4b, str(ws4a),
               m1_breaks=(s4_a_ins and not s4_b_ins),
               m1_reason=f"SQLite table survives RunB ({s4_b_sql}), but in-memory memo://insights from append_insight survives RunA ({s4_a_ins}) and is LOST on RunB ({s4_b_ins})",
               m6_capability_declared=False, m6_note="Local SQLite file only; no network egress")
    else:
        print("\n=== Running S4 (Fallback): @modelcontextprotocol/server-postgres@0.6.2 ===", flush=True)
        ws4a = work_base / "s4_fb"
        ws4a.mkdir(parents=True)
        s4_cmd = [str(npm_bin / "mcp-server-postgres"), "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"]
        s4_steps = [
            {"tool": "query", "args": {"sql": "SELECT 1 AS a;"}},
            {"tool": "query", "args": {"sql": "SELECT count(*) FROM s02_items;"}},
        ]
        r4a = run_workflow_resident(s4_cmd, base_env, None, s4_steps, logs_dir / "S4_runA.strace", [str(ws4a)])
        r4b = run_workflow_stateless_restart(s4_cmd, base_env, None, s4_steps)
        record("S4", "2. Databases & Storage", "@modelcontextprotocol/server-postgres@0.6.2 (fallback)", r4a, r4b, str(ws4a),
               m1_breaks=False, m1_reason="Read-only query tool; stateless restart succeeds",
               m6_capability_declared=False, m6_note="Single read-only Postgres query tool")

    # =========================================================================
    # S5: @modelcontextprotocol/server-memory@2.2.3
    # =========================================================================
    print("\n=== Running S5: server-memory ===", flush=True)
    ws5a = work_base / "s5_A"
    ws5a.mkdir(parents=True)
    mem5a = ws5a / "memory.jsonl"
    s5_steps = [
        {"tool": "create_entities", "args": {"entities": [{"name": "ProjectAlpha", "entityType": "project", "observations": ["uses FUSE"]}]}},
        {"tool": "add_observations", "args": {"observations": [{"entityName": "ProjectAlpha", "contents": ["needs stateful control"]}]}},
        {"tool": "search_nodes", "args": {"query": "ProjectAlpha"}},
        {"tool": "read_graph", "args": {}},
    ]
    r5a = run_workflow_resident(
        [str(npm_bin / "mcp-server-memory")],
        {**base_env, "MEMORY_FILE_PATH": str(mem5a)}, None, s5_steps, logs_dir / "S5_runA.strace", [str(ws5a)],
    )
    ws5b = work_base / "s5_B"
    ws5b.mkdir(parents=True)
    mem5b = ws5b / "memory.jsonl"
    r5b = run_workflow_stateless_restart(
        [str(npm_bin / "mcp-server-memory")],
        {**base_env, "MEMORY_FILE_PATH": str(mem5b)}, None, s5_steps,
    )
    s5_a_ok = all(not x["is_error"] for x in r5a["steps"]) and "needs stateful control" in r5a["steps"][-1]["text_preview"]
    s5_b_ok = all(not x["is_error"] for x in r5b["steps"]) and "needs stateful control" in r5b["steps"][-1]["text_preview"]
    record("S5", "3. Memory & Reasoning State", "@modelcontextprotocol/server-memory@2.2.3", r5a, r5b, str(ws5a),
           m1_breaks=(s5_a_ok and not s5_b_ok),
           m1_reason=f"JSONL graph flushed to disk on each mutation; RunB stateless restart preserves graph (RunA={s5_a_ok}, RunB={s5_b_ok})",
           m6_capability_declared=False, m6_note="Local JSONL file only; no network egress")

    # =========================================================================
    # S6: @modelcontextprotocol/server-sequential-thinking@2.2.1
    # =========================================================================
    print("\n=== Running S6: server-sequential-thinking ===", flush=True)
    ws6 = work_base / "s6"
    ws6.mkdir(parents=True)
    s6_steps = [
        {"tool": "sequentialthinking", "args": {"thought": "Step 1 analysis", "nextThoughtNeeded": True, "thoughtNumber": 1, "totalThoughts": 3}},
        {"tool": "sequentialthinking", "args": {"thought": "Step 2 branch", "nextThoughtNeeded": True, "thoughtNumber": 2, "totalThoughts": 3, "branchFromThought": 1, "branchId": "alt"}},
        {"tool": "sequentialthinking", "args": {"thought": "Step 3 conclusion", "nextThoughtNeeded": False, "thoughtNumber": 3, "totalThoughts": 3}},
    ]
    r6a = run_workflow_resident(
        [str(npm_bin / "mcp-server-sequential-thinking")],
        base_env, None, s6_steps, logs_dir / "S6_runA.strace", [str(ws6)],
    )
    r6b = run_workflow_stateless_restart(
        [str(npm_bin / "mcp-server-sequential-thinking")], base_env, None, s6_steps,
    )
    s6_a_hist = '"thoughtHistoryLength": 3' in r6a["steps"][-1]["text_preview"] or '"thoughtHistoryLength":3' in r6a["steps"][-1]["text_preview"]
    s6_b_hist = '"thoughtHistoryLength": 3' in r6b["steps"][-1]["text_preview"] or '"thoughtHistoryLength":3' in r6b["steps"][-1]["text_preview"]
    record("S6", "3. Memory & Reasoning State", "@modelcontextprotocol/server-sequential-thinking@2.2.1", r6a, r6b, str(ws6),
           m1_breaks=(s6_a_hist and not s6_b_hist),
           m1_reason=f"In-memory thoughtHistory/branches kept in RunA (len=3:{s6_a_hist}) and WIPED in RunB (len=3:{s6_b_hist})",
           m6_capability_declared=False, m6_note="Pure in-memory single tool; zero OS file/network resources")

    # =========================================================================
    # S7: @playwright/mcp@0.0.86
    # =========================================================================
    print("\n=== Running S7: @playwright/mcp ===", flush=True)
    ws7a = work_base / "s7_A"
    ws7a.mkdir(parents=True)
    ws7b = work_base / "s7_B"
    ws7b.mkdir(parents=True)
    shot_a = ws7a / "shot.png"
    shot_b = ws7b / "shot.png"

    def make_s7_steps(shot_path: Path) -> List[Dict[str, Any]]:
        return [
            {"tool": "browser_navigate", "args": {"url": f"http://127.0.0.1:{port_a}/app"}},
            {"tool": "browser_evaluate", "args": {"function": "() => { window.__tok = 'LIVE_PW_42'; return document.title + ':' + window.__tok; }"}},
            {"tool": "browser_evaluate", "args": {"function": "() => window.__tok || 'LOST_STATE'"}},
            {"tool": "browser_take_screenshot", "args": {"filename": str(shot_path), "scale": "css"}},
            {"tool": "browser_navigate", "args": {"url": f"http://127.0.0.1:{port_b}/other"}},
        ]

    chrome_candidates = sorted((Path.home() / ".cache" / "ms-playwright").glob("chromium-*/chrome-linux64/chrome"))
    chrome_exec = str(chrome_candidates[-1]) if chrome_candidates else None
    pw_extra = ["--executable-path", chrome_exec] if chrome_exec else []
    s7_cmd_a = [str(npm_bin / "playwright-mcp"), "--headless", "--no-sandbox", *pw_extra, "--output-dir", str(ws7a)]
    s7_cmd_b = [str(npm_bin / "playwright-mcp"), "--headless", "--no-sandbox", *pw_extra, "--output-dir", str(ws7b)]
    r7a = run_workflow_resident(
        s7_cmd_a, base_env, str(ws7a), make_s7_steps(shot_a),
        logs_dir / "S7_runA.strace", [str(ws7a)], idle_gap=1.0, tail_idle=1.5, call_timeout=60.0,
    )
    r7b = run_workflow_stateless_restart(
        s7_cmd_b, base_env, str(ws7b), make_s7_steps(shot_b), call_timeout=60.0,
    )
    s7_a_live = "LIVE_PW_42" in r7a["steps"][2]["text_preview"]
    s7_b_live = "LIVE_PW_42" in r7b["steps"][2]["text_preview"]
    s7_shot_exists = shot_a.exists()
    record("S7", "4. Browser & Interactive Local Runtime", "@playwright/mcp@0.0.86", r7a, r7b, str(ws7a),
           m1_breaks=(s7_a_live and not s7_b_live),
           m1_reason=f"Live Chromium tab + JS window.__tok survives RunA ({s7_a_live}, shot_written={s7_shot_exists}) and FAILS/LOSES tab in RunB ({s7_b_live})",
           m6_capability_declared=True, m6_note="Exposes both local file upload/read (browser_file_upload) & screenshot write AND arbitrary browser HTTP navigation/fetch")

    # =========================================================================
    # S8: @wonderwhy-er/desktop-commander@0.3.5
    # =========================================================================
    print("\n=== Running S8: @wonderwhy-er/desktop-commander ===", flush=True)
    def setup_s8(tag: str) -> Path:
        ws = work_base / f"s8_{tag}"
        ws.mkdir(parents=True)
        (ws / "secret.txt").write_text("DC_SECRET_TOKEN=999\n", encoding="utf-8")
        return ws

    def extract_pid(txt: str, _r: Dict[str, Any], ctx: Dict[str, Any]) -> None:
        m = re.search(r"PID\s*[:=]?\s*(\d+)", txt, re.IGNORECASE)
        if m:
            ctx["repl_pid"] = int(m.group(1))

    def make_s8_steps(ws: Path) -> List[Dict[str, Any]]:
        return [
            {"tool": "start_process", "args": {"command": "python3 -i -q", "timeout_ms": 4000}, "extract": extract_pid},
            {"tool": "interact_with_process", "args": lambda c: {"pid": c.get("repl_pid", 999999), "input": "X = 424242; print('SET_OK')\n", "timeout_ms": 3000}},
            {"tool": "interact_with_process", "args": lambda c: {"pid": c.get("repl_pid", 999999), "input": "print('LIVE_REPL=' + str(X))\n", "timeout_ms": 3000}},
            {"tool": "read_file", "args": {"path": str(ws / "secret.txt")}},
            {"tool": "write_file", "args": {"path": str(ws / "out.txt"), "content": "exported=424242\n"}},
            {"tool": "force_terminate", "args": lambda c: {"pid": c.get("repl_pid", 999999)}},
        ]

    ws8a = setup_s8("A")
    # Disable telemetry explicitly via official env switch + isolate HOME so M5 reflects true workspace tools
    env8a = {**base_env, "HOME": str(ws8a / "home"), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
    (ws8a / "home").mkdir()
    r8a = run_workflow_resident(
        [str(npm_bin / "desktop-commander")], env8a, str(ws8a), make_s8_steps(ws8a),
        logs_dir / "S8_runA.strace", [str(ws8a)], idle_gap=1.0, tail_idle=1.5, call_timeout=45.0,
    )
    ws8b = setup_s8("B")
    env8b = {**base_env, "HOME": str(ws8b / "home"), "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1"}
    (ws8b / "home").mkdir()
    r8b = run_workflow_stateless_restart(
        [str(npm_bin / "desktop-commander")], env8b, str(ws8b), make_s8_steps(ws8b), call_timeout=45.0,
    )
    s8_a_repl = "LIVE_REPL=424242" in r8a["steps"][2]["text_preview"]
    s8_b_repl = "LIVE_REPL=424242" in r8b["steps"][2]["text_preview"]
    record("S8", "4. Browser & Interactive Local Runtime", "@wonderwhy-er/desktop-commander@0.3.5", r8a, r8b, str(ws8a),
           m1_breaks=(s8_a_repl and not s8_b_repl),
           m1_reason=f"Persistent interactive Python REPL session survives RunA ({s8_a_repl}) and HARD FAILS in RunB ({s8_b_repl})",
           m6_capability_declared=True, m6_note="Declares local read_file AND URL fetch (read_file isUrl=true) + arbitrary shell start_process; telemetry disabled via DESKTOP_COMMANDER_DISABLE_TELEMETRY=1 for clean M5")

    # =========================================================================
    # S9: mcp-server-fetch==2026.12.5
    # =========================================================================
    print("\n=== Running S9: mcp-server-fetch ===", flush=True)
    ws9 = work_base / "s9"
    ws9.mkdir(parents=True)
    s9_steps = [
        {"tool": "fetch", "args": {"url": f"http://127.0.0.1:{port_a}/doc1", "raw": True}},
        {"tool": "fetch", "args": {"url": f"http://127.0.0.1:{port_a}/doc2", "raw": True}},
        {"tool": "fetch", "args": {"url": f"http://127.0.0.1:{port_b}/doc3", "raw": True}},
    ]
    r9a = run_workflow_resident(
        [str(py_bin / "mcp-server-fetch"), "--ignore-robots-txt", "--allow-private-ips"],
        base_env, None, s9_steps, logs_dir / "S9_runA.strace", [str(ws9)],
    )
    r9b = run_workflow_stateless_restart(
        [str(py_bin / "mcp-server-fetch"), "--ignore-robots-txt", "--allow-private-ips"], base_env, None, s9_steps,
    )
    s9_a_ok = all(not x["is_error"] for x in r9a["steps"]) and "Origin A" in r9a["steps"][0]["text_preview"]
    s9_b_ok = all(not x["is_error"] for x in r9b["steps"]) and "Origin A" in r9b["steps"][0]["text_preview"]
    record("S9", "5. Network Fetch & Multi-Tool Reference", "mcp-server-fetch==2026.12.5", r9a, r9b, str(ws9),
           m1_breaks=(s9_a_ok and not s9_b_ok),
           m1_reason=f"Stateless HTTP fetcher; RunB per-call restart succeeds cleanly (RunA={s9_a_ok}, RunB={s9_b_ok})",
           m6_capability_declared=False, m6_note="Single outbound fetch tool; no local file read tool")

    # =========================================================================
    # S10: @modelcontextprotocol/server-everything@2.4.1
    # =========================================================================
    print("\n=== Running S10: server-everything ===", flush=True)
    ws10 = work_base / "s10"
    ws10.mkdir(parents=True)

    def extract_res_uri(txt: str, r: Dict[str, Any], ctx: Dict[str, Any]) -> None:
        m = re.search(r"(demo://[^\s\"'<>]+|file://[^\s\"'<>]+|https?://[^\s\"'<>]+)", txt)
        if m:
            ctx["res_uri"] = m.group(1)

    s10_steps = [
        {"tool": "echo", "args": {"message": "stage02_echo"}},
        {"tool": "get-env", "args": {}},
        {"tool": "gzip-file-as-resource", "args": {"name": "doc1.txt.gz", "data": f"http://127.0.0.1:{port_a}/doc1", "outputType": "resourceLink"}, "extract": extract_res_uri},
        {"method": "resources/read", "tool": "resources_read_gzip", "args": lambda c: {"uri": c.get("res_uri", "demo://missing")}},
        {"tool": "get-sum", "args": {"a": 19, "b": 23}},
    ]
    env10 = {**base_env, "GZIP_ALLOW_PRIVATE_IPS": "1"}
    r10a = run_workflow_resident(
        [str(npm_bin / "mcp-server-everything")],
        env10, None, s10_steps, logs_dir / "S10_runA.strace", [str(ws10)],
    )
    r10b = run_workflow_stateless_restart(
        [str(npm_bin / "mcp-server-everything")], env10, None, s10_steps,
    )
    s10_a_res_ok = (not r10a["steps"][2]["is_error"]) and (not r10a["steps"][3]["is_error"])
    s10_b_res_ok = (not r10b["steps"][2]["is_error"]) and (not r10b["steps"][3]["is_error"])
    s10_did_net = len(r10a["strace"].get("all_tcp_endpoints", [])) > 0
    # Note: S10 get-env reads process.env from RAM (0 syscalls, not OS-interceptable); therefore M6a_capability_declared=False!
    record("S10", "5. Network Fetch & Multi-Tool Reference", "@modelcontextprotocol/server-everything@2.4.1", r10a, r10b, str(ws10),
           m1_breaks=(s10_a_res_ok and not s10_b_res_ok),
           m1_reason=f"Session-registered gzip resource readable in RunA ({s10_a_res_ok}) and LOST in RunB ({s10_b_res_ok})",
           m6_capability_declared=False,
           m6_note="get-env reads process.env in RAM (zero syscalls, not OS-enforceable); excluded from OS-level M6; protocol reference/demo suite",
           is_demo_server=True)

    http_a.shutdown()
    http_b.shutdown()

    # =========================================================================
    # Aggregate Gate #1 Verdict (Raw 10 + Clean Non-Demo 9)
    # =========================================================================
    hits_all = [r["id"] for r in all_results if r["gate1_intersection"]["hit_strict_intersection"]]
    non_demo = [r for r in all_results if not r.get("is_demo_reference_server")]
    hits_non_demo = [r["id"] for r in non_demo if r["gate1_intersection"]["hit_strict_intersection"]]
    m1_list = [r["id"] for r in all_results if r["metrics"]["M1_live_state_breaks_on_restart"]]
    m2_raw_list = [r["id"] for r in all_results if r["metrics"]["M2_persistent_file_fd_raw"]]
    m2_attr_list = [r["id"] for r in all_results if r["metrics"]["M2_persistent_file_fd_attributed"]]
    m3_raw_list = [r["id"] for r in all_results if r["metrics"]["M3_persistent_tcp_socket_raw"] or r["metrics"]["M3_persistent_unix_socket"]]
    m3_attr_list = [r["id"] for r in all_results if r["metrics"]["M3_persistent_tcp_socket_attributed"] or r["metrics"]["M3_persistent_unix_socket"]]
    m5_list = [r["id"] for r in all_results if r["metrics"]["M5_enforceable_heterogeneity"]]
    m6a_non_demo = [r["id"] for r in non_demo if r["metrics"]["M6a_capability_declared_os_read_egress"]]
    m6b_non_demo = [r["id"] for r in non_demo if r["metrics"]["M6b_workflow_os_visible_read_egress"]]
    hb_list = [r["id"] for r in all_results if r["metrics"]["M4_idle_net_heartbeat_count"] > 0]
    async_list = [r["id"] for r in all_results if r["metrics"]["M4_post_resp_async_disk_count"] > 0]

    verdict = "GO" if len(hits_non_demo) >= 3 else ("GRAY_ZONE_EXPAND_OR_RESCOPE" if len(hits_non_demo) == 2 else "NO_GO")
    summary = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "sample_count": len(all_results),
        "non_demo_sample_count": len(non_demo),
        "gate1_verdict_non_demo": verdict,
        "gate1_hits_all_10": hits_all,
        "gate1_hits_non_demo_9": hits_non_demo,
        "taint_module_pruned": (len(m6a_non_demo) / max(1, len(non_demo))) < 0.25,
        "aggregate_metrics": {
            "M1_live_state_breaks_on_restart": {"count": len(m1_list), "servers": m1_list},
            "M2_persistent_file_fd_raw": {"count": len(m2_raw_list), "servers": m2_raw_list},
            "M2_persistent_file_fd_attributed": {"count": len(m2_attr_list), "servers": m2_attr_list},
            "M3_persistent_tcp_raw": {"count": len(m3_raw_list), "servers": m3_raw_list},
            "M3_persistent_tcp_attributed": {"count": len(m3_attr_list), "servers": m3_attr_list},
            "M4_idle_net_heartbeat": {"count": len(hb_list), "servers": hb_list},
            "M4_post_resp_async_disk_flush": {"count": len(async_list), "servers": async_list},
            "M5_enforceable_heterogeneity_attributed": {"count": len(m5_list), "servers": m5_list},
            "M6a_capability_declared_non_demo": {"count": len(m6a_non_demo), "rate_pct": round(100.0 * len(m6a_non_demo) / len(non_demo), 1), "servers": m6a_non_demo},
            "M6b_workflow_os_visible_non_demo": {"count": len(m6b_non_demo), "rate_pct": round(100.0 * len(m6b_non_demo) / len(non_demo), 1), "servers": m6b_non_demo},
        },
        "servers": all_results,
    }

    out_file = out_dir / "stage02_results.json"
    out_file.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n================ STAGE 0.2 GATE #1 SUMMARY (CLEAN ATTRIBUTED v3) ================")
    print(f"All 10 hits: {len(hits_all)}/10 -> {hits_all}")
    print(f"Non-demo 9 hits: {len(hits_non_demo)}/9 -> {hits_non_demo} | Verdict: {verdict}")
    print(f"Taint module pruned (<25%): {summary['taint_module_pruned']}")
    print(json.dumps(summary["aggregate_metrics"], indent=2))
    print(f"Saved: {out_file}")


if __name__ == "__main__":
    main()
