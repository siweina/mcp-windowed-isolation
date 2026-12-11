#!/usr/bin/env python3
"""
Stage 2B Generalized MCP Strace Attribution & Denoising Profiler (Zero Hardcoded Server Filters).

Replaces Stage 0.2's server-specific `SERVER_INTERNAL_PATH_MARKERS` with three
server-agnostic structural & behavioral signals:
  1. Explicit Workspace Boundary: separates user-visible `workspace_roots` from
     non-workspace runtime/home/tmp paths (no hardcoded `.claude-server-commander`
     or `.org.chromium` strings!).
  2. Idle-Baseline & Inter-Call Idle Differential:
       - Captures autonomous network endpoints (`connect`/`write`/`sendto`/`sendmsg`)
         and autonomous threads (`idle_active_tids`) active during `idle_baseline`
         or `inter_call_idle` gaps.
       - Startup-established connections that remain SILENT during idle gaps and
         actively serve tool call windows (e.g., PG/Redis pools) remain `attributed`
         WITHOUT requiring a hardcoded `primary_backend_endpoints` allowlist!
  3. Process-Tree (PID/TGID/TID) Tracking:
       - Tracks `clone`/`clone3`/`fork`/`vfork` parent-child and thread-group edges.
       - Tags each resource event with `(tgid, tid, phase, window_label)` so
         autonomous background threads are distinguished from synchronous tool threads,
         while preserving legitimate workspace files that undergo post-response async
         flushing (avoiding False Negatives on shared business files).

Also provides an explicit FP / FN evaluator comparing:
  - `Raw_No_Denoise`
  - `Naive_Idle_Path_Drop`
  - `Generalized_Workspace_Idle_TID` (our Stage 2B denoiser)
against ground-truth labeled resource events.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import select
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import sys
sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
from mcp_strace_profiler import (
    McpStdioClient,
    STRACE_LINE_RE,
    STRACE_RESUMED_RE,
    FD_TAG_RE,
    QUOTED_PATH_RE,
    EXECVE_RE,
    RUNTIME_IGNORE_PREFIXES,
    _hms_to_epoch,
    classify_socket_desc,
)


STRACE_UNFINISHED_RE = re.compile(
    r"^(?P<pid>\d+)\s+(?P<hms>\d{2}:\d{2}:\d{2}\.\d{6})\s+(?P<call>[a-zA-Z0-9_]+)\((?P<args>.*?)\s+<unfinished \.\.\.>$"
)


def is_candidate_path(path: str, workspace_roots: List[str]) -> bool:
    """True for any non-OS-boilerplate file path (workspace OR user home/tmp)."""
    if not path or path.startswith(("pipe:", "anon_inode:", "socket:", "TCP:", "UDP:", "UNIX:", "TCPv6:", "UDPv6:")):
        return False
    for wr in workspace_roots:
        if path.startswith(wr):
            return True
    if any(path.startswith(p) for p in RUNTIME_IGNORE_PREFIXES):
        return False
    if "/node_modules/" in path or "/site-packages/" in path or "/__pycache__/" in path:
        return False
    return path.startswith(("/tmp/", "/home/", "/var/tmp/"))


def parse_and_align_general(
    strace_path: Path,
    windows: List[Dict[str, Any]],
    ref_epoch: float,
    workspace_roots: List[str],
    idle_baseline_start: Optional[float] = None,
    idle_baseline_end: Optional[float] = None,
    close_start_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Server-agnostic two-pass alignment (ZERO hardcoded server path markers, ZERO hardcoded backend allowlists).
    """
    norm_ws = [str(Path(wr).resolve()) for wr in workspace_roots]
    sorted_wins = sorted(windows, key=lambda x: x["t_send"])
    first_win_start = sorted_wins[0]["t_send"] if sorted_wins else ref_epoch

    def in_workspace(p: str) -> bool:
        return any(p == wr or p.startswith(wr + "/") for wr in norm_ws)

    def locate_phase(ts: float) -> Tuple[str, Optional[str]]:
        if close_start_ts is not None and ts >= close_start_ts - 0.002:
            return "shutdown", "shutdown"
        if idle_baseline_start is not None and idle_baseline_end is not None:
            if idle_baseline_start <= ts <= idle_baseline_end:
                return "idle_baseline", "idle_baseline"
        if ts < first_win_start:
            return "startup", "startup"
        for idx, w in enumerate(sorted_wins):
            if w["t_send"] <= ts <= w["t_recv"] + 0.005:
                return "window", w["label"]
            if ts > w["t_recv"] + 0.005:
                nxt_start = sorted_wins[idx + 1]["t_send"] if idx + 1 < len(sorted_wins) else float("inf")
                if ts < nxt_start - 0.005:
                    return "idle", f"after:{w['label']}"
        return "idle", "trailing"

    per_window: Dict[str, Dict[str, Any]] = {}
    for w in windows:
        per_window[w["label"]] = {
            "tool": w["tool"],
            "t_send": w["t_send"],
            "t_recv": w["t_recv"],
            # Raw unfiltered
            "files_opened_ro": set(),
            "files_opened_rw": set(),
            "files_read": set(),
            "files_written": set(),
            "tcp_endpoints": set(),
            "udp_endpoints": set(),
            "unix_sockets": set(),
            "execve_bins": set(),
            # Event tuples with TID for pass-2 attribution
            "_file_events": [],  # (tid, path, mode: 'ro'|'rw')
            "_tcp_events": [],   # (tid, ep, call)
            # Generalized attributed vs background
            "attributed_files_ro": set(),
            "attributed_files_rw": set(),
            "attributed_tcp": set(),
            "attributed_unix": set(),
            "unattributed_background_files": set(),
            "unattributed_background_tcp": set(),
            "syscalls_total": 0,
        }

    idle_net_events: List[Dict[str, Any]] = []
    shutdown_net_events: List[Dict[str, Any]] = []
    post_resp_async_disk_events: List[Dict[str, Any]] = []

    # General behavioral sets learned strictly from trace (zero hardcoding!)
    idle_active_tcp_eps: Set[str] = set()
    idle_baseline_tcp_eps: Set[str] = set()
    first_seen_phase_tcp: Dict[str, str] = {}
    idle_active_file_paths: Set[str] = set()
    idle_net_tids: Set[str] = set()
    idle_baseline_net_tids: Set[str] = set()
    idle_bg_file_tids: Set[str] = set()
    rpc_dispatcher_tids: Set[str] = set()
    workspace_touching_tids: Set[str] = set()
    window_active_tids: Set[str] = set()
    startup_net_eps: Set[str] = set()
    startup_execs: Set[str] = set()
    all_tcp_eps: Set[str] = set()
    all_unix_socks: Set[str] = set()
    root_pid: Optional[str] = None

    tid_to_tgid: Dict[str, str] = {}
    child_to_parent: Dict[str, str] = {}
    live_file_fds: Dict[Tuple[str, int], Dict[str, Any]] = {}
    live_sock_fds: Dict[Tuple[str, int], Dict[str, Any]] = {}
    persistent_file_reuses: List[Dict[str, Any]] = []
    persistent_sock_reuses: List[Dict[str, Any]] = []

    if not strace_path.exists():
        return {"error": f"strace file missing: {strace_path}"}

    pending_unfinished: Dict[Tuple[str, str], Tuple[str, str]] = {}
    with strace_path.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            um = STRACE_UNFINISHED_RE.match(line)
            if um:
                pending_unfinished[(um.group("pid"), um.group("call"))] = (um.group("hms"), um.group("args"))
                continue
            m_full = STRACE_LINE_RE.match(line)
            m_res = None if m_full else STRACE_RESUMED_RE.match(line)
            m = m_full or m_res
            if not m:
                continue
            pid = m.group("pid")
            if root_pid is None:
                root_pid = pid
                rpc_dispatcher_tids.add(pid)
            tgid = tid_to_tgid.setdefault(pid, pid)
            call = m.group("call")
            if m_res:
                start_hms, prefix_args = pending_unfinished.pop((pid, call), (m.group("hms"), ""))
                ts = _hms_to_epoch(start_hms, ref_epoch)
                args = prefix_args + m.group("args")
            else:
                ts = _hms_to_epoch(m.group("hms"), ref_epoch)
                args = m.group("args")
            ret = m.group("ret")
            phase, label = locate_phase(ts)

            # Identify JSON-RPC stdio dispatcher thread(s) reading stdin (fd 0)
            if call in ("read", "recvfrom", "readv") and (args.startswith("0<") or args.startswith("0,")):
                rpc_dispatcher_tids.add(pid)

            if phase == "window" and label:
                per_window[label]["syscalls_total"] += 1
                window_active_tids.add(pid)

            if call in ("clone", "clone3", "fork", "vfork"):
                if ret.isdigit():
                    child = ret
                    child_to_parent[child] = pid
                    tid_to_tgid[child] = tgid if "CLONE_THREAD" in args else child
                continue

            if call == "execve":
                em = EXECVE_RE.match(args)
                if em:
                    bpath = em.group(1)
                    if phase == "startup":
                        startup_execs.add(bpath)
                    elif phase == "window" and label:
                        per_window[label]["execve_bins"].add(bpath)
                continue

            if call in ("openat", "openat2", "open"):
                qm = QUOTED_PATH_RE.search(args)
                if not qm:
                    continue
                path = qm.group(1)
                ret_fd = None
                ret_m = FD_TAG_RE.match(ret)
                if ret_m:
                    ret_fd = int(ret_m.group("fd"))
                    path = ret_m.group("desc")
                elif ret.isdigit():
                    ret_fd = int(ret)
                if not is_candidate_path(path, norm_ws):
                    continue
                is_rw = any(fl in args for fl in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"))
                if phase == "window" and label:
                    if in_workspace(path):
                        workspace_touching_tids.add(pid)
                    if is_rw:
                        per_window[label]["files_opened_rw"].add(path)
                        per_window[label]["_file_events"].append((pid, path, "rw"))
                    else:
                        per_window[label]["files_opened_ro"].add(path)
                        per_window[label]["_file_events"].append((pid, path, "ro"))
                elif phase in ("idle", "idle_baseline"):
                    idle_active_file_paths.add(path)
                    if not in_workspace(path):
                        idle_bg_file_tids.add(pid)
                if ret_fd is not None:
                    live_file_fds[(tgid, ret_fd)] = {
                        "path": path,
                        "opened_phase": f"{phase}:{label}",
                        "windows_used": {label} if (phase == "window" and label) else set(),
                    }
                continue

            if call == "close":
                fm = FD_TAG_RE.match(args)
                if fm:
                    cfd = int(fm.group("fd"))
                    live_file_fds.pop((tgid, cfd), None)
                    live_sock_fds.pop((tgid, cfd), None)
                continue

            fm = FD_TAG_RE.match(args)
            if not fm:
                continue
            fd_num = int(fm.group("fd"))
            desc = fm.group("desc")
            if fd_num in (0, 1, 2):
                continue

            # Socket events
            if desc.startswith(("TCP:[", "TCPv6:[", "UDP:[", "UDPv6:[", "UNIX:[", "UNIX-STREAM:[", "socket:[")):
                kind, ep = classify_socket_desc(desc, args if call in ("connect", "sendto", "sendmsg") else "")
                if kind in ("unix_unnamed", "other", "tcp_unconnected", "udp_unconnected", "udp_route_probe"):
                    continue
                is_dns = ep.endswith(":53")
                has_peer = kind in ("tcp", "udp")
                if kind == "tcp" and has_peer:
                    all_tcp_eps.add(ep)
                    if not is_dns and ep not in first_seen_phase_tcp:
                        first_seen_phase_tcp[ep] = phase
                elif kind == "unix":
                    all_unix_socks.add(ep)

                if phase == "startup" and kind in ("tcp", "udp") and has_peer and not is_dns:
                    startup_net_eps.add(f"{kind}:{ep}")

                if phase == "window" and label:
                    if kind == "tcp" and has_peer and not is_dns:
                        per_window[label]["tcp_endpoints"].add(ep)
                        per_window[label]["_tcp_events"].append((pid, ep, call))
                    elif kind == "udp" and has_peer and not is_dns:
                        per_window[label]["udp_endpoints"].add(ep)
                    elif kind == "unix":
                        per_window[label]["unix_sockets"].add(ep)

                    if call in ("read", "write", "sendto", "sendmsg", "recvfrom", "recvmsg", "connect") and not is_dns:
                        key = (tgid, fd_num)
                        entry = live_sock_fds.get(key)
                        if entry is None or entry["ep"] != ep:
                            entry = {"kind": kind, "ep": ep, "opened_phase": f"{phase}:{label}", "windows_used": set()}
                            live_sock_fds[key] = entry
                        if label not in entry["windows_used"] and len(entry["windows_used"]) >= 1:
                            persistent_sock_reuses.append({
                                "tgid": tgid,
                                "pid": pid,
                                "fd": fd_num,
                                "kind": kind,
                                "endpoint": ep,
                                "prev_windows": sorted(entry["windows_used"]),
                                "reused_in": label,
                                "syscall": call,
                            })
                        entry["windows_used"].add(label)
                elif phase in ("idle", "idle_baseline") and call in ("write", "sendto", "sendmsg", "connect") and kind in ("tcp", "udp") and not is_dns:
                    if has_peer:
                        idle_active_tcp_eps.add(ep)
                        idle_net_tids.add(pid)
                        if phase == "idle_baseline":
                            idle_baseline_tcp_eps.add(ep)
                            idle_baseline_net_tids.add(pid)
                        idle_net_events.append({
                            "phase": label,
                            "tgid": tgid,
                            "pid": pid,
                            "fd": fd_num,
                            "kind": kind,
                            "endpoint": ep,
                            "syscall": call,
                            "ret": ret,
                        })
                elif phase == "shutdown" and call in ("write", "sendto", "sendmsg") and kind in ("tcp", "udp") and not is_dns:
                    if has_peer:
                        shutdown_net_events.append({
                            "phase": "shutdown",
                            "tgid": tgid,
                            "fd": fd_num,
                            "kind": kind,
                            "endpoint": ep,
                            "syscall": call,
                            "ret": ret,
                        })
                continue

            # File read/write/fsync events on candidate paths
            if is_candidate_path(desc, norm_ws):
                is_write_op = call in ("write", "pwrite64", "fsync", "fdatasync")
                is_read_op = call in ("read", "pread64")
                if phase == "window" and label:
                    if in_workspace(desc):
                        workspace_touching_tids.add(pid)
                    if is_write_op:
                        per_window[label]["files_written"].add(desc)
                        per_window[label]["_file_events"].append((pid, desc, "rw"))
                    elif is_read_op:
                        per_window[label]["files_read"].add(desc)
                        per_window[label]["_file_events"].append((pid, desc, "ro"))

                    if is_read_op or is_write_op or call in ("fcntl", "flock"):
                        key = (tgid, fd_num)
                        entry = live_file_fds.get(key)
                        if entry is None or entry["path"] != desc:
                            entry = {"path": desc, "opened_phase": "pre-existing", "windows_used": set()}
                            live_file_fds[key] = entry
                        if label not in entry["windows_used"] and len(entry["windows_used"]) >= 1:
                            persistent_file_reuses.append({
                                "tgid": tgid,
                                "pid": pid,
                                "fd": fd_num,
                                "path": desc,
                                "prev_windows": sorted(entry["windows_used"]),
                                "reused_in": label,
                                "syscall": call,
                            })
                        entry["windows_used"].add(label)
                elif phase in ("idle", "idle_baseline") and is_write_op:
                    idle_active_file_paths.add(desc)
                    if not in_workspace(desc):
                        idle_bg_file_tids.add(pid)
                    post_resp_async_disk_events.append({
                        "phase": label,
                        "tgid": tgid,
                        "pid": pid,
                        "fd": fd_num,
                        "path": desc,
                        "syscall": call,
                        "ret": ret,
                    })

    # Pass 2: Server-agnostic classification (ZERO hardcoded server path markers!)
    #   - Dedicated autonomous background TIDs (`bg_only_tids`): non-dispatcher TIDs
    #     active autonomously during `idle_baseline` (before ANY tool call) that never
    #     touch user workspace files. (Avoids tainting Chromium's multiplexed Network
    #     Service thread spawned on-demand during `new_page`.)
    #   - Files:
    #       * Outside workspace_roots -> unattributed_background_files
    #       * Inside workspace_roots -> attributed (even if async-flushed in idle,
    #         avoiding FN on legitimate workspace DB/memory files!)
    #   - TCP endpoints:
    #       * Window-originated endpoints (`first_seen_phase_tcp[ep] == "window"`) are
    #         protected from post-response follow-up FN (e.g., Chromium's automatic
    #         `/favicon.ico` fetch during `inter_call_idle`), UNLESS touched solely by
    #         a pre-existing `bg_only_tids` thread.
    #       * Endpoints active in `idle_baseline` or non-window-originated endpoints
    #         sending autonomously in `inter_call_idle` -> unattributed_background_tcp.
    idle_active_tids = idle_net_tids | idle_bg_file_tids
    bg_only_tids = (idle_baseline_net_tids - rpc_dispatcher_tids) - workspace_touching_tids
    window_originated_tcp_eps = {ep for ep, ph in first_seen_phase_tcp.items() if ph == "window"}

    ep_tids: Dict[str, Set[str]] = {}
    for _lbl, w in per_window.items():
        for tid_ev, ep_ev, _c in w["_tcp_events"]:
            ep_tids.setdefault(ep_ev, set()).add(tid_ev)
    tid_bg_tcp_eps = {
        ep for ep, tids in ep_tids.items()
        if tids and tids.issubset(bg_only_tids)
    }
    bg_tcp_eps = (
        set(idle_baseline_tcp_eps)
        | (set(idle_active_tcp_eps) - window_originated_tcp_eps)
        | tid_bg_tcp_eps
    )

    for _lbl, w in per_window.items():
        for p in (w["files_opened_ro"] | w["files_read"]):
            if in_workspace(p):
                w["attributed_files_ro"].add(p)
            else:
                w["unattributed_background_files"].add(p)
        for p in (w["files_opened_rw"] | w["files_written"]):
            if in_workspace(p):
                w["attributed_files_rw"].add(p)
            else:
                w["unattributed_background_files"].add(p)
        for ep in w["tcp_endpoints"]:
            if ep in bg_tcp_eps:
                w["unattributed_background_tcp"].add(ep)
            else:
                w["attributed_tcp"].add(ep)
        for ux in w["unix_sockets"]:
            w["attributed_unix"].add(ux)

    attributed_file_reuses = [x for x in persistent_file_reuses if in_workspace(x["path"])]
    attributed_sock_reuses = [x for x in persistent_sock_reuses if x["endpoint"] not in bg_tcp_eps]

    # Compute heterogeneity (M5) purely from generalized attributed sets!
    # Report BOTH full (including single-tool parameter-driven FS vs Net) AND strict cross-tool (tool1 != tool2).
    m5_reasons: List[str] = []
    m5_cross_tool_reasons: List[str] = []
    win_list = list(per_window.items())
    for i in range(len(win_list)):
        l1, w1 = win_list[i]
        for j in range(i + 1, len(win_list)):
            l2, w2 = win_list[j]
            if w1["tool"] == w2["tool"] and l1.split(":")[0] == l2.split(":")[0]:
                continue
            pair_reasons: List[str] = []
            # 1) File RW vs RO/no-write difference on workspace
            if bool(w1["attributed_files_rw"]) != bool(w2["attributed_files_rw"]):
                pair_reasons.append(f"fs_rw_diff:{l1}_vs_{l2}")
            # 2) Distinct workspace paths (e.g., RO secret vs RW output or DB vs vault)
            p1 = w1["attributed_files_ro"] | w1["attributed_files_rw"]
            p2 = w2["attributed_files_ro"] | w2["attributed_files_rw"]
            if p1 and p2 and p1 != p2:
                pair_reasons.append(f"fs_path_diff:{l1}_vs_{l2}")
            # 3) Network vs no-network OR distinct TCP endpoints (e.g. PG vs SQLite or HTTP A vs B)
            if w1["attributed_tcp"] != w2["attributed_tcp"]:
                pair_reasons.append(f"tcp_endpoint_diff:{l1}_vs_{l2}")
            # 4) File vs Network split
            if (bool(p1) != bool(p2)) and (bool(w1["attributed_tcp"]) != bool(w2["attributed_tcp"])):
                pair_reasons.append(f"fs_vs_net_split:{l1}_vs_{l2}")
            m5_reasons.extend(pair_reasons)
            if w1["tool"] != w2["tool"]:
                m5_cross_tool_reasons.extend(pair_reasons)

    # Check M3_cross_priv: did a persistent attributed TCP socket get reused across
    # windows separated by an intervening window with DIFFERENT attributed resources?
    cross_priv_sock_reuses: List[Dict[str, Any]] = []
    win_order = [w["label"] for w in sorted_wins]
    win_idx_map = {lbl: idx for idx, lbl in enumerate(win_order)}
    for r in attributed_sock_reuses:
        if r["kind"] != "tcp":
            continue
        cur_idx = win_idx_map.get(r["reused_in"], -1)
        prev_idxs = [win_idx_map.get(p, -1) for p in r["prev_windows"]]
        prev_idx = max(prev_idxs) if prev_idxs else -1
        if prev_idx >= 0 and cur_idx > prev_idx + 1:
            # Check if any intervening window lacked this TCP endpoint!
            intervening = win_order[prev_idx + 1 : cur_idx]
            diff_mid = [
                mid for mid in intervening
                if r["endpoint"] not in per_window[mid]["attributed_tcp"]
            ]
            if diff_mid:
                cross_priv_sock_reuses.append({**r, "intervening_diff_priv_windows": diff_mid})

    per_win_json: Dict[str, Any] = {}
    for k, v in per_window.items():
        per_win_json[k] = {
            kk: (sorted(vv) if isinstance(vv, set) else vv)
            for kk, vv in v.items()
            if not kk.startswith("_")
        }

    return {
        "per_window": per_win_json,
        "m5_heterogeneous": len(m5_reasons) > 0,
        "m5_reasons": sorted(set(m5_reasons))[:20],
        "m5_cross_tool_only": len(m5_cross_tool_reasons) > 0,
        "m5_cross_tool_reasons": sorted(set(m5_cross_tool_reasons))[:20],
        "persistent_file_fd_reuses": persistent_file_reuses,
        "attributed_file_fd_reuses": attributed_file_reuses,
        "persistent_sock_fd_reuses": persistent_sock_reuses,
        "attributed_sock_fd_reuses": attributed_sock_reuses,
        "cross_priv_tcp_reuses": cross_priv_sock_reuses,
        "has_persistent_file_fd": len(persistent_file_reuses) > 0,
        "has_attributed_persistent_file_fd": len(attributed_file_reuses) > 0,
        "has_persistent_tcp_socket": any(x["kind"] == "tcp" for x in persistent_sock_reuses),
        "has_attributed_persistent_tcp_socket": any(x["kind"] == "tcp" for x in attributed_sock_reuses),
        "has_cross_priv_persistent_tcp": len(cross_priv_sock_reuses) > 0,
        "background_tcp_endpoints_filtered": sorted(bg_tcp_eps),
        "raw_idle_active_tcp_endpoints": sorted(idle_active_tcp_eps),
        "window_originated_tcp_endpoints": sorted(window_originated_tcp_eps),
        "tid_bg_tcp_endpoints_filtered": sorted(tid_bg_tcp_eps),
        "idle_active_file_paths_observed": sorted(idle_active_file_paths),
        "idle_active_tids_count": len(idle_active_tids),
        "rpc_dispatcher_tids": sorted(rpc_dispatcher_tids),
        "bg_only_tids": sorted(bg_only_tids),
        "idle_net_heartbeat_count": len(idle_net_events),
        "shutdown_net_count": len(shutdown_net_events),
        "post_resp_async_disk_count": len(post_resp_async_disk_events),
        "startup_net_endpoints": sorted(startup_net_eps),
        "all_tcp_endpoints": sorted(all_tcp_eps),
        "all_unix_sockets": sorted(all_unix_socks),
    }


def evaluate_denoiser_fp_fn(
    parsed_general: Dict[str, Any],
    ground_truth_business_files: Set[str],
    ground_truth_business_tcp: Set[str],
) -> Dict[str, Any]:
    """
    Computes exact bidirectional error rates (FP: background leaked into attributed;
    FN: ground-truth business resource falsely stripped) across 4 denoisers:
      1. Raw_No_Denoise
      2. Naive_Idle_Only (drops idle paths/endpoints WITHOUT workspace boundary)
      3. Workspace_Plus_Naive_Idle_Drop (workspace boundary + drops idle-touched workspace files)
      4. Generalized_Workspace_Idle_TID (our Stage 2B denoiser)
    """
    raw_files: Set[str] = set()
    raw_tcp: Set[str] = set()
    gen_files: Set[str] = set()
    gen_tcp: Set[str] = set()
    for _lbl, w in parsed_general["per_window"].items():
        raw_files |= set(w["files_opened_ro"]) | set(w["files_opened_rw"]) | set(w["files_read"]) | set(w["files_written"])
        raw_tcp |= set(w["tcp_endpoints"])
        gen_files |= set(w["attributed_files_ro"]) | set(w["attributed_files_rw"])
        gen_tcp |= set(w["attributed_tcp"])

    idle_files = set(parsed_general.get("idle_active_file_paths_observed", []))
    raw_idle_tcp = set(parsed_general.get("raw_idle_active_tcp_endpoints", parsed_general.get("background_tcp_endpoints_filtered", [])))
    naive_idle_only_files = raw_files - idle_files
    naive_idle_only_tcp = raw_tcp - raw_idle_tcp
    ws_naive_drop_files = gen_files - idle_files
    ws_naive_drop_tcp = raw_tcp - raw_idle_tcp

    all_obs_files = raw_files
    all_obs_tcp = raw_tcp
    gt_bg_files = all_obs_files - ground_truth_business_files
    gt_bg_tcp = all_obs_tcp - ground_truth_business_tcp
    gt_bus_all = {f"F:{x}" for x in ground_truth_business_files} | {f"T:{x}" for x in ground_truth_business_tcp}
    gt_bg_all = {f"F:{x}" for x in gt_bg_files} | {f"T:{x}" for x in gt_bg_tcp}

    def score(pred_f: Set[str], pred_t: Set[str]) -> Dict[str, Any]:
        pred_all = {f"F:{x}" for x in pred_f} | {f"T:{x}" for x in pred_t}
        tp = len(pred_all & gt_bus_all)
        fp = len(pred_all & gt_bg_all)
        fn = len(gt_bus_all - pred_all)
        tn = len(gt_bg_all - pred_all)
        fpr = round(fp / len(gt_bg_all), 4) if gt_bg_all else 0.0
        fnr = round(fn / len(gt_bus_all), 4) if gt_bus_all else 0.0
        return {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "fp_rate": fpr, "fn_rate": fnr,
            "fp_items": sorted(pred_all & gt_bg_all)[:10],
            "fn_items": sorted(gt_bus_all - pred_all)[:10],
        }

    return {
        "gt_business_count": len(gt_bus_all),
        "gt_background_count": len(gt_bg_all),
        "Raw_No_Denoise": score(raw_files, raw_tcp),
        "Naive_Idle_Only": score(naive_idle_only_files, naive_idle_only_tcp),
        "Workspace_Plus_Naive_Idle_Drop": score(ws_naive_drop_files, ws_naive_drop_tcp),
        "Generalized_Workspace_Idle_TID": score(gen_files, gen_tcp),
    }
