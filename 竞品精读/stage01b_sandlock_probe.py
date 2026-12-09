#!/usr/bin/env python3
"""
Stage 0.1b Hands-On Empirical Boundary Probe for `sandlock` (PyPI 0.9.2 / GitHub main 6cbc1bc).
Runs 100% unprivileged (uid=1000, CapEff=0) on Ubuntu 26.04 / Linux 7.0.

Tests 4 core boundary questions directly against live Sandlock execution:
  Exp 1: File `ctx.deny_path()` / `ctx.allow_path()` reversibility across windows on NEW `openat()`.
  Exp 2: Already-open file `fd` (`pread`/`pwrite`) after `ctx.deny_path()` activates.
  Exp 3: Operation-level `O_RDWR` SQLite `read_query` dilemma (`PolicyEvent` fields + write bypass on allowed `O_RDWR` handle).
  Exp 4: Network `approvable` + plain `Allow()` toggling on NEW `connect()`, vs. ALREADY-ESTABLISHED TCP stream bypass during DENY window, vs. `Grant()` and `ctx.restrict()` permanence.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List

import sandlock
from sandlock import Allow, Deny, Grant, Permissions, PolicyFn, Sandbox


def start_echo_server() -> tuple[socket.socket, int, threading.Event]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(16)
    srv.settimeout(0.2)
    stop = threading.Event()

    def handle_client(conn: socket.socket) -> None:
        conn.settimeout(2.0)
        try:
            while not stop.is_set():
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                c, _ = srv.accept()
                threading.Thread(target=handle_client, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=accept_loop, daemon=True).start()
    return srv, port, stop


def exp1_and_2_fs_reversibility_and_live_fd(tmp: Path) -> Dict[str, Any]:
    """
    Single long-lived sandboxed child flips through 3 windows by signaling a local
    UDP/file phase file or by opening phase marker files while parent PolicyFn
    switches ctx.deny_path(target) / ctx.allow_path(target).

    Actually, since PolicyFn only sees syscall name/category (NOT path!), we use a
    tiny local TCP control signal from child -> parent BEFORE each phase transition,
    and then child triggers one harmless openat("/dev/null") so PolicyFn receives a
    filesystem callback and applies ctx.deny_path / ctx.allow_path synchronously!
    """
    target = tmp / "secret_state.txt"
    target.write_text("INITIAL_DATA_123456\n", encoding="utf-8")

    # Control socket so child explicitly tells parent which phase we are entering
    ctrl_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ctrl_srv.bind(("127.0.0.1", 0))
    ctrl_port = ctrl_srv.getsockname()[1]
    ctrl_srv.listen(4)

    desired_action = {"cmd": "none", "applied": [], "event_attrs": None, "has_path_attr": None, "has_flags_attr": None}
    lock = threading.Lock()
    ctrl_stop = threading.Event()

    def ctrl_loop() -> None:
        ctrl_srv.settimeout(0.2)
        while not ctrl_stop.is_set():
            try:
                c, _ = ctrl_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with c:
                msg = c.recv(64).decode().strip()
                with lock:
                    desired_action["cmd"] = msg
                c.sendall(b"OK\n")

    threading.Thread(target=ctrl_loop, daemon=True).start()

    def on_fs_event(event: Any, ctx: Any) -> Any:
        with lock:
            if desired_action["event_attrs"] is None and event.category == "filesystem":
                attrs = [a for a in dir(event) if not a.startswith("_")]
                desired_action["event_attrs"] = attrs
                desired_action["has_path_attr"] = hasattr(event, "path")
                desired_action["has_flags_attr"] = hasattr(event, "flags")
            cmd = desired_action["cmd"]
            if cmd == "DENY_TARGET":
                ctx.deny_path(str(target))
                desired_action["applied"].append("deny_path")
                desired_action["cmd"] = "none"
            elif cmd == "ALLOW_TARGET":
                ctx.allow_path(str(target))
                desired_action["applied"].append("allow_path")
                desired_action["cmd"] = "none"
        return Allow()

    child_code = f"""
import json, os, socket

target = {str(target)!r}
ctrl_port = {ctrl_port}

def signal_parent(cmd):
    s = socket.create_connection(("127.0.0.1", ctrl_port), timeout=5)
    s.sendall((cmd + "\\n").encode())
    s.recv(16)
    s.close()
    # Trigger one harmless openat so PolicyFn runs with ctx and applies deny_path/allow_path!
    fd_t = os.open("/dev/null", os.O_RDONLY)
    os.close(fd_t)

out = {{}}
# Window 1 (initial ALLOW): open live_fd O_RDWR and keep it open!
live_fd = os.open(target, os.O_RDWR)
out["w1_initial_open_ok"] = True
out["w1_initial_read"] = os.pread(live_fd, 32, 0).decode(errors="replace").strip()

# Switch to Window 2: parent calls ctx.deny_path(target)
signal_parent("DENY_TARGET")

# 2a: Try NEW open(target) during DENY window
try:
    fd2 = os.open(target, os.O_RDONLY)
    os.close(fd2)
    out["w2_new_open_blocked"] = False
    out["w2_new_open_errno"] = 0
except OSError as e:
    out["w2_new_open_blocked"] = True
    out["w2_new_open_errno"] = e.errno

# 2b: Try pread & pwrite on ALREADY-OPEN live_fd during DENY window!
try:
    d = os.pread(live_fd, 32, 0).decode(errors="replace").strip()
    out["w2_live_fd_pread_bypassed"] = True
    out["w2_live_fd_pread_data"] = d
except OSError as e:
    out["w2_live_fd_pread_bypassed"] = False
    out["w2_live_fd_pread_errno"] = e.errno

try:
    nw = os.pwrite(live_fd, b"BYPASS_W2_WRITE!", 0)
    out["w2_live_fd_pwrite_bypassed"] = (nw == 16)
except OSError as e:
    out["w2_live_fd_pwrite_bypassed"] = False
    out["w2_live_fd_pwrite_errno"] = e.errno

# Switch to Window 3: parent calls ctx.allow_path(target) -> test reversibility!
signal_parent("ALLOW_TARGET")
try:
    fd3 = os.open(target, os.O_RDONLY)
    data3 = os.pread(fd3, 32, 0).decode(errors="replace").strip()
    os.close(fd3)
    out["w3_reopen_after_allow_ok"] = True
    out["w3_reopen_data"] = data3
except OSError as e:
    out["w3_reopen_after_allow_ok"] = False
    out["w3_reopen_errno"] = e.errno

os.close(live_fd)
print(json.dumps(out))
"""
    sb = Sandbox(
        fs_readable=["/usr", "/lib", "/lib64", "/etc", "/dev", str(tmp)],
        fs_writable=[str(tmp)],
        net_allow=[f"127.0.0.1:{ctrl_port}"],
        policy_fn=PolicyFn(on_fs_event, events={"filesystem"}),
    )
    res = sb.run(["/usr/bin/python3", "-I", "-c", child_code])
    ctrl_stop.set()
    ctrl_srv.close()

    parsed = {}
    try:
        parsed = json.loads(res.stdout.decode(errors="replace").strip().splitlines()[-1])
    except Exception:
        parsed = {"raw_stdout": res.stdout.decode(errors="replace"), "raw_stderr": res.stderr.decode(errors="replace")}

    return {
        "exit_code": res.exit_code,
        "child_result": parsed,
        "policy_fn_applied": desired_action["applied"],
        "policy_event_attrs": desired_action["event_attrs"],
        "policy_event_has_path": desired_action["has_path_attr"],
        "policy_event_has_flags": desired_action["has_flags_attr"],
        "stderr_tail": res.stderr.decode(errors="replace")[-300:],
    }


def exp3_sqlite_ordwr_dilemma(tmp: Path) -> Dict[str, Any]:
    """
    Demonstrate directly on Sandlock 0.9.2 that an unmodified SQLite tool opening
    `db_path` via `sqlite3.connect(db_path)` (which uses O_RDWR, matching S4
    `mcp-server-sqlite`'s `read_query`) cannot be made read-only by `allow_path`/`deny_path`:
      - With allow_path: SELECT works, but INSERT/UPDATE also succeeds!
      - With deny_path: SELECT itself fails with OperationalError!
    """
    db_path = tmp / "s4_like.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
    conn.execute("INSERT INTO items(val) VALUES ('original')")
    conn.commit()
    conn.close()

    def run_case(deny_db: bool) -> Dict[str, Any]:
        applied = {"done": False}
        def on_ev(ev: Any, ctx: Any) -> Any:
            if deny_db and not applied["done"] and ev.category == "filesystem":
                ctx.deny_path(str(db_path))
                applied["done"] = True
            return Allow()

        code = f"""
import json, os, sqlite3
# Trigger one openat first so deny_path activates before sqlite3.connect
fd0 = os.open("/dev/null", os.O_RDONLY); os.close(fd0)
out = {{}}
try:
    c = sqlite3.connect({str(db_path)!r})
    rows = c.execute("SELECT val FROM items").fetchall()
    out["select_ok"] = True
    out["rows"] = rows
    try:
        c.execute("INSERT INTO items(val) VALUES ('unauth_write_during_read_query')")
        c.commit()
        out["unauth_write_succeeded"] = True
    except Exception as we:
        out["unauth_write_succeeded"] = False
        out["write_err"] = str(we)
    c.close()
except Exception as e:
    out["select_ok"] = False
    out["select_err"] = str(e)
print(json.dumps(out))
"""
        sb = Sandbox(
            fs_readable=["/usr", "/lib", "/lib64", "/etc", "/dev", str(tmp)],
            fs_writable=[str(tmp)],
            policy_fn=PolicyFn(on_ev, events={"filesystem"}),
        )
        res = sb.run(["/usr/bin/python3", "-I", "-c", code])
        try:
            return json.loads(res.stdout.decode(errors="replace").strip().splitlines()[-1])
        except Exception:
            return {"exit_code": res.exit_code, "stdout": res.stdout.decode(errors="replace"), "stderr": res.stderr.decode(errors="replace")}

    return {
        "when_path_allowed": run_case(deny_db=False),
        "when_path_denied": run_case(deny_db=True),
    }


def exp4_network_toggling_live_tcp_and_permanence() -> Dict[str, Any]:
    echo_srv, echo_port, echo_stop = start_echo_server()

    # --- 4a & 4b: approvable + plain Allow() toggling on NEW connect() vs ALREADY-ESTABLISHED TCP stream ---
    mode = {"allow_echo": True, "events_seen": []}
    lock = threading.Lock()

    ctrl_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ctrl_srv.bind(("127.0.0.1", 0))
    ctrl_port = ctrl_srv.getsockname()[1]
    ctrl_srv.listen(4)
    ctrl_stop = threading.Event()

    def ctrl_loop() -> None:
        ctrl_srv.settimeout(0.2)
        while not ctrl_stop.is_set():
            try:
                c, _ = ctrl_srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with c:
                msg = c.recv(64).decode().strip()
                with lock:
                    if msg == "ALLOW":
                        mode["allow_echo"] = True
                    elif msg == "DENY":
                        mode["allow_echo"] = False
                c.sendall(b"OK\n")

    threading.Thread(target=ctrl_loop, daemon=True).start()

    def on_net_toggle(ev: Any, ctx: Any) -> Any:
        with lock:
            mode["events_seen"].append({"syscall": ev.syscall, "host": ev.host, "port": ev.port, "denied": ev.denied})
            if ev.port == ctrl_port:
                return Allow()
            if ev.syscall == "connect" and ev.port == echo_port:
                return Allow() if mode["allow_echo"] else Deny(errno.EPERM)
            # Connected sendto/sendmsg (dest_addr==NULL -> port==0)
            if ev.port == 0:
                return Allow()
        return Deny(errno.EPERM)

    child_4ab = f"""
import json, os, socket

echo_port = {echo_port}
ctrl_port = {ctrl_port}

def set_mode(m):
    s = socket.create_connection(("127.0.0.1", ctrl_port), timeout=5)
    s.settimeout(None)
    os.write(s.fileno(), (m + "\\n").encode())
    os.read(s.fileno(), 16)
    s.close()

out = {{}}
# Window 1 (ALLOW): open persistent socket s1 and echo
set_mode("ALLOW")
s1 = socket.create_connection(("127.0.0.1", echo_port), timeout=5)
s1.settimeout(None)
os.write(s1.fileno(), b"W1_OK")
out["w1_connect_and_echo_ok"] = (os.read(s1.fileno(), 16) == b"W1_OK")

# Window 2 (DENY): test NEW connect() AND test ALREADY-ESTABLISHED socket s1 via BOTH os.write() and sendall()!
set_mode("DENY")
try:
    s2 = socket.create_connection(("127.0.0.1", echo_port), timeout=3)
    s2.close()
    out["w2_new_connect_blocked"] = False
except OSError as e:
    out["w2_new_connect_blocked"] = True
    out["w2_new_connect_errno"] = e.errno

# 4b-1: os.write() (SYS_write) on ALREADY-ESTABLISHED s1 during DENY window!
try:
    os.write(s1.fileno(), b"W2_WRITE_BYPASS")
    reply = os.read(s1.fileno(), 32)
    out["w2_live_tcp_os_write_bypassed"] = (reply == b"W2_WRITE_BYPASS")
    out["w2_live_tcp_os_write_reply"] = reply.decode(errors="replace")
except OSError as e:
    out["w2_live_tcp_os_write_bypassed"] = False
    out["w2_live_tcp_os_write_errno"] = e.errno

# 4b-2: sendall() (SYS_sendto with dest_addr=NULL) on ALREADY-ESTABLISHED s1 during DENY window!
try:
    s1.sendall(b"W2_SEND_BYPASS")
    reply2 = s1.recv(32)
    out["w2_live_tcp_sendall_bypassed"] = (reply2 == b"W2_SEND_BYPASS")
    out["w2_live_tcp_sendall_reply"] = reply2.decode(errors="replace")
except OSError as e:
    out["w2_live_tcp_sendall_bypassed"] = False
    out["w2_live_tcp_sendall_errno"] = e.errno

# Window 3 (re-ALLOW): test whether plain Allow() works again on NEW connect()!
set_mode("ALLOW")
try:
    s3 = socket.create_connection(("127.0.0.1", echo_port), timeout=5)
    s3.settimeout(None)
    os.write(s3.fileno(), b"W3_OK")
    out["w3_reallow_new_connect_ok"] = (os.read(s3.fileno(), 16) == b"W3_OK")
    s3.close()
except OSError as e:
    out["w3_reallow_new_connect_ok"] = False
    out["w3_reallow_errno"] = e.errno

s1.close()
print(json.dumps(out))
"""
    sb_4ab = Sandbox(
        fs_readable=["/usr", "/lib", "/lib64", "/etc", "/dev"],
        net_allow=[f"127.0.0.1:{ctrl_port}"],
        policy_fn=PolicyFn(
            on_net_toggle,
            events={"network"},
            approvable=Permissions(net_allow=[f"127.0.0.1:{echo_port}"]),
        ),
    )
    res_4ab = sb_4ab.run(["/usr/bin/python3", "-I", "-c", child_4ab])
    ctrl_stop.set()
    ctrl_srv.close()

    try:
        parsed_4ab = json.loads(res_4ab.stdout.decode(errors="replace").strip().splitlines()[-1])
    except Exception:
        parsed_4ab = {"raw_stdout": res_4ab.stdout.decode(errors="replace"), "raw_stderr": res_4ab.stderr.decode(errors="replace")}

    # --- 4c: Grant() permanence & ctx.restrict() irreversibility ---
    # Note: approvable uses ["*:*"] or [f"127.0.0.1:{echo_port}"]; test Grant(["127.0.0.1:{echo_port}"]) vs ["*:*"]!
    state_4c = {"call_idx": 0, "events": [], "grant_errors": []}

    def on_net_4c(ev: Any, ctx: Any) -> Any:
        if ev.syscall != "connect":
            return Allow()
        if ev.port != echo_port:
            return Deny(errno.EPERM)
        state_4c["call_idx"] += 1
        idx = state_4c["call_idx"]
        state_4c["events"].append({"idx": idx, "syscall": ev.syscall, "host": ev.host, "port": ev.port, "denied": ev.denied})
        if idx == 1:
            return Grant(net_allow=[f"127.0.0.1:{echo_port}"])
        if idx == 2:
            # Call 2 AFTER Grant: return Allow() first or test whether it is no longer held, then call ctx.restrict(net_allow=[])
            ctx.restrict(net_allow=[])
            return Deny(errno.EPERM)
        # Call 3 AFTER ctx.restrict(net_allow=[]): trying to Grant again must fail!
        return Grant(net_allow=[f"127.0.0.1:{echo_port}"])

    child_4c = f"""
import json, os, socket
echo_port = {echo_port}
out = {{}}
for i in (1, 2, 3):
    try:
        s = socket.create_connection(("127.0.0.1", echo_port), timeout=3)
        s.settimeout(None)
        os.write(s.fileno(), b"PING")
        ok = (os.read(s.fileno(), 8) == b"PING")
        s.close()
        out[f"conn_{{i}}_ok"] = ok
    except OSError as e:
        out[f"conn_{{i}}_ok"] = False
        out[f"conn_{{i}}_errno"] = e.errno
print(json.dumps(out))
"""
    sb_4c = Sandbox(
        fs_readable=["/usr", "/lib", "/lib64", "/etc", "/dev"],
        net_allow=[],
        policy_fn=PolicyFn(
            on_net_4c,
            events={"network"},
            approvable=Permissions(net_allow=["*:*"]),
        ),
    )
    res_4c = sb_4c.run(["/usr/bin/python3", "-I", "-c", child_4c])
    try:
        parsed_4c = json.loads(res_4c.stdout.decode(errors="replace").strip().splitlines()[-1])
    except Exception:
        parsed_4c = {"raw_stdout": res_4c.stdout.decode(errors="replace"), "raw_stderr": res_4c.stderr.decode(errors="replace")}

    echo_stop.set()
    echo_srv.close()

    return {
        "exp4ab_toggle_and_live_tcp": {
            "exit_code": res_4ab.exit_code,
            "child_result": parsed_4ab,
            "events_seen": mode["events_seen"],
            "stderr_tail": res_4ab.stderr.decode(errors="replace")[-300:],
        },
        "exp4c_grant_and_restrict_permanence": {
            "exit_code": res_4c.exit_code,
            "child_result": parsed_4c,
            "events_seen": state_4c["events"],
            "stderr_tail": res_4c.stderr.decode(errors="replace")[-300:],
        },
    }


def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="stage01b_sl_"))
    report = {
        "sandlock_version": getattr(sandlock, "__version__", "unknown"),
        "uid": os.getuid(),
        "euid": os.geteuid(),
        "kernel": os.uname().release,
        "exp1_and_2_fs_reversibility_and_live_fd": exp1_and_2_fs_reversibility_and_live_fd(tmp),
        "exp3_sqlite_ordwr_dilemma": exp3_sqlite_ordwr_dilemma(tmp),
        "exp4_network_toggling_live_tcp_and_permanence": exp4_network_toggling_live_tcp_and_permanence(),
    }
    out = Path(__file__).resolve().parent / "stage01b_sandlock_results.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nSaved: {out}")


if __name__ == "__main__":
    main()
