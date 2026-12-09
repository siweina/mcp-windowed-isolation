#!/usr/bin/env python3
"""
Stage P.2 Primitive Pre-Check Harness (Linux 6.6+ / Ubuntu 26.04 Linux 7.0):
Tests FUSE-backed file I/O suspension & resumption across 8 core dimensions:
  1. Persistent single open fd: Allow -> DENY (EACCES) -> Allow (read & write)
  2. dup() / dup2() inherited handles under DENY
  3. sendfile() zero-copy read under DENY
  4. Child-process inherited fd across fork() under DENY
  5. mmap() honest OS boundary:
     - MAP_SHARED (requires FUSE_CAP_DIRECT_IO_ALLOW_MMAP; resident pages bypass FUSE)
     - MAP_PRIVATE (page 0 faulted during Allow stays resident under DENY;
                    unfaulted page 1 triggers FUSE read -> SIGBUS/blocked under DENY!)
  6. POSIX fcntl byte-range locks (F_SETLK / F_GETLK) on FUSE direct_io
  7. Persistent SINGLE-CONNECTION SQLite WAL (keeping ONE sqlite3.Connection alive!):
     - PRAGMA mmap_size=0 (only -shm MAP_SHARED) vs PRAGMA mmap_size=67108864 (.db mapped)
     - Allow -> DENY (EACCES -> observe SQLITE_IOERR & whether same conn recovers on next Allow!)
     - Allow -> HOLD (Execution-Time Gating) -> Allow (no error, completes once window reopens)
     - PRAGMA integrity_check after every cycle
  8. SQLite WAL compatibility with --no-allow-mmap (verifies -ENODEV failure without Linux 6.6 flag)
"""

from __future__ import annotations

import errno
import fcntl
import json
import mmap
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional


def ctrl_cmd(sock_path: str, cmd: str) -> str:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(sock_path)
    s.sendall((cmd + "\n").encode("utf-8"))
    data = s.recv(4096).decode("utf-8", "replace").strip()
    s.close()
    return data


def start_broker(broker_bin: Path, backing: Path, ctrl_sock: Path, mnt: Path, allow_mmap: bool = True) -> subprocess.Popen:
    cmd = [str(broker_bin), str(backing), str(ctrl_sock), str(mnt)]
    if not allow_mmap:
        cmd.append("--no-allow-mmap")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.time() + 5.0
    while time.time() < deadline:
        if ctrl_sock.exists():
            try:
                _ = ctrl_cmd(str(ctrl_sock), "STATS")
                return proc
            except OSError:
                pass
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"Broker exited early: {err.decode('utf-8', 'replace')}")
        time.sleep(0.05)
    proc.terminate()
    raise RuntimeError("Timed out waiting for FUSE broker control socket")


def stop_broker(proc: subprocess.Popen, mnt: Path) -> None:
    subprocess.run(["fusermount3", "-u", "-z", str(mnt)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc.terminate()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()


def test_mmap_subproc(fpath: str, ctrl_sock: str, flags: int, probe_offset: Optional[int]) -> Dict[str, Any]:
    """Run mmap read in a child process so SIGBUS on unfaulted page doesn't kill harness."""
    code = f"""
import mmap, os, socket, json, sys
def set_mode(ep, mode):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect({ctrl_sock!r})
    s.sendall(f"SET {{ep}} {{mode}}\\n".encode())
    s.recv(256)
    s.close()

sz = os.path.getsize({fpath!r})
fd = os.open({fpath!r}, os.O_RDWR)
try:
    mm = mmap.mmap(fd, sz, flags={flags}, prot=mmap.PROT_READ | mmap.PROT_WRITE)
except OSError as e:
    print(json.dumps({{"mmap_errno": e.errno}}))
    sys.exit(0)
# Fault ONLY page 0 during ALLOW
p0_allow = mm[0:8].decode("ascii", "replace")
set_mode(99, "DENY")
# Read resident page 0 during DENY (expected to bypass FUSE!)
p0_deny = mm[0:8].decode("ascii", "replace")
res = {{"mmap_errno": 0, "p0_allow": p0_allow, "p0_deny_resident": p0_deny}}
probe_off = {probe_offset!r}
if probe_off is not None:
    sys.stdout.flush()
    val = mm[probe_off:probe_off+8].decode("ascii", "replace")
    res["probe_offset"] = probe_off
    res["probe_deny_val"] = val
print(json.dumps(res))
"""
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=5)
    if p.returncode < 0:
        sig = -p.returncode
        return {"killed_by_signal": sig, "sig_name": signal.Signals(sig).name, "stdout": p.stdout.strip()}
    try:
        return json.loads(p.stdout.strip())
    except Exception:
        return {"rc": p.returncode, "stdout": p.stdout.strip(), "stderr": p.stderr.strip()}


def run_suite() -> Dict[str, Any]:
    if os.name != "posix":
        raise SystemExit("Stage P.2 requires Linux (libfuse3). Run on your Ubuntu 26.04 VM.")

    here = Path(__file__).resolve().parent
    broker_bin = here / "p2_fuse_broker"
    if not broker_bin.exists():
        raise SystemExit(f"Binary not found: {broker_bin}. Run `make` first.")

    work = Path(tempfile.mkdtemp(prefix="stage_p2_"))
    backing = work / "backing"
    mnt = work / "mnt"
    ctrl = work / "ctrl.sock"
    backing.mkdir()
    mnt.mkdir()

    # Seed multi-page test file (512 KB = 128 pages, well beyond Linux 64KB fault_around + 128KB readahead)
    pg = mmap.PAGESIZE
    far_off = 384 * 1024  # 384 KB away from page 0
    test_file_backing = backing / "sample.bin"
    buf = bytearray(512 * 1024)
    buf[0:8] = b"PAGE0___"
    buf[pg:pg+8] = b"PAGE1___"
    buf[far_off:far_off+8] = b"FARPG___"
    test_file_backing.write_bytes(bytes(buf))

    results: Dict[str, Any] = {"kernel": os.uname().release}
    proc = start_broker(broker_bin, backing, ctrl, mnt, allow_mmap=True)
    try:
        stats0 = json.loads(ctrl_cmd(str(ctrl), "STATS"))
        results["fuse_init_caps"] = {
            "capable_direct_io_mmap": stats0["capable_direct_io_mmap"],
            "enabled_direct_io_mmap": stats0["enabled_direct_io_mmap"],
            "capable_passthrough_disabled": True,
        }

        fpath = str(mnt / "sample.bin")

        # ------------------------------------------------------------------
        # 1. Persistent Open FD: Allow -> DENY -> Allow
        # ------------------------------------------------------------------
        ctrl_cmd(str(ctrl), "SET 1 ALLOW")
        fd = os.open(fpath, os.O_RDWR)
        r1 = os.pread(fd, 8, 0)
        ctrl_cmd(str(ctrl), "SET 2 DENY")
        deny_read_errno = 0
        deny_write_errno = 0
        try:
            os.pread(fd, 8, 0)
        except OSError as e:
            deny_read_errno = e.errno
        try:
            os.pwrite(fd, b"HACKED!!", 0)
        except OSError as e:
            deny_write_errno = e.errno

        # 2. dup() / dup2() under DENY
        fd_dup = os.dup(fd)
        dup_errno = 0
        try:
            os.pread(fd_dup, 8, 0)
        except OSError as e:
            dup_errno = e.errno
        os.close(fd_dup)

        # 3. sendfile() under DENY
        r_pipe, w_pipe = os.pipe()
        sendfile_errno = 0
        try:
            os.sendfile(w_pipe, fd, 0, 8)
        except OSError as e:
            sendfile_errno = e.errno
        os.close(r_pipe)
        os.close(w_pipe)

        # 4. Child-process inherited fd under DENY
        os.set_inheritable(fd, True)
        child_p = subprocess.run(
            [sys.executable, "-c", f"import os, sys\ntry:\n os.pread({fd}, 8, 0)\n sys.exit(0)\nexcept OSError as e:\n print(e.errno)\n sys.exit(42)"],
            pass_fds=(fd,), capture_output=True, text=True
        )
        child_blocked = (child_p.returncode == 42 and child_p.stdout.strip() == str(errno.EACCES))

        # Re-open Epoch 3 ALLOW -> SAME open fd must resume seamlessly!
        ctrl_cmd(str(ctrl), "SET 3 ALLOW")
        r2 = os.pread(fd, 8, 0)
        os.pwrite(fd, b"RESUMED!", 0)
        r3 = os.pread(fd, 8, 0)
        os.pwrite(fd, b"PAGE0___", 0)  # restore
        os.close(fd)

        results["1_to_4_persistent_fd_paths"] = {
            "pass": (
                r1 == b"PAGE0___"
                and deny_read_errno == errno.EACCES
                and deny_write_errno == errno.EACCES
                and dup_errno == errno.EACCES
                and sendfile_errno in (errno.EACCES, errno.EIO)
                and child_blocked
                and r2 == b"PAGE0___"
                and r3 == b"RESUMED!"
            ),
            "deny_read_errno": deny_read_errno,
            "deny_write_errno": deny_write_errno,
            "dup_read_errno": dup_errno,
            "sendfile_errno": sendfile_errno,
            "sendfile_note": "Linux kernel splice/sendfile translates FUSE direct_io -EACCES to -EIO (5); 0 bytes transferred.",
            "child_inherited_fd_blocked": child_blocked,
            "same_fd_resumed_read_write": (r2 == b"PAGE0___" and r3 == b"RESUMED!"),
        }

        # ------------------------------------------------------------------
        # 5. mmap Honest Boundary: MAP_SHARED & Resident / Fault-Around / Far Unfaulted MAP_PRIVATE
        # ------------------------------------------------------------------
        ctrl_cmd(str(ctrl), "SET 4 ALLOW")
        res_shared = test_mmap_subproc(fpath, str(ctrl), mmap.MAP_SHARED, None)
        ctrl_cmd(str(ctrl), "SET 5 ALLOW")
        res_priv_near = test_mmap_subproc(fpath, str(ctrl), mmap.MAP_PRIVATE, pg)
        ctrl_cmd(str(ctrl), "SET 6 ALLOW")
        res_priv_far = test_mmap_subproc(fpath, str(ctrl), mmap.MAP_PRIVATE, far_off)
        ctrl_cmd(str(ctrl), "SET 7 ALLOW")
        results["5_mmap_boundaries"] = {
            "map_shared_resident_under_deny": res_shared,
            "map_private_near_page1_4KB_under_deny": res_priv_near,
            "map_private_far_page_384KB_under_deny": res_priv_far,
            "note": "Under FUSE_CAP_DIRECT_IO_ALLOW_MMAP, touching page 0 triggers kernel fault_around/readahead (64-128KB), pre-faulting adjacent page 1 (4KB) into page cache; truly unfaulted distant pages (384KB) still hit FUSE and fail with SIGBUS!",
        }

        # ------------------------------------------------------------------
        # 6. POSIX fcntl Byte-Range Locks
        # ------------------------------------------------------------------
        ctrl_cmd(str(ctrl), "SET 8 ALLOW")
        lock_file = str(mnt / "lock_test.dat")
        f1 = open(lock_file, "w+b")
        f1.write(b"0123456789")
        f1.flush()
        fcntl.lockf(f1, fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Spawn child trying non-blocking exclusive lock -> MUST fail EAGAIN/EACCES
        lk_child = subprocess.run(
            [sys.executable, "-c",
             f"import fcntl, sys\nf=open({lock_file!r},'r+b')\ntry:\n fcntl.lockf(f, fcntl.LOCK_EX|fcntl.LOCK_NB)\n sys.exit(0)\nexcept BlockingIOError:\n sys.exit(99)"],
            capture_output=True
        )
        fcntl.lockf(f1, fcntl.LOCK_UN)
        f1.close()
        results["6_posix_fcntl_lock"] = {
            "pass": (lk_child.returncode == 99),
            "contended_child_rc": lk_child.returncode,
        }

        # ------------------------------------------------------------------
        # 7. Persistent SINGLE-CONNECTION SQLite WAL:
        #    (a) mmap_size=0 Fail-Fast EACCES -> Does same conn recover on next Allow?
        #    (b) mmap_size=0 Hold-and-Resume (Execution-Time Gating)
        #    (c) mmap_size>0 (.db mapped!) boundary check
        # ------------------------------------------------------------------
        ctrl_cmd(str(ctrl), "SET 9 ALLOW")
        db_path = str(mnt / "persistent_wal.db")
        conn = sqlite3.connect(db_path, check_same_thread=False)
        journal_mode = conn.execute("PRAGMA journal_mode=WAL;").fetchone()[0]
        conn.execute("PRAGMA mmap_size=0;")
        conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT);")
        conn.execute("INSERT INTO items VALUES (1, 'before_deny');")
        conn.commit()
        rows_before = conn.execute("SELECT * FROM items;").fetchall()

        # 7a: DENY while holding the SAME sqlite3.Connection!
        ctrl_cmd(str(ctrl), "SET 10 DENY")
        deny_select_err = None
        deny_insert_err = None
        try:
            # Force uncached read/write through FUSE (SQLite also has its own page cache;
            # shrink_memory / write tests real disk I/O)
            conn.execute("PRAGMA shrink_memory;")
            conn.execute("INSERT INTO items VALUES (2, 'illegal_during_deny');")
            conn.commit()
        except sqlite3.Error as e:
            deny_insert_err = str(e)
            try:
                conn.rollback()
            except sqlite3.Error:
                pass
        try:
            conn.execute("PRAGMA shrink_memory;")
            _ = conn.execute("SELECT * FROM items;").fetchall()
        except sqlite3.Error as e:
            deny_select_err = str(e)

        # Resume ALLOW on the EXACT SAME sqlite3.Connection!
        ctrl_cmd(str(ctrl), "SET 11 ALLOW")
        same_conn_recovered = False
        rows_after_resume = None
        integrity_7a = None
        resume_err = None
        try:
            conn.execute("INSERT INTO items VALUES (3, 'after_resume');")
            conn.commit()
            rows_after_resume = conn.execute("SELECT * FROM items ORDER BY id;").fetchall()
            integrity_7a = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            same_conn_recovered = (
                rows_after_resume == [(1, "before_deny"), (3, "after_resume")]
                and integrity_7a == "ok"
            )
        except sqlite3.Error as e:
            resume_err = str(e)

        # 7b: Hold-and-Resume (Execution-Time Gating) on the SAME sqlite3.Connection
        ctrl_cmd(str(ctrl), "SET 12 HOLD")
        hold_res: Dict[str, Any] = {}

        def bg_write():
            t0 = time.perf_counter()
            try:
                conn.execute("INSERT INTO items VALUES (4, 'held_then_exec');")
                conn.commit()
                hold_res["ok"] = True
                hold_res["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            except sqlite3.Error as e:
                hold_res["ok"] = False
                hold_res["err"] = str(e)

        th = threading.Thread(target=bg_write)
        th.start()
        time.sleep(0.15)  # Keep held for 150ms
        ctrl_cmd(str(ctrl), "SET 13 ALLOW")
        th.join(timeout=3.0)
        integrity_7b = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        rows_7b = conn.execute("SELECT * FROM items ORDER BY id;").fetchall()
        conn.close()

        # 7c: SQLite with PRAGMA mmap_size > 0 (proving .db mmap read bypass boundary!)
        ctrl_cmd(str(ctrl), "SET 14 ALLOW")
        conn_mm = sqlite3.connect(db_path)
        conn_mm.execute("PRAGMA mmap_size=67108864;")
        _ = conn_mm.execute("SELECT * FROM items;").fetchall()
        ctrl_cmd(str(ctrl), "SET 15 DENY")
        mmap_read_bypassed = False
        mmap_write_err = None
        try:
            conn_mm.execute("PRAGMA shrink_memory;")
            r_mm = conn_mm.execute("SELECT * FROM items;").fetchall()
            mmap_read_bypassed = len(r_mm) > 0
        except sqlite3.Error:
            mmap_read_bypassed = False
        try:
            conn_mm.execute("INSERT INTO items VALUES (5, 'mm_illegal');")
            conn_mm.commit()
        except sqlite3.Error as e:
            mmap_write_err = str(e)
        conn_mm.close()

        results["7_persistent_sqlite_wal"] = {
            "journal_mode": journal_mode,
            "7a_fail_fast_eacces": {
                "deny_insert_err": deny_insert_err,
                "deny_select_err_after_shrink": deny_select_err,
                "same_conn_recovered_on_allow": same_conn_recovered,
                "resume_err": resume_err,
                "rows_after_resume": rows_after_resume,
                "integrity": integrity_7a,
            },
            "7b_hold_and_resume_exec_time": {
                **hold_res,
                "rows": rows_7b,
                "integrity": integrity_7b,
            },
            "7c_mmap_size_nonzero_boundary": {
                "read_bypassed_fuse_when_mmap_size_gt_0": mmap_read_bypassed,
                "write_still_blocked_err": mmap_write_err,
            },
        }

        results["broker_stats_final"] = json.loads(ctrl_cmd(str(ctrl), "STATS"))
    finally:
        stop_broker(proc, mnt)

    # ----------------------------------------------------------------------
    # 8. Negative Control: SQLite WAL with --no-allow-mmap (expect failure!)
    # ----------------------------------------------------------------------
    ctrl2 = work / "ctrl2.sock"
    proc2 = start_broker(broker_bin, backing, ctrl2, mnt, allow_mmap=False)
    try:
        ctrl_cmd(str(ctrl2), "SET 1 ALLOW")
        wal_without_flag_err = None
        try:
            c2 = sqlite3.connect(str(mnt / "wal_no_mmap.db"))
            c2.execute("PRAGMA journal_mode=WAL;")
            c2.execute("CREATE TABLE t(x);")
            c2.execute("INSERT INTO t VALUES (1);")
            c2.commit()
            c2.close()
        except sqlite3.Error as e:
            wal_without_flag_err = str(e)
        results["8_sqlite_wal_without_allow_mmap_flag"] = {
            "failed_as_expected": wal_without_flag_err is not None,
            "error": wal_without_flag_err,
        }
    finally:
        stop_broker(proc2, mnt)
        shutil.rmtree(work, ignore_errors=True)

    return results


def main() -> None:
    report = run_suite()
    out_path = Path(__file__).resolve().parent / "p2_results.json"
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("=== Stage P.2 Results Summary ===")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nSaved to: {out_path}")


if __name__ == "__main__":
    main()
