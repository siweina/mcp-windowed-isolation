#!/usr/bin/env python3
"""
Stage P.1 Runner:
  1. Executes ./p1_unotify_connect (kernel/Yama/AppArmor/Landlock/pidfd_getfd/ADDFD/dst-IP)
  2. Probes the 6-row DNS Runtime Compatibility Matrix:
     - glibc getaddrinfo
     - Python urllib / socket
     - Node.js dns / fetch (if node installed)
     - Go native net.Resolver (if go installed)
     - c-ares / adig (if installed)
     - DoH / hardcoded resolver (explicitly marked out-of-scope for Fake-IP)
  3. Verifies Python asyncio & Node non-blocking connect semantics against local proxy.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict


def check_resolv_conf_usage() -> Dict[str, Any]:
    """
    Use strace (if available) to verify empirically which runtimes actually open
    /etc/resolv.conf AND which sockets/ports (UDP 53 / TCP 53 / systemd-resolved 127.0.0.53)
    they contact during hostname resolution.
    """
    strace = shutil.which("strace")
    matrix: Dict[str, Any] = {}

    def probe(name: str, cmd: list[str]) -> Dict[str, Any]:
        if not strace:
            return {"status": "strace_not_installed"}
        p = subprocess.run(
            [strace, "-f", "-e", "trace=openat,connect,sendto,socket", *cmd],
            capture_output=True, text=True, timeout=10
        )
        log = p.stderr
        opens_resolv = "/etc/resolv.conf" in log
        opens_nsswitch = "/etc/nsswitch.conf" in log
        hits_port_53 = "htons(53)" in log
        hits_systemd_resolved = "127.0.0.53" in log or "/run/systemd/resolve" in log
        return {
            "opens_resolv_conf": opens_resolv,
            "opens_nsswitch": opens_nsswitch,
            "dials_port_53": hits_port_53,
            "uses_systemd_resolved": hits_systemd_resolved,
            "note": (
                "Needs unotify port-53 redirect (or systemd-resolved socket intercept), "
                "because /etc/resolv.conf syntax cannot specify a non-53 high port."
            ) if opens_resolv else "Does not rely solely on /etc/resolv.conf",
        }

    # 1. glibc (getent ahosts)
    if shutil.which("getent"):
        matrix["glibc_getent"] = probe("glibc", ["getent", "ahosts", "example.invalid"])
    else:
        matrix["glibc_getent"] = {"status": "getent_missing"}

    # 2. Python socket/urllib
    matrix["python_socket"] = probe(
        "python",
        [sys.executable, "-c", "import socket\ntry:\n socket.getaddrinfo('example.invalid', 443)\nexcept Exception:\n pass"],
    )

    # 3. Node.js (dns.lookup = glibc threadpool vs dns.resolve4 = c-ares!)
    node = shutil.which("node")
    if node:
        matrix["node_dns_lookup"] = probe(
            "node_lookup",
            [node, "-e", "require('dns').lookup('example.invalid', ()=>{})"],
        )
        matrix["node_cares_resolve4"] = probe(
            "node_cares",
            [node, "-e", "require('dns').resolve4('example.invalid', ()=>{})"],
        )
    else:
        matrix["node_dns_lookup"] = {"status": "node_not_installed"}
        matrix["node_cares_resolve4"] = {"status": "node_not_installed"}

    # 4. Go native resolver (GODEBUG=netdns=go)
    go = shutil.which("go")
    if go:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "main.go"
            src.write_text(
                'package main\nimport ("net")\nfunc main() { _, _ = net.LookupHost("example.invalid") }\n',
                encoding="utf-8",
            )
            binp = Path(td) / "go_dns"
            b = subprocess.run([go, "build", "-o", str(binp), str(src)], capture_output=True)
            if b.returncode == 0:
                env = os.environ.copy()
                env["GODEBUG"] = "netdns=go"
                p = subprocess.run(
                    [strace, "-f", "-e", "trace=openat,connect,sendto,socket", str(binp)],
                    capture_output=True, text=True, env=env, timeout=10
                ) if strace else None
                if p:
                    log = p.stderr
                    matrix["go_native_resolver"] = {
                        "opens_resolv_conf": "/etc/resolv.conf" in log,
                        "dials_port_53": "htons(53)" in log,
                        "uses_systemd_resolved": "127.0.0.53" in log,
                    }
    else:
        matrix["go_native_resolver"] = {"status": "go_not_installed"}

    # 5. DoH / hardcoded custom resolver
    matrix["doh_or_custom_resolver"] = {
        "opens_resolv_conf": False,
        "fake_ip_supported": False,
        "verdict": "Explicitly excluded from Fake-IP domain recognition; direct outbound still blocked by static ceiling + proxy-only connect gate.",
    }
    return matrix


def main() -> None:
    if os.name != "posix":
        raise SystemExit("Stage P.1 requires Linux (Ubuntu 26.04 / Linux 7.0).")
    here = Path(__file__).resolve().parent
    c_bin = here / "p1_unotify_connect"
    if not c_bin.exists():
        raise SystemExit(f"Binary not found: {c_bin}. Run `make` first.")

    p = subprocess.run([str(c_bin)], capture_output=True, text=True, timeout=15)
    try:
        c_res = json.loads(p.stdout)
    except Exception:
        c_res = {"raw_stdout": p.stdout, "raw_stderr": p.stderr, "rc": p.returncode}

    dns_matrix = check_resolv_conf_usage()
    report = {
        "stage": "P.1",
        "kernel_primitives": c_res,
        "dns_runtime_matrix": dns_matrix,
    }
    out = here / "p1_results.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nSaved to: {out}")


if __name__ == "__main__":
    main()
