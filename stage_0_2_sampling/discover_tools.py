#!/usr/bin/env python3
"""
Quick MCP `initialize` + `tools/list` schema discovery for all installed
Stage 0.2 pre-registered servers. Does NOT run strace or workflows yet;
only dumps exact tool names and required input schemas so workflows use
exact valid parameters.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_strace_profiler import McpStdioClient


def probe_server(sid: str, name: str, cmd: List[str], env: Dict[str, str] | None = None, cwd: str | None = None) -> Dict[str, Any]:
    cli = McpStdioClient(cmd=cmd, env=env, cwd=cwd)
    try:
        cli.start()
        init_r = cli.initialize(timeout=25.0)
        list_r = cli.list_tools(timeout=20.0) if not init_r["is_error"] else {"is_error": True, "response": None}
        stderr = cli.close()
        tools = []
        if not list_r["is_error"] and list_r.get("response"):
            raw_tools = (list_r["response"].get("result") or {}).get("tools", [])
            for t in raw_tools:
                schema = t.get("inputSchema") or {}
                tools.append({
                    "name": t.get("name"),
                    "required": schema.get("required", []),
                    "properties": list((schema.get("properties") or {}).keys()),
                })
        return {
            "id": sid,
            "name": name,
            "cmd": cmd,
            "init_ok": not init_r["is_error"],
            "init_ms": init_r.get("elapsed_ms"),
            "tool_count": len(tools),
            "tools": tools,
            "stderr_tail": stderr[-8:],
        }
    except Exception as e:
        try:
            cli.close()
        except Exception:
            pass
        return {"id": sid, "name": name, "cmd": cmd, "error": str(e)}


def main() -> None:
    base = Path.home() / "stage02_env"
    npm_bin = base / "npm_pkgs" / "node_modules" / ".bin"
    py_bin = base / "py_venv" / "bin"

    tmp = Path(tempfile.mkdtemp(prefix="stage02_disc_"))
    git_dir = tmp / "repo"
    git_dir.mkdir()
    subprocess.run(["git", "init", "-q", str(git_dir)], check=True)
    db_file = tmp / "test.db"
    mem_file = tmp / "memory.jsonl"

    base_env = os.environ.copy()

    specs = [
        ("S1", "@modelcontextprotocol/server-filesystem@2.4.2",
         [str(npm_bin / "mcp-server-filesystem"), str(tmp)], base_env, None),
        ("S2", "mcp-server-git==2026.12.5",
         [str(py_bin / "mcp-server-git"), "--repository", str(git_dir)], base_env, None),
        ("S3", "@bytebase/dbhub@2.1.0",
         [str(npm_bin / "dbhub"), "--transport", "stdio", "--dsn", "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"], base_env, None),
        ("S4", "mcp-server-sqlite==2025.4.25",
         [str(py_bin / "mcp-server-sqlite"), "--db-path", str(db_file)], base_env, None),
        ("S4_fallback", "@modelcontextprotocol/server-postgres@0.6.2",
         [str(npm_bin / "mcp-server-postgres"), "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"], base_env, None),
        ("S5", "@modelcontextprotocol/server-memory@2.2.3",
         [str(npm_bin / "mcp-server-memory")], {**base_env, "MEMORY_FILE_PATH": str(mem_file)}, None),
        ("S6", "@modelcontextprotocol/server-sequential-thinking@2.2.1",
         [str(npm_bin / "mcp-server-sequential-thinking")], base_env, None),
        ("S7", "@playwright/mcp@0.0.86",
         [str(npm_bin / "mcp-server-playwright"), "--headless", "--no-sandbox"], base_env, None),
        ("S8", "@wonderwhy-er/desktop-commander@0.3.5",
         [str(npm_bin / "desktop-commander")], base_env, None),
        ("S9", "mcp-server-fetch==2026.12.5",
         [str(py_bin / "mcp-server-fetch")], base_env, None),
        ("S10", "@modelcontextprotocol/server-everything@2.4.1",
         [str(npm_bin / "mcp-server-everything")], base_env, None),
    ]

    results = []
    for sid, name, cmd, env, cwd in specs:
        if not Path(cmd[0]).exists():
            results.append({"id": sid, "name": name, "cmd": cmd, "missing_bin": True})
            continue
        print(f"Probing {sid}: {name} ...", flush=True)
        results.append(probe_server(sid, name, cmd, env=env, cwd=cwd))

    out = Path(__file__).resolve().parent / "discovered_tools.json"
    out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
    for r in results:
        print(f"  {r['id']:12s} {r['name']:50s} init_ok={r.get('init_ok')} tools={r.get('tool_count')} err={r.get('error') or r.get('missing_bin')}")
    print(f"Saved: {out}")


if __name__ == "__main__":
    main()
