#!/usr/bin/env python3
"""Quickly probes startup CLI flags & MCP tools/list schemas for all 15 Stage 2B servers (S11-S25)."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

sys.path.insert(0, str(Path.home() / "stage_0_2_sampling"))
from mcp_strace_profiler import McpStdioClient

NPM2B = Path.home() / "stage2b_env" / "npm_pkgs" / "node_modules" / ".bin"
NPM02 = Path.home() / "stage02_env" / "npm_pkgs" / "node_modules" / ".bin"
VENVS = Path.home() / "stage2b_env" / "venvs"

def main() -> None:
    work = Path(tempfile.mkdtemp(prefix="probe2b_"))
    # Create local sqlite db + dbhub.toml for S11 Multi-DSN!
    sq_db = work / "s11_local.db"
    c = sqlite3.connect(str(sq_db))
    c.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, txt TEXT)")
    c.execute("INSERT INTO notes(txt) VALUES ('local_note_1')")
    c.commit()
    c.close()

    toml_path = work / "dbhub.toml"
    toml_path.write_text(
        '[[sources]]\n'
        'id = "pg_primary"\n'
        'dsn = "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"\n\n'
        '[[sources]]\n'
        'id = "sqlite_local"\n'
        f'dsn = "sqlite://{sq_db}"\n',
        encoding="utf-8",
    )

    duck_db = work / "s15.duckdb"
    # Find installed playwright/system chromium path for S16
    chrom_candidates = list(Path.home().glob(".cache/ms-playwright/chromium-*/chrome-linux*/chrome")) + [
        Path("/usr/bin/chromium"), Path("/usr/bin/google-chrome")
    ]
    chrom_bin = next((str(p) for p in chrom_candidates if p.exists()), "")
    print(f"Found chromium: {chrom_bin}", flush=True)

    # First dump --help of Python/Node servers whose CLI flags vary
    for lbl, binp in [
        ("s14", VENVS / "s14/bin/redis-mcp-server"),
        ("s15", VENVS / "s15/bin/mcp-server-duckdb"),
        ("s16", NPM2B / "chrome-devtools-mcp"),
        ("s17", VENVS / "s17/bin/mcp-python-interpreter"),
        ("s20", VENVS / "s20/bin/mcp-server-tree-sitter"),
        ("s21", NPM2B / "git-mcp-server"),
        ("s22", VENVS / "s22/bin/excel-mcp-server"),
        ("s23", VENVS / "s23/bin/markitdown-mcp"),
        ("s24", VENVS / "s24/bin/chroma-mcp"),
    ]:
        try:
            r = subprocess.run([str(binp), "--help"], capture_output=True, text=True, timeout=6)
            out = (r.stdout + "\n" + r.stderr).strip().splitlines()[:8]
            print(f"HELP {lbl}: {' | '.join(out)}", flush=True)
        except Exception as e:
            print(f"HELP {lbl}: ERR {e}", flush=True)

    specs: List[Tuple[str, List[str], Dict[str, str]]] = [
        ("S11_dbhub_multi", [str(NPM02 / "dbhub"), "--transport", "stdio", f"--config={toml_path}"], {}),
        ("S12_postgres", [str(NPM2B / "mcp-server-postgres"), "postgres://stagep:stagep_pass@127.0.0.1:5432/stage02_db"], {}),
        ("S13_redis_npm", [str(NPM2B / "mcp-server-redis"), "redis://127.0.0.1:6379"], {}),
        ("S14_redis_py", [str(VENVS / "s14/bin/redis-mcp-server"), "--url", "redis://127.0.0.1:6379/0"], {}),
        ("S15_duckdb", [str(VENVS / "s15/bin/mcp-server-duckdb"), "--db-path", str(duck_db)], {}),
        ("S16_chrome_devtools", [str(NPM2B / "chrome-devtools-mcp"), "--headless", "--no-usage-statistics"] + (["--executablePath", chrom_bin] if chrom_bin else []), {}),
        ("S17_py_interp", [str(VENVS / "s17/bin/mcp-python-interpreter"), "--dir", str(work)], {}),
        ("S18_commands", [str(NPM2B / "mcp-server-commands")], {}),
        ("S19_code_runner", [str(NPM2B / "mcp-server-code-runner")], {}),
        ("S20_tree_sitter", [str(VENVS / "s20/bin/mcp-server-tree-sitter")], {}),
        ("S21_git_npm", [str(Path.home() / "stage2b_env/node24/bin/node"), str(Path.home() / "stage2b_env/npm_pkgs/node_modules/@cyanheads/git-mcp-server/dist/index.js")], {}),
        ("S22_excel", [str(VENVS / "s22/bin/excel-mcp-server"), "stdio"], {"EXCEL_FILES_PATH": str(work)}),
        ("S23_markitdown", [str(VENVS / "s23/bin/markitdown-mcp")], {}),
        ("S24_chroma", [str(VENVS / "s24/bin/chroma-mcp"), "--client-type", "ephemeral"], {}),
        ("S25_time", [str(VENVS / "s25/bin/mcp-server-time")], {}),
    ]

    summary = {}
    for sid, cmd, extra_env in specs:
        env = {**os.environ, "HOME": str(work / f"h_{sid}"), "TMPDIR": str(work / f"t_{sid}"), **extra_env}
        Path(env["HOME"]).mkdir(exist_ok=True)
        Path(env["TMPDIR"]).mkdir(exist_ok=True)
        cli = McpStdioClient(cmd=cmd, env=env, cwd=str(work))
        try:
            cli.start()
            ir = cli.initialize(timeout=15.0)
            if ir["is_error"]:
                stderr = cli.close()
                summary[sid] = {"ok": False, "err": "init_failed", "resp": ir.get("response"), "stderr": stderr[-6:]}
            else:
                tl = cli.list_tools(timeout=10.0)
                tools = ((tl.get("response") or {}).get("result") or {}).get("tools", [])
                tinfo = [(t["name"], list(((t.get("inputSchema") or {}).get("properties") or {}).keys())) for t in tools]
                cli.close()
                summary[sid] = {"ok": True, "n_tools": len(tinfo), "tools": tinfo[:15]}
        except Exception as e:
            stderr = cli.close()
            summary[sid] = {"ok": False, "err": str(e), "stderr": stderr[-6:]}
        st = summary[sid]
        if st["ok"]:
            print(f"OK   {sid:20s} ({st['n_tools']:2d} tools): {[x[0] for x in st['tools'][:8]]}", flush=True)
        else:
            print(f"FAIL {sid:20s}: {st.get('err')} | stderr={st.get('stderr')}", flush=True)

    outp = Path.home() / "stage_2b_expansion" / "schema_probe.json"
    outp.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved schema probe to {outp}")

if __name__ == "__main__":
    main()
