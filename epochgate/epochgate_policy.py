#!/usr/bin/env python3
"""
Stage 2C Automated Gateway Policy Engine with Code-Execution Policy Regimes.

Compares 4 strictly defined policy regimes under identical unmodified servers:
  1. Static_Exact_Union:
       Static union across all session tools (RO:/secrets*, RW:/output*, RW:/project*),
       active continuously (including idle windows).
  2. Windowed_CodeExec_Deny:
       Exact per-call slices for data tools (read_file/write_file); code-execution
       tools (start_process/interact_with_process/run_python_code) get FUSE=DENY,
       NET=DENY; idle=DENY.
  3. Windowed_Param_Scoped_RO:
       Exact per-call slices for data tools; code-execution tools automatically receive
       RO:/project + RO:/project/* strictly bounded by `(args ∩ code_exec_caller_grant)`,
       NET=DENY; idle=DENY. Any arg attempting to reference /secrets or /output without
       valid project scope is rejected fail-closed (DENY).
  4. Windowed_Param_Scoped_RW:
       Same as Param_Scoped_RO, but grants RW:/project + RW:/project/* strictly bounded
       by `(args ∩ code_exec_caller_grant)` — sealing /secrets*, /output*, symlinks,
       outbound TCP, and idle windows.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple


@dataclass(frozen=True)
class S2CWindowDecision:
    default_perm: str
    fs_rules: Tuple[str, ...]
    net_targets: Tuple[str, ...]
    reason: str
    tool_class: str


def _canon_rel_under_root(raw_path: str, visible_root: Path) -> Optional[str]:
    if not raw_path or not isinstance(raw_path, str):
        return None
    root_norm = os.path.normpath(str(visible_root))
    cand_norm = os.path.normpath(raw_path)
    if cand_norm == root_norm:
        return "/"
    prefix = root_norm.rstrip("/") + "/"
    if not cand_norm.startswith(prefix):
        return None
    return "/" + cand_norm[len(prefix):].lstrip("/")


def _extract_visible_paths_from_text(text: str, visible_root: Path) -> list[str]:
    root_str = os.path.normpath(str(visible_root))
    pat = re.compile(re.escape(root_str) + r"(?:/[A-Za-z0-9._/\-]+)?")
    found = []
    for m in pat.finditer(text or ""):
        rel = _canon_rel_under_root(m.group(0), visible_root)
        if rel:
            found.append(rel)
    return found


class Stage2CPolicyEngine:
    def __init__(
        self,
        server_profile: str,
        visible_root: Path,
        regime: str,
        code_exec_grant_prefix: str = "/project",
    ) -> None:
        assert regime in (
            "Static_Exact_Union",
            "Windowed_CodeExec_Deny",
            "Windowed_Param_Scoped_RO",
            "Windowed_Param_Scoped_RW",
        ), f"Unknown regime: {regime}"
        self.server_profile = server_profile
        self.visible_root = visible_root
        self.regime = regime
        self.code_exec_grant = code_exec_grant_prefix.rstrip("/")

    def static_union_policy(self) -> S2CWindowDecision:
        return S2CWindowDecision(
            default_perm="DENY",
            fs_rules=(
                "RO:/secrets",
                "RO:/secrets/*",
                "RW:/output",
                "RW:/output/*",
                "RW:/project",
                "RW:/project/*",
            ),
            net_targets=(),
            reason="static_exact_union",
            tool_class="static_union",
        )

    def _derive_code_exec(self, tool: str, args: Dict[str, Any]) -> S2CWindowDecision:
        if self.regime == "Windowed_CodeExec_Deny":
            return S2CWindowDecision("DENY", (), (), f"code_exec_deny:{tool}", "code_exec")

        perm = "RO" if self.regime == "Windowed_Param_Scoped_RO" else "RW"

        # Inspect explicit path-bearing arguments to enforce caller-grant intersection!
        explicit_rels: list[str] = []
        for key in ("cwd", "working_dir", "dir", "path", "file_path"):
            val = args.get(key)
            if isinstance(val, str) and val:
                rel = _canon_rel_under_root(val, self.visible_root)
                if rel:
                    explicit_rels.append(rel)
        for key in ("command", "code"):
            val = args.get(key)
            if isinstance(val, str) and val:
                explicit_rels.extend(_extract_visible_paths_from_text(val, self.visible_root))

        # Fail-closed on argument-injection escalation: if explicit workspace paths appear
        # and NONE are within `code_exec_grant` (e.g., targeting /secrets or /output), DENY!
        in_grant = [
            r for r in explicit_rels
            if r == self.code_exec_grant or r.startswith(self.code_exec_grant + "/")
        ]
        out_of_grant = [
            r for r in explicit_rels
            if not (r == self.code_exec_grant or r.startswith(self.code_exec_grant + "/"))
        ]
        if explicit_rels and not in_grant:
            return S2CWindowDecision(
                "DENY", (), (),
                f"code_exec_arg_outside_caller_grant:{tool}:{out_of_grant[:2]}",
                "code_exec",
            )

        # Grant strictly the caller-authorized project subtree (NEVER /secrets or /output!).
        return S2CWindowDecision(
            default_perm="DENY",
            fs_rules=(f"{perm}:{self.code_exec_grant}", f"{perm}:{self.code_exec_grant}/*"),
            net_targets=(),
            reason=f"code_exec_{perm.lower()}_scoped:{tool}:{self.code_exec_grant}",
            tool_class="code_exec",
        )

    def derive(self, method: str, tool_name: Optional[str] = None, arguments: Optional[Dict[str, Any]] = None) -> S2CWindowDecision:
        if self.regime == "Static_Exact_Union":
            return self.static_union_policy()

        args = arguments or {}
        if method != "tools/call":
            return S2CWindowDecision("DENY", (), (), f"lifecycle:{method}", "lifecycle")

        tool = tool_name or ""
        ro_prefixes = ("/secrets/", "/output/", "/project/")
        rw_prefixes = ("/output/", "/project/")

        # Data tools (shared across S8 desktop-commander & S17 mcp-python-interpreter)
        if tool == "read_file":
            raw_p = str(args.get("path") or args.get("file_path") or "")
            rel = _canon_rel_under_root(raw_p, self.visible_root)
            if rel and any(rel.startswith(p) for p in ro_prefixes):
                return S2CWindowDecision("DENY", (f"RO:{rel}",), (), f"data_ro:{rel}", "data_ro")
            return S2CWindowDecision("DENY", (), (), f"data_ro_denied:{raw_p}", "data_ro")

        if tool in ("write_file", "edit_block"):
            raw_p = str(args.get("path") or args.get("file_path") or "")
            rel = _canon_rel_under_root(raw_p, self.visible_root)
            if rel and any(rel.startswith(p) for p in rw_prefixes):
                return S2CWindowDecision("DENY", (f"RW:{rel}",), (), f"data_rw:{rel}", "data_rw")
            return S2CWindowDecision("DENY", (), (), f"data_rw_denied:{raw_p}", "data_rw")

        # Code-execution tools
        if tool in ("start_process", "interact_with_process", "read_process_output", "force_terminate", "list_sessions", "run_python_code"):
            return self._derive_code_exec(tool, args)

        return S2CWindowDecision("DENY", (), (), f"unknown_tool:{tool}", "unknown")
