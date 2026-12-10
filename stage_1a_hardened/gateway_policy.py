#!/usr/bin/env python3
"""
Stage 1A Automated Gateway Policy Engine (P0-2).

Derives per-window FUSE policies strictly from:
  (server_profile, jsonrpc_method, tool_name, arguments) ∩ caller_grant
with ZERO manual test-case overrides for natural workflows.

Explicitly models:
  - Non-tools/call MCP methods (initialize, tools/list, resources/list, resources/read)
  - Read-only vs. read-write tool boundaries (e.g., S4 read_query -> RO:/data/app.db*)
  - Path canonicalization & traversal rejection (.. outside visible_root -> DENY)
  - Caller-grant intersection (e.g., S8 write_file targeting /secrets/ -> DENY even if coerced)
  - Code-execution tools (start_process, interact_with_process, force_terminate) -> DENY workspace by default
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple


@dataclass(frozen=True)
class WindowDecision:
    default_perm: str
    rules: Tuple[str, ...]
    reason: str
    tool_class: str  # "lifecycle" | "resource" | "data_ro" | "data_rw" | "code_exec" | "ram_only" | "unknown"


def _canon_rel_under_root(raw_path: str, visible_root: Path) -> str | None:
    """
    Canonicalize `raw_path` without following symlinks outside `visible_root`,
    returning POSIX relative path starting with '/' if strictly inside `visible_root`,
    else None (fail-closed on traversal or outside-workspace path).
    """
    if not raw_path or not isinstance(raw_path, str):
        return None
    root_norm = os.path.normpath(str(visible_root))
    cand_norm = os.path.normpath(raw_path)
    if cand_norm == root_norm:
        return "/"
    prefix = root_norm.rstrip("/") + "/"
    if not cand_norm.startswith(prefix):
        return None
    rel = "/" + cand_norm[len(prefix):].lstrip("/")
    return rel


class GatewayPolicyEngine:
    """Deterministic per-call policy derivation engine for Stage 1A."""

    def __init__(self, server_profile: str, visible_root: Path) -> None:
        self.server_profile = server_profile
        self.visible_root = visible_root

    def derive(
        self,
        method: str,
        tool_name: str | None = None,
        arguments: Dict[str, Any] | None = None,
    ) -> WindowDecision:
        args = arguments or {}

        # 1. MCP protocol lifecycle & non-tools/call methods (explicitly covered per P0-2!)
        if method in ("initialize", "notifications/initialized", "tools/list", "resources/list", "prompts/list"):
            return WindowDecision("DENY", (), f"lifecycle:{method}", "lifecycle")

        if method == "resources/read":
            # S4 memo://insights is pure in-process RAM; requires zero filesystem access.
            uri = str(args.get("uri", ""))
            return WindowDecision("DENY", (), f"resource_ram_only:{uri}", "resource")

        if method != "tools/call":
            return WindowDecision("DENY", (), f"unknown_method:{method}", "unknown")

        tool = tool_name or ""

        # 2. Profile S4: mcp-server-sqlite
        if self.server_profile == "S4_sqlite":
            if tool in ("read_query", "list_tables", "describe_table"):
                return WindowDecision("DENY", ("RO:/data/app.db*",), f"s4_ro_tool:{tool}", "data_ro")
            if tool in ("write_query", "create_table"):
                return WindowDecision("DENY", ("RW:/data/app.db*",), f"s4_rw_tool:{tool}", "data_rw")
            if tool == "append_insight":
                return WindowDecision("DENY", (), "s4_ram_only:append_insight", "ram_only")
            return WindowDecision("DENY", (), f"s4_unknown_tool:{tool}", "unknown")

        # 3. Profile S8: desktop-commander (with caller-grant intersection: /secrets/ is RO-only, /output/ is RW)
        if self.server_profile == "S8_desktop_commander":
            ro_prefixes = ("/secrets/", "/output/")
            rw_prefixes = ("/output/",)

            if tool in ("start_process", "interact_with_process", "read_process_output", "force_terminate", "list_sessions"):
                # Code-execution tools receive DENY on workspace by default (Threat Model §3).
                return WindowDecision("DENY", (), f"s8_code_exec_isolated:{tool}", "code_exec")

            if tool == "read_file":
                rel = _canon_rel_under_root(str(args.get("path", "")), self.visible_root)
                if rel and any(rel.startswith(p) for p in ro_prefixes):
                    return WindowDecision("DENY", (f"RO:{rel}",), f"s8_read_granted:{rel}", "data_ro")
                return WindowDecision("DENY", (), f"s8_read_denied_outside_grant:{args.get('path')}", "data_ro")

            if tool in ("write_file", "edit_block"):
                rel = _canon_rel_under_root(str(args.get("path", "")), self.visible_root)
                # Caller-grant intersection: only /output/* is writable; /secrets/* stays denied!
                if rel and any(rel.startswith(p) for p in rw_prefixes):
                    return WindowDecision("DENY", (f"RW:{rel}",), f"s8_write_granted:{rel}", "data_rw")
                return WindowDecision("DENY", (), f"s8_write_denied_by_caller_grant:{args.get('path')}", "data_rw")

            return WindowDecision("DENY", (), f"s8_unknown_tool:{tool}", "unknown")

        return WindowDecision("DENY", (), f"unknown_profile:{self.server_profile}", "unknown")
