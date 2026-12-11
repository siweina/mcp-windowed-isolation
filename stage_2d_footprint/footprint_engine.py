#!/usr/bin/env python3
"""
Stage 2D: Universal Observed Resource Footprint Synthesizer, Per-Tool Attribution Evaluator,
Head-to-Head Baselines (Whole-Process Exact Union [sandlock-learn-like] & Schema-Only Heuristic),
and T1 Exposure*Time Analytical Sensitivity Model.

Strictly uses the FROZEN Stage 2B `general_profiler.py` (commit bd4dd5b) with ZERO hardcoded
server names, ZERO hardcoded internal path markers, and ZERO rule tuning on held-out servers H1-H6.
"""

from __future__ import annotations

import os
import posixpath
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# 1. Per-Tool (tool, resource) Attribution Evaluator (Pillar 1)
# ---------------------------------------------------------------------------

def _extract_per_tool_resources(
    parsed_general: Dict[str, Any],
    mode: str,
) -> Set[Tuple[str, str, str]]:
    """
    Extracts exact per-tool resource tuples: `(tool_name, kind, target)` where
    `kind` is one of `FS_RO`, `FS_RW`, `TCP`.
      - mode="raw": unfiltered strace events per window
      - mode="naive_idle": raw minus idle-touched paths/endpoints
      - mode="gen2b": frozen Stage 2B generalized denoiser output
    Note: if a tool both reads and writes the same path in a window, it is normalized
    to `FS_RW` (never double-counted as both FS_RO and FS_RW).
    """
    idle_files = set(parsed_general.get("idle_active_file_paths_observed", []))
    raw_idle_tcp = set(parsed_general.get("raw_idle_active_tcp_endpoints", parsed_general.get("background_tcp_endpoints_filtered", [])))

    per_tool_fs: Dict[Tuple[str, str], str] = {}  # (tool, path) -> "FS_RO" | "FS_RW"
    per_tool_tcp: Set[Tuple[str, str]] = set()    # (tool, ep)

    for _lbl, w in parsed_general.get("per_window", {}).items():
        tool = w["tool"]
        if mode == "raw":
            ro_set = set(w["files_opened_ro"]) | set(w["files_read"])
            rw_set = set(w["files_opened_rw"]) | set(w["files_written"])
            tcp_set = set(w["tcp_endpoints"])
        elif mode == "naive_idle":
            ro_set = (set(w["files_opened_ro"]) | set(w["files_read"])) - idle_files
            rw_set = (set(w["files_opened_rw"]) | set(w["files_written"])) - idle_files
            tcp_set = set(w["tcp_endpoints"]) - raw_idle_tcp
        elif mode == "gen2b":
            ro_set = set(w["attributed_files_ro"])
            rw_set = set(w["attributed_files_rw"])
            tcp_set = set(w["attributed_tcp"])
        else:
            raise ValueError(f"Unknown mode: {mode}")

        for p in ro_set:
            if per_tool_fs.get((tool, p)) != "FS_RW":
                per_tool_fs[(tool, p)] = "FS_RO"
        for p in rw_set:
            per_tool_fs[(tool, p)] = "FS_RW"
        for ep in tcp_set:
            per_tool_tcp.add((tool, ep))

    out: Set[Tuple[str, str, str]] = set()
    for (tool, p), kind in per_tool_fs.items():
        out.add((tool, kind, p))
    for tool, ep in per_tool_tcp:
        out.add((tool, "TCP", ep))
    return out


def evaluate_per_tool_attribution(
    parsed_runs: List[Dict[str, Any]],
    gt_per_tool_required: Set[Tuple[str, str, str]],
    gt_per_tool_optional_aux: Optional[Set[Tuple[str, str, str]]] = None,
) -> Dict[str, Any]:
    """
    Evaluates per-tool `(tool, kind, resource)` attribution with Precision, Recall, F1, FP, FN.
    Compares:
      - `Raw_No_Denoise` (run 0)
      - `Naive_Idle_Only` (run 0)
      - `Gen2B_SingleRun` (run 0, frozen general_profiler.py)
      - `Gen2B_MultiRun_Intersect` (across all provided runs, filtering 1-shot noise)
    Ground truth is STRICTLY non-circular: optional aux entries (e.g. SQLite -journal or
    parent dir open) are intersected ONLY with `raw` run-0 observations, NEVER with denoiser output.
    """
    assert len(parsed_runs) >= 1
    raw_0 = _extract_per_tool_resources(parsed_runs[0], "raw")
    naive_0 = _extract_per_tool_resources(parsed_runs[0], "naive_idle")
    gen_0 = _extract_per_tool_resources(parsed_runs[0], "gen2b")

    # Multi-run intersection for non-1-shot persistence (when >=2 runs given)
    if len(parsed_runs) >= 2:
        counts: Counter[Tuple[str, str, str]] = Counter()
        for pr in parsed_runs:
            for item in _extract_per_tool_resources(pr, "gen2b"):
                counts[item] += 1
        thresh = max(2, (len(parsed_runs) + 1) // 2)
        gen_multi = {item for item, c in counts.items() if c >= thresh}
    else:
        gen_multi = set(gen_0)

    aux = (gt_per_tool_optional_aux or set()) & raw_0
    gt_pos = set(gt_per_tool_required) | aux

    def score(pred: Set[Tuple[str, str, str]]) -> Dict[str, Any]:
        tp_set = pred & gt_pos
        fp_set = pred - gt_pos
        fn_set = gt_pos - pred
        tp, fp, fn = len(tp_set), len(fp_set), len(fn_set)
        prec = round(tp / (tp + fp), 4) if (tp + fp) else 1.0
        rec = round(tp / (tp + fn), 4) if (tp + fn) else 1.0
        f1 = round(2 * prec * rec / (prec + rec), 4) if (prec + rec) else 0.0
        return {
            "tp": tp, "fp": fp, "fn": fn,
            "precision": prec, "recall": rec, "f1": f1,
            "fp_sample": [f"{t}|{k}|{r}" for (t, k, r) in sorted(fp_set)[:8]],
            "fn_sample": [f"{t}|{k}|{r}" for (t, k, r) in sorted(fn_set)[:8]],
        }

    return {
        "gt_positive_count": len(gt_pos),
        "raw_total_observed": len(raw_0),
        "Raw_No_Denoise": score(raw_0),
        "Naive_Idle_Only": score(naive_0),
        "Gen2B_SingleRun": score(gen_0),
        "Gen2B_MultiRun_Intersect": score(gen_multi),
    }


# ---------------------------------------------------------------------------
# 2. Universal Observed Resource Footprint Synthesizer (Pillar 2)
# ---------------------------------------------------------------------------

def _to_rel(path: str, ws_root: str) -> Optional[str]:
    wn = os.path.normpath(ws_root)
    pn = os.path.normpath(path)
    if pn == wn:
        return "/"
    pref = wn.rstrip("/") + "/"
    if not pn.startswith(pref):
        return None
    return "/" + pn[len(pref):].lstrip("/")


def _normalize_fixed_rel(rel: str) -> str:
    """
    Server-agnostic structural generalization for fixed auxiliary workspace paths:
      - SQLite/DuckDB journals/WAL/SHM (`*.db-journal`, `*.db-wal`, `*.db-shm`, `*.duckdb.wal`) -> `*.db*`
      - Git internal lock/object/ref files (`.../.git/...`) -> `.../.git/*`
      - Atomic temp files (`.../memory.jsonl.*.tmp`, `.../.~xxxx.tmp`) -> `<parent>/*`
    """
    for sfx in ("-journal", "-wal", "-shm"):
        if rel.endswith(sfx):
            return rel[:-len(sfx)] + "*"
    if rel.endswith(".wal"):
        return rel[:-4] + "*"
    if "/.git/" in rel or rel.endswith("/.git"):
        idx = rel.find("/.git")
        return rel[:idx] + "/.git/*"
    base = os.path.basename(rel)
    if base.endswith(".tmp") or base.startswith(".~"):
        parent = os.path.dirname(rel).rstrip("/")
        return (parent + "/*") if parent else "/*"
    return rel


@dataclass
class ToolFootprintRule:
    tool: str
    # Argument-bound templates: (arg_key, perm: "RO"|"RW", kind: "path"|"file_uri"|"parent_dir"|"sibling_star")
    param_fs_templates: Set[Tuple[str, str, str]] = field(default_factory=set)
    # Argument-bound network templates: arg_key (e.g. "uri", "url")
    param_net_keys: Set[str] = field(default_factory=set)
    # Tool-fixed workspace rules: (perm: "RO"|"RW", rel_pattern)
    fixed_fs_rules: Set[Tuple[str, str]] = field(default_factory=set)
    # Tool-fixed TCP endpoints: "host:port"
    fixed_net_targets: Set[str] = field(default_factory=set)
    # Diagnostic flags
    is_ram_only: bool = False
    is_code_exec_excluded: bool = False
    runs_observed: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "param_fs_templates": sorted(list(x) for x in self.param_fs_templates),
            "param_net_keys": sorted(self.param_net_keys),
            "fixed_fs_rules": sorted(list(x) for x in self.fixed_fs_rules),
            "fixed_net_targets": sorted(self.fixed_net_targets),
            "is_ram_only": self.is_ram_only,
            "is_code_exec_excluded": self.is_code_exec_excluded,
            "runs_observed": self.runs_observed,
        }


@dataclass
class CallerGrant:
    """Explicit caller-approved safety envelope intersected with any candidate Footprint."""
    allowed_ro_prefixes: Tuple[str, ...] = ("/",)
    allowed_rw_prefixes: Tuple[str, ...] = ("/",)
    denied_prefixes: Tuple[str, ...] = ()
    allowed_net_targets: Optional[Set[str]] = None  # None means allow any localhost test target; set() means DENY all

    def permits_fs(self, rel: str, perm: str) -> bool:
        raw = rel.rstrip("*")
        clean = posixpath.normpath("/" + raw.lstrip("/")) if raw else "/"
        for dp in self.denied_prefixes:
            dp_n = posixpath.normpath("/" + dp.lstrip("/")).rstrip("/")
            if clean == dp_n or clean.startswith(dp_n + "/"):
                return False
        prefixes = self.allowed_rw_prefixes if perm == "RW" else (self.allowed_ro_prefixes + self.allowed_rw_prefixes)
        for ap in prefixes:
            if ap == "/":
                return True
            ap_n = posixpath.normpath("/" + ap.lstrip("/")).rstrip("/")
            if clean == ap_n or clean.startswith(ap_n + "/"):
                return True
        return False

    def permits_net(self, ep: str) -> bool:
        if self.allowed_net_targets is None:
            return True
        return ep in self.allowed_net_targets


class FootprintSynthesizer:
    """
    Black-box per-tool candidate policy synthesizer over K profiling traces.
    """

    def __init__(self, code_exec_tools: Optional[Set[str]] = None) -> None:
        self.code_exec_tools = set(code_exec_tools or set())
        self.rules: Dict[str, ToolFootprintRule] = {}

    def fit(self, training_runs: List[Dict[str, Any]]) -> Dict[str, ToolFootprintRule]:
        """
        Each item in `training_runs`:
          {
            "ws_root": "/tmp/.../ws",
            "calls": [{"label": ..., "tool": ..., "args": {...}}, ...],
            "parsed": <output of general_profiler.parse_and_align_general(...)>,
          }
        """
        tool_run_count: Counter[str] = Counter()
        tool_param_fs: Dict[str, Set[Tuple[str, str, str]]] = defaultdict(set)
        tool_param_net: Dict[str, Set[str]] = defaultdict(set)
        tool_fixed_fs_counts: Dict[str, Counter[Tuple[str, str]]] = defaultdict(Counter)
        tool_fixed_net_counts: Dict[str, Counter[str]] = defaultdict(Counter)
        all_tools: Set[str] = set()

        for run in training_runs:
            ws_root = str(Path(run["ws_root"]).resolve())
            per_win = run["parsed"].get("per_window", {})
            tools_seen_this_run: Set[str] = set()
            fixed_fs_seen_this_run: Dict[str, Set[Tuple[str, str]]] = defaultdict(set)
            fixed_net_seen_this_run: Dict[str, Set[str]] = defaultdict(set)

            for call_rec in run["calls"]:
                lbl = call_rec["label"]
                tool = call_rec["tool"]
                args = call_rec.get("args") or {}
                all_tools.add(tool)
                tools_seen_this_run.add(tool)
                if tool in self.code_exec_tools:
                    continue
                w = per_win.get(lbl)
                if not w:
                    continue

                # Flatten top-level string arguments for binding discovery
                str_args: List[Tuple[str, str]] = []
                for k, v in args.items():
                    if isinstance(v, str) and v:
                        str_args.append((k, v))
                    elif isinstance(v, list):
                        for item in v:
                            if isinstance(item, str) and item:
                                str_args.append((k, item))

                # Collect attributed FS events using MUTATION-AWARE RO vs RW classification!
                # Key insight connecting Contribution 1 & Contribution 3:
                # Libraries like SQLite open databases with `O_RDWR` even for pure `SELECT`
                # (`read_query`), yet issue ZERO `write`/`pwrite64`/`fsync` syscalls and create
                # no `-journal`/`.tmp` files. Relying on actual observed write/create activity
                # (`files_written` or auxiliary write artifacts) lets black-box Footprint
                # automatically synthesize `RO` for read-only DB queries instead of over-granting `RW`!
                actual_written = set(w.get("files_written", []))
                fs_perm: Dict[str, str] = {}
                for p in w.get("attributed_files_ro", []):
                    rel = _to_rel(p, ws_root)
                    if rel is not None:
                        fs_perm[rel] = "RO"
                for p in w.get("attributed_files_rw", []):
                    rel = _to_rel(p, ws_root)
                    if rel is not None:
                        base = os.path.basename(rel)
                        is_real_mut = (
                            (p in actual_written)
                            or base.endswith(("-journal", "-wal", "-shm", ".tmp", ".lock"))
                            or base.startswith((".~", "tmp_obj_"))
                            or ("/.git/" in rel and ("COMMIT_EDITMSG" in base or "logs/" in rel))
                        )
                        if is_real_mut:
                            fs_perm[rel] = "RW"
                        elif rel not in fs_perm:
                            fs_perm[rel] = "RO"

                # Bind observed paths against string arguments
                for rel, perm in fs_perm.items():
                    bound = False
                    for ak, av in str_args:
                        # 1) Direct path or file:// URI
                        cand_av = av[7:] if av.startswith("file://") else av
                        kind_prefix = "file_uri" if av.startswith("file://") else "path"
                        arg_rel = _to_rel(cand_av, ws_root) if os.path.isabs(cand_av) else None
                        if arg_rel is None and not os.path.isabs(cand_av) and cand_av not in (".", "./"):
                            # Relative filename inside workspace (e.g. S20 "hello.py" or S21 "b.txt")
                            if rel.endswith("/" + cand_av.lstrip("/")):
                                tool_param_fs[tool].add((ak, perm, "rel_suffix"))
                                bound = True
                                continue
                        if arg_rel is not None:
                            if rel == arg_rel:
                                tool_param_fs[tool].add((ak, perm, kind_prefix))
                                bound = True
                            elif rel.startswith(arg_rel.rstrip("/") + "/"):
                                tool_param_fs[tool].add((ak, perm, "dir_subtree"))
                                bound = True
                            elif rel.startswith(arg_rel + "-") or rel.startswith(arg_rel + "."):
                                tool_param_fs[tool].add((ak, perm, "sibling_star"))
                                bound = True
                            else:
                                # Sibling atomic temp file created in the exact parent dir of arg_rel (e.g. Excel .~xxx.tmp)
                                base = os.path.basename(rel)
                                if (base.endswith(".tmp") or base.startswith(".~")) and os.path.dirname(rel) == os.path.dirname(arg_rel):
                                    tool_param_fs[tool].add((ak, perm, "parent_tmp"))
                                    bound = True
                    if not bound:
                        norm_rel = _normalize_fixed_rel(rel)
                        # Ignore bare "/" parent-dir stat when a child rule already exists
                        fixed_fs_seen_this_run[tool].add((perm, norm_rel))

                # Bind observed TCP endpoints against URL arguments
                for ep in w.get("attributed_tcp", []):
                    bound_net = False
                    for ak, av in str_args:
                        if av.startswith(("http://", "https://")):
                            u = urlparse(av)
                            if u.hostname:
                                port = u.port or (443 if u.scheme == "https" else 80)
                                if f"{u.hostname}:{port}" == ep:
                                    tool_param_net[tool].add(ak)
                                    bound_net = True
                    if not bound_net:
                        fixed_net_seen_this_run[tool].add(ep)

            for t in tools_seen_this_run:
                tool_run_count[t] += 1
            for t, pairs in fixed_fs_seen_this_run.items():
                for pr in pairs:
                    tool_fixed_fs_counts[t][pr] += 1
            for t, eps in fixed_net_seen_this_run.items():
                for ep in eps:
                    tool_fixed_net_counts[t][ep] += 1

        # Build final rules with multi-run frequency threshold for non-parameterized TCP endpoints!
        self.rules = {}
        for t in sorted(all_tools):
            n_runs = tool_run_count[t]
            r = ToolFootprintRule(tool=t, runs_observed=n_runs)
            if t in self.code_exec_tools:
                r.is_code_exec_excluded = True
                self.rules[t] = r
                continue

            # Upgrade RO -> RW if same param template had both
            merged_pfs: Dict[Tuple[str, str], str] = {}
            for ak, perm, kind in tool_param_fs[t]:
                if merged_pfs.get((ak, kind)) != "RW":
                    merged_pfs[(ak, kind)] = perm
            for (ak, kind), perm in merged_pfs.items():
                r.param_fs_templates.add((ak, perm, kind))
            r.param_net_keys = set(tool_param_net[t])

            # Fixed FS rules: merge RO/RW per normalized path; if a tool only had exact arg-bound
            # paths, drop spurious bare "/" directory opens.
            merged_ffs: Dict[str, str] = {}
            for (perm, norm_rel), cnt in tool_fixed_fs_counts[t].items():
                # For K >= 2 runs, require fixed resource to recur (or be a deterministic journal/dir)
                if n_runs >= 2 and cnt < max(2, (n_runs + 1) // 2):
                    continue
                if merged_ffs.get(norm_rel) != "RW":
                    merged_ffs[norm_rel] = perm
            # If concrete child rules or param rules exist, drop overly broad bare "/"
            if "/" in merged_ffs and (len(merged_ffs) > 1 or r.param_fs_templates):
                merged_ffs.pop("/", None)
            # If both /foo.db and /foo.db* exist, keep /foo.db* with max perm
            for nr in list(merged_ffs.keys()):
                if (nr + "*") in merged_ffs:
                    if merged_ffs[nr] == "RW":
                        merged_ffs[nr + "*"] = "RW"
                    merged_ffs.pop(nr, None)
            for norm_rel, perm in merged_ffs.items():
                r.fixed_fs_rules.add((perm, norm_rel))

            # Fixed TCP rules: multi-run frequency filter (cnt >= ceil(K/2) when K >= 2) purges 1-shot telemetry!
            net_thresh = max(2, (n_runs + 1) // 2) if n_runs >= 2 else 1
            for ep, cnt in tool_fixed_net_counts[t].items():
                if cnt >= net_thresh:
                    r.fixed_net_targets.add(ep)

            if not (r.param_fs_templates or r.param_net_keys or r.fixed_fs_rules or r.fixed_net_targets):
                r.is_ram_only = True
            self.rules[t] = r

        return self.rules

    def instantiate_policy(
        self,
        tool: str,
        arguments: Dict[str, Any],
        visible_root: Path,
        caller_grant: Optional[CallerGrant] = None,
    ) -> Tuple[str, Tuple[str, ...], Tuple[str, ...], List[str]]:
        """
        Instantiates a concrete `(default_perm, fs_rules, net_targets, audit_warnings)` for an
        unseen live call `(tool, arguments)` intersected with `caller_grant`.
        """
        grant = caller_grant or CallerGrant()
        rule = self.rules.get(tool)
        warnings: List[str] = []
        if rule is None or rule.is_code_exec_excluded:
            return "DENY", (), (), [f"unconverged_or_code_exec:{tool}"]

        fs_rules_set: Set[str] = set()
        net_set: Set[str] = set()
        vis_str = str(visible_root)

        # 1. Fixed FS rules (intersected with caller_grant!)
        for perm, rel in rule.fixed_fs_rules:
            if grant.permits_fs(rel, perm):
                fs_rules_set.add(f"{perm}:{rel}")
            else:
                warnings.append(f"STRIPPED_BY_GRANT:{perm}:{rel}")

        # 2. Parameter-bound FS templates
        for ak, perm, kind in rule.param_fs_templates:
            raw_v = arguments.get(ak)
            vals = raw_v if isinstance(raw_v, list) else ([raw_v] if isinstance(raw_v, str) else [])
            for av in vals:
                if not isinstance(av, str) or not av:
                    continue
                if kind == "file_uri":
                    if not av.startswith("file://"):
                        continue
                    av = av[7:]
                if kind == "rel_suffix":
                    # Relative file inside any granted subtree (canonicalized against .. traversal)
                    rel_clean = posixpath.normpath("/" + av.lstrip("/"))
                    if grant.permits_fs(rel_clean, perm):
                        fs_rules_set.add(f"{perm}:{rel_clean}")
                    else:
                        warnings.append(f"STRIPPED_BY_GRANT:{perm}:{rel_clean}")
                    continue
                rel = _to_rel(av, vis_str) if os.path.isabs(av) else None
                if rel is None:
                    warnings.append(f"ARG_OUTSIDE_ROOT:{ak}={av}")
                    continue
                if kind in ("path", "file_uri"):
                    if grant.permits_fs(rel, perm):
                        fs_rules_set.add(f"{perm}:{rel}")
                    else:
                        warnings.append(f"STRIPPED_BY_GRANT:{perm}:{rel}")
                elif kind == "dir_subtree":
                    if grant.permits_fs(rel, perm):
                        fs_rules_set.add(f"{perm}:{rel}")
                        fs_rules_set.add(f"{perm}:{rel.rstrip('/')}/*")
                    else:
                        warnings.append(f"STRIPPED_BY_GRANT:{perm}:{rel}")
                elif kind == "sibling_star":
                    pat = rel + "*"
                    if grant.permits_fs(rel, perm):
                        fs_rules_set.add(f"{perm}:{pat}")
                    else:
                        warnings.append(f"STRIPPED_BY_GRANT:{perm}:{pat}")
                elif kind == "parent_tmp":
                    parent = os.path.dirname(rel).rstrip("/")
                    pat = (parent + "/*") if parent else "/*"
                    if grant.permits_fs(rel, perm):
                        fs_rules_set.add(f"{perm}:{rel}")
                        fs_rules_set.add(f"{perm}:{pat}")
                    else:
                        warnings.append(f"STRIPPED_BY_GRANT:{perm}:{pat}")

        # 3. Fixed Net targets (intersected with caller_grant!)
        for ep in rule.fixed_net_targets:
            if grant.permits_net(ep):
                net_set.add(ep)
            else:
                warnings.append(f"STRIPPED_NET_BY_GRANT:{ep}")

        # 4. Parameter-bound Net targets
        for ak in rule.param_net_keys:
            av = arguments.get(ak)
            if isinstance(av, str) and av.startswith(("http://", "https://")):
                u = urlparse(av)
                if u.hostname:
                    port = u.port or (443 if u.scheme == "https" else 80)
                    ep = f"{u.hostname}:{port}"
                    if grant.permits_net(ep):
                        net_set.add(ep)
                    else:
                        warnings.append(f"STRIPPED_NET_BY_GRANT:{ep}")

        return "DENY", tuple(sorted(fs_rules_set)), tuple(sorted(net_set)), warnings


# ---------------------------------------------------------------------------
# 3. Baselines: Whole-Process Exact Union (sandlock-learn-like) & Schema-Only Heuristic
# ---------------------------------------------------------------------------

class WholeProcessExactUnionBaseline:
    """
    Whole-process exact union baseline (modeled faithfully on upstream
    `sandlock/crates/sandlock-cli/src/learn.rs` which records exact observed
    paths/endpoints and explicitly refuses granting `/`):
      - NO artificial `RW:/*` inflation!
      - Grants the exact union of observed training paths (with journal/temp
        sibling generalization for DB/lock files) and observed TCP endpoints to
        EVERY tool window and idle — demonstrating BOTH:
          (a) lack of per-tool separation on fixed DB/Multi-DSN servers (S4, S11, H3), AND
          (b) lack of argument parameterization on unseen paths (S1, H2 -> high False-Deny
              unless manually widened to whole directories!).
    """

    def __init__(self) -> None:
        self.union_fs: Set[Tuple[str, str]] = set()
        self.union_net: Set[str] = set()

    def fit(self, training_runs: List[Dict[str, Any]]) -> None:
        fs_perm: Dict[str, str] = {}
        for run in training_runs:
            ws_root = str(Path(run["ws_root"]).resolve())
            for _lbl, w in run["parsed"].get("per_window", {}).items():
                for p in w.get("attributed_files_ro", []):
                    rel = _to_rel(p, ws_root)
                    if rel and rel != "/":
                        norm = _normalize_fixed_rel(rel)
                        if fs_perm.get(norm) != "RW":
                            fs_perm[norm] = "RO"
                for p in w.get("attributed_files_rw", []):
                    rel = _to_rel(p, ws_root)
                    if rel and rel != "/":
                        fs_perm[_normalize_fixed_rel(rel)] = "RW"
                for ep in w.get("attributed_tcp", []):
                    self.union_net.add(ep)
        self.union_fs = {(perm, rel) for rel, perm in fs_perm.items()}

    def instantiate_policy(self) -> Tuple[str, Tuple[str, ...], Tuple[str, ...]]:
        # Strictly observed paths only — ZERO artificial `RW:/*` widening!
        fs_rules = tuple(sorted(f"{p}:{r}" for p, r in self.union_fs))
        return "DENY", fs_rules, tuple(sorted(self.union_net))


class SchemaOnlyHeuristicBaseline:
    """
    Black-box Schema-Only Heuristic baseline (zero source code, zero dynamic OS trace).
    Inspects only MCP tool names and JSON Schema path/URL argument names.
    Note: Distinct from source-analyzing systems like MCP-FSD (2610.22301v1), which can
    inspect server source code for CLI flags or TOML config paths (discussed in Related Work).
    """

    RO_VERBS = ("read", "get", "list", "search", "describe", "log", "diff", "status", "query", "info", "head", "directory")
    RW_VERBS = ("write", "create", "edit", "add", "update", "delete", "remove", "commit", "move", "append", "set", "insert")
    PATH_KEYS = ("path", "file_path", "filename", "directory", "dir", "uri", "source", "destination")
    URL_KEYS = ("url", "uri")

    def instantiate_policy(
        self,
        tool: str,
        arguments: Dict[str, Any],
        visible_root: Path,
    ) -> Tuple[str, Tuple[str, ...], Tuple[str, ...]]:
        tl = tool.lower()
        is_rw = any(v in tl for v in self.RW_VERBS) and not tl.startswith("read_")
        perm = "RW" if is_rw else "RO"
        fs_rules: Set[str] = set()
        net_set: Set[str] = set()
        vis_str = str(visible_root)

        for k, v in (arguments or {}).items():
            kl = k.lower()
            if isinstance(v, str) and v:
                if kl in self.URL_KEYS and v.startswith(("http://", "https://")):
                    u = urlparse(v)
                    if u.hostname:
                        port = u.port or (443 if u.scheme == "https" else 80)
                        net_set.add(f"{u.hostname}:{port}")
                elif any(pk in kl for pk in self.PATH_KEYS):
                    cv = v[7:] if v.startswith("file://") else v
                    rel = _to_rel(cv, vis_str) if os.path.isabs(cv) else None
                    if rel:
                        fs_rules.add(f"{perm}:{rel}")

        return "DENY", tuple(sorted(fs_rules)), tuple(sorted(net_set))


# ---------------------------------------------------------------------------
# 4. T1 Privilege Exposure * Time Product Analytical Model (Pillar 4)
# ---------------------------------------------------------------------------

def compute_exposure_time_product(
    steps: List[Dict[str, Any]],
    think_time_s: float,
    capability_weights: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """
    Analytical T1 Privilege Exposure * Time Product model parameterized by VM-measured
    per-call durations (unit capability weights w(c)=1.0 by default across distinct classes).
    Compares:
      - `Static_Exact_Union`: union(all caps) exposed for 100% of total wall-clock time.
      - `Meta_MCPGuard_Exact`: per-call caps during active call, restores union during idle.
      - `Meta_MCPGuard_DenyIdle`: per-call caps during active call + idle closed (matches Ours
        on Exposure*Time, demonstrating that idle reduction stems from default-closed idle semantic).
      - `Ours_Windowed`: per-call caps during active call + default-closed idle (`CapEff=0`).
    """
    weights = capability_weights or {}
    all_caps: Set[str] = set()
    for st in steps:
        all_caps |= set(st["caps"])

    def cap_weight(cset: Set[str]) -> float:
        return sum(weights.get(c, 1.0) for c in cset)

    union_w = cap_weight(all_caps)
    n = len(steps)
    idle_gaps = max(0, n - 1)
    active_ms = sum(float(st["duration_ms"]) for st in steps)
    idle_ms = idle_gaps * (think_time_s * 1000.0)
    total_ms = active_ms + idle_ms

    static_et = union_w * total_ms
    ours_et = sum(cap_weight(set(st["caps"])) * float(st["duration_ms"]) for st in steps)
    mcpguard_exact_et = ours_et + (union_w * idle_ms)
    mcpguard_deny_idle_et = ours_et

    red_ours = round((1.0 - ours_et / static_et) * 100.0, 2) if static_et > 0 else 0.0
    red_mcpg_exact = round((1.0 - mcpguard_exact_et / static_et) * 100.0, 2) if static_et > 0 else 0.0
    red_mcpg_deny_idle = round((1.0 - mcpguard_deny_idle_et / static_et) * 100.0, 2) if static_et > 0 else 0.0

    per_cap_pct: Dict[str, float] = {}
    for c in sorted(all_caps):
        c_ms = sum(float(st["duration_ms"]) for st in steps if c in st["caps"])
        per_cap_pct[c] = round((c_ms / total_ms) * 100.0, 3) if total_ms > 0 else 0.0

    return {
        "think_time_s": think_time_s,
        "unit_capability_weight": 1.0,
        "total_wall_ms": round(total_ms, 2),
        "active_ms": round(active_ms, 2),
        "idle_ms": round(idle_ms, 2),
        "union_caps": sorted(all_caps),
        "static_union_et": round(static_et, 2),
        "mcpguard_exact_et": round(mcpguard_exact_et, 2),
        "mcpguard_deny_idle_et": round(mcpguard_deny_idle_et, 2),
        "ours_windowed_et": round(ours_et, 2),
        "ours_reduction_pct": red_ours,
        "mcpguard_exact_reduction_pct": red_mcpg_exact,
        "mcpguard_deny_idle_reduction_pct": red_mcpg_deny_idle,
        "ours_per_cap_exposed_pct": per_cap_pct,
    }
