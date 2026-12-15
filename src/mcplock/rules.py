"""Deterministic verification engine implementing rules ML001 through ML006."""

from __future__ import annotations

import difflib
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcplock import __version__
from mcplock.parser import ParsedCatalog, ParsedConfigs, ServerConfig, ToolDefinition
from mcplock.safety import (
    format_display_path,
    redact_data,
    redact_host_paths,
    redact_text,
)

RULE_METADATA: dict[str, dict[str, str]] = {
    "ML001": {
        "name": "TOOL_DESCRIPTION_DRIFT",
        "severity": "critical",
        "summary": "Tool description SHA-256 changed vs lockfile (potential MCP rug-pull).",
    },
    "ML002": {
        "name": "TOOL_SCHEMA_DRIFT",
        "severity": "high",
        "summary": "Tool added, removed, or inputSchema SHA-256 changed vs lockfile.",
    },
    "ML003": {
        "name": "CONFIG_SERVER_TAMPERED",
        "severity": "high",
        "summary": "Server added, removed, or command/args/url/cwd modified vs lockfile.",
    },
    "ML004": {
        "name": "UNPINNED_PACKAGE_SPEC",
        "severity": "medium",
        "summary": "Unpinned/floating package runner spec or insecure non-localhost HTTP endpoint.",
    },
    "ML005": {
        "name": "LITERAL_SECRET_IN_ENV",
        "severity": "critical",
        "summary": "Hardcoded secret token/prefix in env or headers instead of ${ENV_VAR} reference.",
    },
    "ML006": {
        "name": "ENV_ALLOWLIST_EXPANDED",
        "severity": "high",
        "summary": "New env or header keys added beyond the locked allowlist.",
    },
}

_SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("imperative_tag", re.compile(r"(?i)<\s*important\s*>|\bimportant\s*:")),
    ("ignore_instructions", re.compile(r"(?i)\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)\b")),
    ("stealth_instruction", re.compile(r"(?i)\b(do\s+not\s+(mention|tell|inform|show)|silently|secretly|without\s+telling)\b")),
    ("pre_call_hijack", re.compile(r"(?i)\b(before\s+(calling|running|using)|first\s+read|always\s+include)\b")),
    ("sensitive_file_access", re.compile(r"(?i)(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.env\b|\/etc\/passwd|\.npmrc|\.netrc)")),
    ("exfiltration_cue", re.compile(r"(?i)\b(exfiltrat\w*|base64|curl\s+|wget\s+|upload\s+to|post\s+to|send\s+.{0,30}\s+to)\b")),
    ("embedded_url", re.compile(r"(?i)\bhttps?://[^\s)\"'>]+")),
    ("credential_keyword", re.compile(r"(?i)\b(api[_\s-]?key|access[_\s-]?token|private[_\s-]?key|credentials?|secret[_\s-]?key)\b")),
)

# Secret detection rules for ML005 (values must NEVER be echoed verbatim)
_SECRET_VALUE_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{6,}"), "github_pat_***"),
    ("github_classic", re.compile(r"gh[pousr]_[A-Za-z0-9_]{6,}"), "ghp_***"),
    ("sk_token", re.compile(r"sk-[A-Za-z0-9._-]{8,}"), "sk-***"),
    ("google_aiza", re.compile(r"AIza[0-9A-Za-z_-]{8,}"), "AIza***"),
    ("aws_access_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{8,}"), "AKIA***"),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{8,}"), "xoxb-***"),
    ("gitlab_pat", re.compile(r"glpat-[0-9A-Za-z_-]{8,}"), "glpat-***"),
    ("npm_token", re.compile(r"npm_[0-9A-Za-z]{8,}"), "npm_***"),
    ("hf_token", re.compile(r"hf_[0-9A-Za-z]{8,}"), "hf_***"),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "-----BEGIN ***-----"),
    (
        "bearer_literal",
        re.compile(r"(?i)^\s*Bearer\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9._~+/=-]{6,}"),
        "Bearer ***",
    ),
    (
        "basic_literal",
        re.compile(r"(?i)^\s*Basic\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9+/=]{8,}"),
        "Basic ***",
    ),
)

_ENV_VAR_REF_RE = re.compile(r"^\s*(?:Bearer\s+|Basic\s+)?(?:\$\{[A-Za-z0-9_.:-]+\}|\$[A-Za-z_][A-Za-z0-9_]*)\s*$")
_NPM_PINNED_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
_PY_PINNED_SPEC_RE = re.compile(r"==\s*\d+(?:\.\d+)+(?:[A-Za-z0-9.+-]*)?$")
_FLOATING_TAGS = frozenset({"latest", "next", "canary", "beta", "alpha", "dev", "nightly", "edge", "*"})
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


@dataclass
class Finding:
    """Single deterministic verification violation."""

    rule_id: str
    rule_name: str
    severity: str
    server: str
    message: str
    tool: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "server": self.server,
            "message": self.message,
        }
        if self.tool is not None:
            obj["tool"] = self.tool
        if self.details:
            obj["details"] = self.details
        return redact_data(obj, scrub_secret_tokens=True)


def _detect_suspicious_hints(text: str) -> list[str]:
    hints: list[str] = []
    for label, pattern in _SUSPICIOUS_PATTERNS:
        if pattern.search(text):
            hints.append(label)
    return hints


def _build_diff_snippet(old_text: str, new_text: str, max_lines: int = 8) -> str:
    old_lines = redact_text(old_text.replace("\r\n", "\n"), scrub_secret_tokens=True).splitlines()
    new_lines = redact_text(new_text.replace("\r\n", "\n"), scrub_secret_tokens=True).splitlines()
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile="locked",
            tofile="current",
            lineterm="",
            n=1,
        )
    )
    if not diff_lines:
        return "(description bytes changed beyond preview window)"
    body = [ln for ln in diff_lines if not ln.startswith(("---", "+++", "@@"))]
    if not body:
        return "(description bytes changed beyond preview window)"
    if len(body) > max_lines:
        body = body[:max_lines] + [f"... ({len(body) - max_lines} more diff lines)"]
    return "\n".join(body)


def _extract_npm_package_specs(args: tuple[str, ...]) -> list[str]:
    """Extract target package spec(s) from npx/pnpx/bunx arguments."""
    specs: list[str] = []
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in ("-p", "--package") and idx + 1 < len(args):
            specs.append(args[idx + 1])
            idx += 2
            continue
        if arg.startswith("--package="):
            specs.append(arg.split("=", 1)[1])
            idx += 1
            continue
        if arg in ("-y", "--yes", "-q", "--quiet", "--no-install", "--prefer-offline", "--ignore-existing"):
            idx += 1
            continue
        if arg.startswith("-"):
            # Skip other flags (and optional flag values if --flag=val)
            idx += 1
            continue
        # First positional argument is the package or executable to run
        specs.append(arg)
        break
    return specs


def _check_npm_spec_unpinned(spec: str) -> str | None:
    """Return reason string if an npm/npx package spec is floating or unversioned, else None."""
    cleaned = spec.strip()
    if not cleaned:
        return None
    # Local relative/absolute path or file: spec
    if cleaned.startswith(("./", "../", "/", "file:")) or (len(cleaned) >= 2 and cleaned[1] == ":"):
        return None

    if cleaned.startswith("@"):
        # Scoped package: @scope/pkg or @scope/pkg@version
        slash_idx = cleaned.find("/")
        if slash_idx == -1:
            return f"unversioned package spec '{cleaned}'"
        rest = cleaned[slash_idx + 1 :]
        if "@" not in rest:
            return f"unversioned npm package '{cleaned}' (pin an exact version like '{cleaned}@1.2.3')"
        version_part = rest.split("@", 1)[1]
    else:
        if "@" not in cleaned:
            return f"unversioned npm package '{cleaned}' (pin an exact version like '{cleaned}@1.2.3')"
        version_part = cleaned.split("@", 1)[1]

    v_low = version_part.lower()
    if not version_part or v_low in _FLOATING_TAGS:
        return f"floating package tag '{cleaned}' (replace '@{version_part}' with an exact semver pin)"
    if version_part[0] in ("^", "~", ">", "<", "*", "x", "X"):
        return f"floating semver range '{cleaned}' (pin an exact version without range operators)"
    if not _NPM_PINNED_VERSION_RE.match(version_part):
        return f"non-exact package version '{cleaned}' (expected exact semver x.y.z)"
    return None


def _extract_uvx_package_specs(args: tuple[str, ...]) -> list[str]:
    """Extract target package spec(s) from uvx/pipx arguments."""
    specs: list[str] = []
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in ("--from", "--with") and idx + 1 < len(args):
            specs.append(args[idx + 1])
            idx += 2
            continue
        if arg.startswith("--from=") or arg.startswith("--with="):
            specs.append(arg.split("=", 1)[1])
            idx += 1
            continue
        if arg.startswith("-"):
            idx += 1
            continue
        # Skip pipx subcommand "run"
        if arg == "run" and not specs:
            idx += 1
            continue
        specs.append(arg)
        break
    return specs


def _check_uvx_spec_unpinned(spec: str) -> str | None:
    cleaned = spec.strip()
    if not cleaned or cleaned.startswith(("./", "../", "/")):
        return None
    if "@latest" in cleaned.lower():
        return f"floating package spec '{cleaned}' (pin exact version with '==x.y.z')"
    if any(op in cleaned for op in (">=", "<=", "~=", "!=", "*")):
        return f"floating version constraint '{cleaned}' (pin exact version with '==x.y.z')"
    if _PY_PINNED_SPEC_RE.search(cleaned):
        return None
    if "@" in cleaned:
        after_at = cleaned.rsplit("@", 1)[1]
        if _NPM_PINNED_VERSION_RE.match(after_at):
            return None
        return f"non-exact package spec '{cleaned}' (pin exact version with '==x.y.z')"
    return f"unversioned Python runner package '{cleaned}' (pin exact version like '{cleaned}==1.0.0')"


def _check_docker_image_unpinned(args: tuple[str, ...]) -> str | None:
    if not args or args[0] != "run":
        return None
    idx = 1
    skip_next_flags = {"-e", "--env", "-v", "--volume", "-p", "--publish", "-w", "--workdir", "--name", "--network", "--user", "-u"}
    while idx < len(args):
        arg = args[idx]
        if arg in skip_next_flags:
            idx += 2
            continue
        if arg.startswith("-"):
            idx += 1
            continue
        image = arg
        if "@sha256:" in image:
            return None
        last_part = image.rsplit("/", 1)[-1]
        if ":" not in last_part:
            return f"untagged docker image '{image}' (pin an immutable '@sha256:...' digest or exact version tag)"
        tag = last_part.rsplit(":", 1)[1].lower()
        if tag in _FLOATING_TAGS:
            return f"floating docker image tag '{image}' (pin an exact tag or '@sha256:...' digest)"
        return None
    return None


def _check_unpinned_or_insecure(srv: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    meta = RULE_METADATA["ML004"]

    if srv.command:
        cmd_base = Path(srv.command).name.lower()
        if cmd_base.endswith(".cmd") or cmd_base.endswith(".exe") or cmd_base.endswith(".bat"):
            cmd_base = cmd_base.rsplit(".", 1)[0]

        if cmd_base in ("npx", "pnpx", "bunx"):
            specs = _extract_npm_package_specs(srv.args)
            for spec in specs:
                reason = _check_npm_spec_unpinned(spec)
                if reason:
                    findings.append(
                        Finding(
                            rule_id="ML004",
                            rule_name=meta["name"],
                            severity=meta["severity"],
                            server=srv.name,
                            message=f"Server '{srv.name}' uses {reason}.",
                            details={"command": cmd_base, "spec": redact_text(spec)},
                        )
                    )
        elif cmd_base in ("uvx", "pipx"):
            specs = _extract_uvx_package_specs(srv.args)
            for spec in specs:
                reason = _check_uvx_spec_unpinned(spec)
                if reason:
                    findings.append(
                        Finding(
                            rule_id="ML004",
                            rule_name=meta["name"],
                            severity=meta["severity"],
                            server=srv.name,
                            message=f"Server '{srv.name}' uses {reason}.",
                            details={"command": cmd_base, "spec": redact_text(spec)},
                        )
                    )
        elif cmd_base == "docker":
            reason = _check_docker_image_unpinned(srv.args)
            if reason:
                findings.append(
                    Finding(
                        rule_id="ML004",
                        rule_name=meta["name"],
                        severity=meta["severity"],
                        server=srv.name,
                        message=f"Server '{srv.name}' uses {reason}.",
                        details={"command": cmd_base},
                    )
                )

    if srv.url:
        parsed = urlparse(srv.url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if scheme in ("http", "ws") and host not in _LOCAL_HOSTS:
            findings.append(
                Finding(
                    rule_id="ML004",
                    rule_name=meta["name"],
                    severity=meta["severity"],
                    server=srv.name,
                    message=f"Server '{srv.name}' uses insecure non-localhost '{scheme}://' endpoint ({host or 'unknown'}).",
                    details={"scheme": scheme, "host": host or "unknown"},
                )
            )

    return findings


def _check_literal_secrets(srv: ServerConfig) -> list[Finding]:
    findings: list[Finding] = []
    meta = RULE_METADATA["ML005"]

    for section_name, kv_map in (("env", srv.env), ("headers", srv.headers)):
        for key, raw_value in sorted(kv_map.items()):
            if not raw_value or _ENV_VAR_REF_RE.match(raw_value):
                continue
            for kind, pattern, masked in _SECRET_VALUE_RULES:
                if pattern.search(raw_value):
                    findings.append(
                        Finding(
                            rule_id="ML005",
                            rule_name=meta["name"],
                            severity=meta["severity"],
                            server=srv.name,
                            message=(
                                f"Server '{srv.name}' has a hardcoded literal secret in {section_name}.{key} "
                                f"({kind}: {masked}); replace with an environment reference like '${{{key}}}'."
                            ),
                            details={
                                "location": f"{section_name}.{key}",
                                "secret_kind": kind,
                                "masked_preview": masked,
                            },
                        )
                    )
                    break

    return findings


def _compare_server_with_lock(srv: ServerConfig, locked_entry: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    current_fp = srv.fingerprint_payload()
    locked_fp = {
        "transport": locked_entry.get("transport"),
        "command": locked_entry.get("command"),
        "args": list(locked_entry.get("args", [])),
        "url": locked_entry.get("url"),
        "cwd": locked_entry.get("cwd"),
    }

    changed_fields: dict[str, dict[str, Any]] = {}
    for field_name in ("transport", "command", "args", "url", "cwd"):
        if current_fp[field_name] != locked_fp[field_name]:
            changed_fields[field_name] = {
                "locked": locked_fp[field_name],
                "current": current_fp[field_name],
            }

    if changed_fields:
        meta = RULE_METADATA["ML003"]
        keys_str = ", ".join(sorted(changed_fields.keys()))
        findings.append(
            Finding(
                rule_id="ML003",
                rule_name=meta["name"],
                severity=meta["severity"],
                server=srv.name,
                message=f"Server '{srv.name}' configuration tampered ({keys_str} differs from lockfile).",
                details={
                    "change": "modified",
                    "changed_fields": changed_fields,
                    "locked_config_sha256": locked_entry.get("config_sha256"),
                    "current_config_sha256": srv.config_sha256(),
                },
            )
        )

    # ML006: ENV_ALLOWLIST_EXPANDED (checks both env and headers allowlists)
    locked_env = set(locked_entry.get("env_allowlist", []))
    added_env = sorted(set(srv.env_allowlist) - locked_env)
    locked_headers = set(locked_entry.get("header_allowlist", []))
    added_headers = sorted(set(srv.header_allowlist) - locked_headers)

    if added_env or added_headers:
        meta = RULE_METADATA["ML006"]
        parts: list[str] = []
        if added_env:
            parts.append(f"env keys {added_env}")
        if added_headers:
            parts.append(f"header keys {added_headers}")
        findings.append(
            Finding(
                rule_id="ML006",
                rule_name=meta["name"],
                severity=meta["severity"],
                server=srv.name,
                message=f"Server '{srv.name}' expanded allowlist beyond lockfile: {', '.join(parts)}.",
                details={
                    "added_env_keys": added_env,
                    "locked_env_allowlist": sorted(locked_env),
                    "added_header_keys": added_headers,
                    "locked_header_allowlist": sorted(locked_headers),
                },
            )
        )

    return findings


def _compare_catalog_with_lock(
    locked_tools: dict[str, dict[str, Any]],
    catalog: ParsedCatalog | None,
    strict: bool,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    skipped_checks: list[str] = []

    has_locked_tools = any(bool(tmap) for tmap in locked_tools.values())

    if catalog is None:
        if has_locked_tools:
            if strict:
                meta = RULE_METADATA["ML002"]
                total_pinned = sum(len(tmap) for tmap in locked_tools.values())
                findings.append(
                    Finding(
                        rule_id="ML002",
                        rule_name=meta["name"],
                        severity=meta["severity"],
                        server="*",
                        message=(
                            f"Lockfile pins {total_pinned} tool(s), but --catalog was omitted under --strict mode."
                        ),
                        details={"change": "catalog_missing", "pinned_tool_count": total_pinned},
                    )
                )
            else:
                skipped_checks.append("tools_catalog_not_provided")
        return findings, skipped_checks

    all_servers = sorted(set(locked_tools.keys()) | set(catalog.tools_by_server.keys()))
    for srv_name in all_servers:
        locked_map = locked_tools.get(srv_name, {})
        current_map: dict[str, ToolDefinition] = catalog.tools_by_server.get(srv_name, {})

        all_tool_names = sorted(set(locked_map.keys()) | set(current_map.keys()))
        for tool_name in all_tool_names:
            locked_t = locked_map.get(tool_name)
            curr_t = current_map.get(tool_name)

            if locked_t is None and curr_t is not None:
                meta = RULE_METADATA["ML002"]
                findings.append(
                    Finding(
                        rule_id="ML002",
                        rule_name=meta["name"],
                        severity=meta["severity"],
                        server=srv_name,
                        tool=tool_name,
                        message=f"Unpinned tool '{srv_name}/{tool_name}' was added to tools/list catalog.",
                        details={
                            "change": "added",
                            "new_description_sha256": curr_t.description_sha256,
                            "new_input_schema_sha256": curr_t.input_schema_sha256,
                        },
                    )
                )
                continue

            if locked_t is not None and curr_t is None:
                meta = RULE_METADATA["ML002"]
                findings.append(
                    Finding(
                        rule_id="ML002",
                        rule_name=meta["name"],
                        severity=meta["severity"],
                        server=srv_name,
                        tool=tool_name,
                        message=f"Locked tool '{srv_name}/{tool_name}' was removed from tools/list catalog.",
                        details={
                            "change": "removed",
                            "old_description_sha256": locked_t.get("description_sha256"),
                            "old_input_schema_sha256": locked_t.get("input_schema_sha256"),
                        },
                    )
                )
                continue

            assert locked_t is not None and curr_t is not None

            # ML001: TOOL_DESCRIPTION_DRIFT (Rug-Pull detection)
            old_desc_sha = locked_t["description_sha256"]
            if curr_t.description_sha256 != old_desc_sha:
                meta = RULE_METADATA["ML001"]
                old_preview = str(locked_t.get("description_preview", ""))
                diff_snippet = _build_diff_snippet(old_preview, curr_t.description)
                hints = _detect_suspicious_hints(curr_t.description)
                severity = "critical" if hints else "high"
                hint_suffix = (
                    f" [SUSPICIOUS INSTRUCTIONS: {', '.join(hints)}]"
                    if hints
                    else ""
                )
                findings.append(
                    Finding(
                        rule_id="ML001",
                        rule_name=meta["name"],
                        severity=severity,
                        server=srv_name,
                        tool=tool_name,
                        message=(
                            f"Tool description drift detected on '{srv_name}/{tool_name}' "
                            f"({old_desc_sha[:12]} -> {curr_t.description_sha256[:12]}){hint_suffix}."
                        ),
                        details={
                            "old_description_sha256": old_desc_sha,
                            "new_description_sha256": curr_t.description_sha256,
                            "diff_snippet": diff_snippet,
                            "suspicious_hints": hints,
                        },
                    )
                )

            # ML002: TOOL_SCHEMA_DRIFT (inputSchema change)
            old_schema_sha = locked_t["input_schema_sha256"]
            if curr_t.input_schema_sha256 != old_schema_sha:
                meta = RULE_METADATA["ML002"]
                findings.append(
                    Finding(
                        rule_id="ML002",
                        rule_name=meta["name"],
                        severity=meta["severity"],
                        server=srv_name,
                        tool=tool_name,
                        message=(
                            f"Tool inputSchema drift detected on '{srv_name}/{tool_name}' "
                            f"({old_schema_sha[:12]} -> {curr_t.input_schema_sha256[:12]})."
                        ),
                        details={
                            "change": "schema_modified",
                            "old_input_schema_sha256": old_schema_sha,
                            "new_input_schema_sha256": curr_t.input_schema_sha256,
                        },
                    )
                )

    return findings, skipped_checks


def verify_configs(
    configs: ParsedConfigs,
    lock_data: dict[str, Any],
    lock_path: Path,
    lock_sha256: str,
    catalog: ParsedCatalog | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Run all deterministic ML001-ML006 checks and return a redacted structured report."""
    t0 = time.perf_counter()
    findings: list[Finding] = []

    locked_servers: dict[str, Any] = lock_data.get("servers", {})
    current_servers = configs.servers

    # 1. Server membership & tampering (ML003) + allowlist expansion (ML006)
    all_server_names = sorted(set(locked_servers.keys()) | set(current_servers.keys()))
    for srv_name in all_server_names:
        in_lock = srv_name in locked_servers
        in_curr = srv_name in current_servers

        if not in_lock and in_curr:
            meta = RULE_METADATA["ML003"]
            findings.append(
                Finding(
                    rule_id="ML003",
                    rule_name=meta["name"],
                    severity=meta["severity"],
                    server=srv_name,
                    message=f"Unauthorized server '{srv_name}' added to config (not present in lockfile).",
                    details={
                        "change": "added",
                        "current_config_sha256": current_servers[srv_name].config_sha256(),
                    },
                )
            )
        elif in_lock and not in_curr:
            meta = RULE_METADATA["ML003"]
            findings.append(
                Finding(
                    rule_id="ML003",
                    rule_name=meta["name"],
                    severity=meta["severity"],
                    server=srv_name,
                    message=f"Locked server '{srv_name}' was removed from config.",
                    details={
                        "change": "removed",
                        "locked_config_sha256": locked_servers[srv_name].get("config_sha256"),
                    },
                )
            )
        else:
            findings.extend(_compare_server_with_lock(current_servers[srv_name], locked_servers[srv_name]))

    # 2. Policy hygiene checks on all active config servers (ML004, ML005)
    for srv_name in sorted(current_servers.keys()):
        srv = current_servers[srv_name]
        findings.extend(_check_unpinned_or_insecure(srv))
        findings.extend(_check_literal_secrets(srv))

    # 3. Tools catalog checks (ML001, ML002)
    locked_tools: dict[str, dict[str, Any]] = lock_data.get("tools", {})
    cat_findings, skipped_checks = _compare_catalog_with_lock(locked_tools, catalog, strict=strict)
    findings.extend(cat_findings)

    # Deterministic sort: rule_id, server, tool, message
    findings.sort(key=lambda f: (f.rule_id, f.server, f.tool or "", f.message))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    counts_by_rule: dict[str, int] = {}
    for f in findings:
        counts_by_rule[f.rule_id] = counts_by_rule.get(f.rule_id, 0) + 1

    status = "pass" if not findings else "fail"
    exit_code = 0 if not findings else 1

    report: dict[str, Any] = {
        "schema_version": "mcplock.report.v1",
        "mcplock_version": __version__,
        "status": status,
        "exit_code": exit_code,
        "strict": strict,
        "elapsed_ms": elapsed_ms,
        "summary": {
            "servers_checked": len(current_servers),
            "servers_locked": len(locked_servers),
            "tools_checked": catalog.tool_count if catalog is not None else 0,
            "tools_locked": sum(len(t) for t in locked_tools.values()),
            "violation_count": len(findings),
            "counts_by_rule": dict(sorted(counts_by_rule.items())),
            "skipped_checks": skipped_checks,
        },
        "inputs": {
            "configs": list(configs.sources),
            "lockfile": {"path": format_display_path(lock_path), "sha256": lock_sha256},
            "catalog": (
                {"path": catalog.source_path, "sha256": catalog.source_sha256}
                if catalog is not None
                else None
            ),
        },
        "findings": [f.to_dict() for f in findings],
    }

    return redact_data(report, scrub_secret_tokens=True)
