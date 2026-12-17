from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
from typing import Any

SKIP_DIRS = {
    ".git",
    ".gradle",
    ".idea",
    "build",
    "target",
    "out",
    "dist",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "generated",
}

AUDITABLE_EXTS = {
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".kt",
    ".java",
    ".go",
    ".cs",
    ".rb",
    ".php",
    ".sql",
    ".json",
    ".toml",
    ".txt",
    ".yml",
    ".yaml",
    ".env",
}

SUSPICIOUS_PACKAGES = {
    "huggingface-cli",
    "react-codeshift",
    "lodash-utils",
    "lodash-utils-helper",
    "axios-helper",
    "openai-utils",
    "fastapi-auth-helper",
    "crypto-js-utils",
    "python-jwt-utils",
    "reqeusts",
    "colourama",
    "lodahs",
    "expres",
    "urllib4",
    "pydantlc",
    "beautifulsoup",
    "scikit-learn-utils",
}

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{10,}")
TOKEN_RE = re.compile(r"(?i)\b(?:sk_live_|rk_live_|sb_secret_|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})[A-Za-z0-9_-]*\b")
PRIV_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
KV_SECRET_RE = re.compile(r"(?i)(\b(?:service_role(?:_key)?|api[_-]?key|secret[_-]?key|access[_-]?key|jwt[_-]?secret|client[_-]?secret|db[_-]?password)\b\s*[:=]\s*['\"])([^'\"\r\n]{10,})(['\"])")
SQL_INJECT_RE = re.compile(r"(?i)(?:\.execute|\.query|\.raw|rawQuery|createNativeQuery)\s*\(\s*(?:f[\"']|`[^`]*\$\{|[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*(?:\+|%\s*\(|\.format\s*\())")
RLS_PERMISSIVE_RE = re.compile(r"(?i)(?:\bCREATE\s+POLICY\b[^;\n]*(?:\bUSING\s*\(\s*true\s*\)|\bWITH\s+CHECK\s*\(\s*true\s*\))|\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bGRANT\s+ALL\b[^;\n]*\bTO\s+(?:PUBLIC|anon)\b)")
AUTH_BYPASS_RE = re.compile(r"(?i)(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|verify_signature[\"']?\s*:\s*False|SKIP_AUTH\s*[:=]\s*true|credentials\s*:\s*true[^}\n]*origin\s*:\s*[\"']\*[\"']|origin\s*:\s*[\"']\*[\"'][^}\n]*credentials\s*:\s*true)")
SWALLOWED_ERR_RE = re.compile(r"(?i)(?:\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}|\bexcept(?:\s+[A-Za-z0-9_., ()]+)?\s*:\s*pass\b)")
DANGEROUS_EXEC_RE = re.compile(r"(?i)(?:\bchild_process\.exec\s*\(|\bsubprocess\.[A-Za-z_]+\s*\([^)]*shell\s*=\s*True|\bdangerouslySetInnerHTML\b|\beval\s*\(\s*(?:req\.|request\.|user|input|body))")
DEP_PKG_RE = re.compile(r"""["']([a-z0-9][a-z0-9._-]{2,60})(?:\s*(?:==|>=|<=|~=|!=|>|<|\[)[^"']*)?["']|^\s*([a-z0-9][a-z0-9._-]{2,60})\s*(?:==|>=|<=|~=|!=|>|<|$)""", re.I)


def redact_secrets(text: str) -> str:
    if not text:
        return text
    out = JWT_RE.sub("[REDACTED_JWT]", text)
    out = TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = PRIV_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    out = KV_SECRET_RE.sub(lambda m: m.group(0) if m.group(2).startswith("[REDACTED") else f"{m.group(1)}[REDACTED_SECRET]{m.group(3)}", out)
    return out


def fingerprint(rule_id: str, rel_path: str, sanitized_evidence: str) -> str:
    norm = re.sub(r"\s+", " ", sanitized_evidence.strip())[:180]
    digest = hashlib.sha256(f"{rule_id}|{rel_path.replace(chr(92), '/')}|{norm}".encode("utf-8")).hexdigest()[:16].upper()
    return f"DV-{digest}"


def is_auditable(rel_path: str) -> bool:
    low = rel_path.lower().replace("\\", "/")
    if low.endswith(".diffvise.yml") or low.endswith(".diffvise-baseline.json"):
        return False
    return pathlib.Path(low).suffix in AUDITABLE_EXTS


def is_manifest_file(rel_path: str) -> bool:
    name = rel_path.lower().replace("\\", "/").rsplit("/", 1)[-1]
    return name in {"package.json", "requirements.txt", "pyproject.toml"} or name.startswith("requirements-")


def load_baseline(root: pathlib.Path) -> set[str]:
    bf = root / ".diffvise-baseline.json"
    if not bf.is_file():
        return set()
    try:
        data = json.loads(bf.read_text(encoding="utf-8"))
        return {str(x).strip() for x in data.get("findingIds", []) if str(x).strip()}
    except Exception:
        return set()


def run_git(root: pathlib.Path, args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return -1, ""


def resolve_base_ref(root: pathlib.Path, requested: str) -> str | None:
    candidates: list[str] = []
    if requested.strip():
        candidates.append(requested.strip())
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    candidates.extend(["origin/main", "main", "origin/master", "master", "HEAD~1"])
    for ref in candidates:
        if ref.startswith("-"):
            continue
        rc, _ = run_git(root, ["rev-parse", "--verify", "--quiet", ref])
        if rc == 0:
            return ref
    return None


def parse_unified_diff(raw: str) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    cur_file: str | None = None
    cur_line = 0
    for line in raw.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+++ "):
            cand = line[4:].strip()
            if cand != "/dev/null":
                cur_file = cand[2:] if cand.startswith("b/") else cand
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                cur_line = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++"):
            if cur_file:
                ln = cur_line if cur_line > 0 else 1
                out.setdefault(cur_file, []).append((ln, line[1:]))
                cur_line = ln + 1
        elif line.startswith(" "):
            if cur_line > 0:
                cur_line += 1
    return out


def collect_workspace_lines(target: pathlib.Path, root: pathlib.Path) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    if target.is_file():
        rel = str(target.relative_to(root) if target.is_relative_to(root) else target.name).replace("\\", "/")
        if is_auditable(rel):
            out[rel] = [(i + 1, l) for i, l in enumerate(target.read_text(encoding="utf-8", errors="ignore").splitlines())]
        return out
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = pathlib.Path(dirpath) / fn
            try:
                rel = str(fp.relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = str(fp).replace("\\", "/")
            if not is_auditable(rel) or fp.stat().st_size > 512 * 1024:
                continue
            out[rel] = [(i + 1, l) for i, l in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines())]
    return out


def collect_diff_lines(root: pathlib.Path, base_ref: str) -> dict[str, list[tuple[int, str]]]:
    rc, is_repo = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or is_repo.strip() != "true":
        return collect_workspace_lines(root, root)
    resolved = resolve_base_ref(root, base_ref)
    if resolved:
        rc_mb, mb = run_git(root, ["merge-base", resolved, "HEAD"])
        base_oid = mb.strip() if rc_mb == 0 and mb.strip() else resolved
        rc_d, diff_out = run_git(root, ["diff", "-U0", "--no-color", f"{base_oid}...HEAD"])
        if rc_d == 0 and diff_out.strip():
            return {k: v for k, v in parse_unified_diff(diff_out).items() if is_auditable(k)}
    rc_w, work_out = run_git(root, ["diff", "-U0", "--no-color", "HEAD"])
    if rc_w == 0 and work_out.strip():
        return {k: v for k, v in parse_unified_diff(work_out).items() if is_auditable(k)}
    return {}


def audit_lines(file_map: dict[str, list[tuple[int, str]]], baseline: set[str]) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    folded = 0

    for rel_path, lines in sorted(file_map.items()):
        manifest = is_manifest_file(rel_path)
        for ln, raw in lines:
            st = raw.strip()
            if not st:
                continue

            def add(rule_id: str, sev: str, cat: str, title: str, msg: str, fix: str) -> None:
                nonlocal folded
                clean_ev = redact_secrets(st)[:200]
                fid = fingerprint(rule_id, rel_path, clean_ev)
                if fid in baseline:
                    folded += 1
                    return
                findings.append(
                    {
                        "id": fid,
                        "ruleId": rule_id,
                        "severity": sev,
                        "category": cat,
                        "title": title,
                        "message": msg,
                        "filePath": rel_path,
                        "line": ln,
                        "evidence": clean_ev,
                        "fix": redact_secrets(fix),
                    }
                )

            has_kv_secret = False
            m_kv = KV_SECRET_RE.search(raw)
            if m_kv and not any(tok in m_kv.group(2).lower() for tok in ("example", "placeholder", "your_", "changeme", "process.env", "os.getenv")):
                has_kv_secret = True

            if JWT_RE.search(raw) or TOKEN_RE.search(raw) or PRIV_KEY_RE.search(raw) or has_kv_secret:
                add(
                    "DV-SECRET-EMBEDDED",
                    "CRITICAL",
                    "Secrets",
                    "Hardcoded API key, JWT, private key, or service secret detected",
                    "Committing live credentials into Git exposes production infrastructure and cannot be undone safely without rotation.",
                    "Load secrets from environment variables or a secret manager and rotate the exposed credential.",
                )

            if manifest:
                seen_pkgs: set[str] = set()
                for m_pkg in DEP_PKG_RE.finditer(st):
                    pkg = (m_pkg.group(1) or m_pkg.group(2) or "").lower()
                    if pkg in SUSPICIOUS_PACKAGES and pkg not in seen_pkgs:
                        seen_pkgs.add(pkg)
                        add(
                            "DV-SLOPSQUAT-DEP",
                            "HIGH",
                            "Supply Chain",
                            f"Suspected hallucinated or typosquatted package '{pkg}'",
                            "Package matches known AI slopsquatting or typosquatting targets frequently hallucinated in code generation.",
                            f"Verify '{pkg}' on the official registry or replace with the canonical maintained package.",
                        )

            if SQL_INJECT_RE.search(raw):
                add(
                    "DV-SQL-INJECTION",
                    "CRITICAL",
                    "SQL / Auth",
                    "Dynamic string interpolation inside SQL query execution",
                    "Interpolating variables directly into SQL text enables SQL injection.",
                    "Use parameterized queries / prepared statement placeholders ($1, ?, :param).",
                )

            if RLS_PERMISSIVE_RE.search(raw):
                add(
                    "DV-RLS-PERMISSIVE",
                    "CRITICAL",
                    "SQL / Auth",
                    "Permissive Postgres RLS policy or disabled row-level security",
                    "USING (true), DISABLE ROW LEVEL SECURITY, or GRANT ALL TO anon/PUBLIC breaks multi-tenant isolation.",
                    "Scope policies strictly to tenant_id = auth.jwt() ->> 'tenant_id'.",
                )

            if AUTH_BYPASS_RE.search(raw):
                add(
                    "DV-AUTH-BYPASS",
                    "CRITICAL",
                    "SQL / Auth",
                    "TLS verification disabled, JWT signature skipped, or wildcard credentialed CORS",
                    "Disabling TLS/JWT verification or allowing origin='*' with credentials=true defeats transport and auth boundaries.",
                    "Keep TLS and JWT signature verification enabled and allowlist explicit trusted origins.",
                )

            if SWALLOWED_ERR_RE.search(raw):
                add(
                    "DV-SWALLOWED-ERROR",
                    "HIGH",
                    "Reliability",
                    "Exception silently swallowed in empty catch / except: pass block",
                    "Swallowing exceptions hides production failures and breaks error observability.",
                    "Log structured error context and rethrow or return an explicit failure result.",
                )

            if DANGEROUS_EXEC_RE.search(raw):
                add(
                    "DV-DANGEROUS-EXEC",
                    "CRITICAL",
                    "Execution",
                    "Unsafe shell=True / eval / child_process.exec or raw HTML sink",
                    "Shell command execution or unescaped HTML/eval sinks enable remote code execution or XSS.",
                    "Use argument-array process invocation without shell=True and sanitize untrusted input.",
                )

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), f["filePath"], f["line"]))
    return findings, folded


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules_map.setdefault(
            f["ruleId"],
            {"id": f["ruleId"], "shortDescription": {"text": f["title"]}, "help": {"text": f["fix"]}},
        )
        level = "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append(
            {
                "ruleId": f["ruleId"],
                "level": level,
                "message": {"text": redact_secrets(f"[{f['category']}] {f['title']}: {f['message']} | Fix: {f['fix']}")},
                "partialFingerprints": {"diffviseId": f["id"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["filePath"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DiffVise AI Patch Gate",
                        "informationUri": "https://plugins.jetbrains.com/plugin/37455-diffvise--ai-patch-audit-supply-chain-gate--mcp",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_summary(verdict: str, files_scanned: int, findings: list[dict[str, Any]], folded: int) -> str:
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    lines = [
        f"## DiffVise AI Patch & Supply-Chain Security Gate — `{verdict}`",
        "",
        f"- **Files Audited**: {files_scanned} | **Active Findings**: {len(findings)} (CRITICAL={crit}, HIGH={high}) | **Baseline Folded**: {folded}",
        "",
    ]
    if not findings:
        lines.append("All checked diffs passed with zero leaked credentials, slopsquatted dependencies, SQL/RLS bypasses, or swallowed errors.")
    else:
        lines.append("| Severity | Category | Rule | Location | Finding |")
        lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for f in findings[:25]:
            lines.append(f"| `{f['severity']}` | {f['category']} | `{f['ruleId']}` | `{f['filePath']}:{f['line']}` | {f['title']} |")
    lines.extend(
        [
            "",
            "<details><summary>Audit AI-generated diffs locally before commit & in Claude Code / Cursor MCP</summary>",
            "",
            "Install [DiffVise for JetBrains IDEs (#37455)](https://plugins.jetbrains.com/plugin/37455-diffvise--ai-patch-audit-supply-chain-gate--mcp) for real-time Commit Dialog blocking and a bundled zero-port `stdio` MCP server.",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def write_output(name: str, value: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main() -> int:
    mode = os.environ.get("DV_MODE", "diff").strip().lower()
    path_arg = os.environ.get("DV_PATH", ".").strip() or "."
    base_ref = os.environ.get("DV_BASE_REF", "").strip()
    sarif_file = os.environ.get("DV_SARIF_FILE", "diffvise.sarif.json").strip() or "diffvise.sarif.json"
    fail_on_critical = os.environ.get("DV_FAIL_ON_CRITICAL", "true").strip().lower() == "true"
    write_summary = os.environ.get("DV_WRITE_SUMMARY", "true").strip().lower() == "true"

    root = pathlib.Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    target = (root / path_arg).resolve() if not pathlib.Path(path_arg).is_absolute() else pathlib.Path(path_arg).resolve()
    baseline = load_baseline(root)

    if mode == "workspace":
        file_map = collect_workspace_lines(target, root)
    else:
        file_map = collect_diff_lines(root, base_ref)
        if path_arg not in (".", "./"):
            norm_prefix = path_arg.replace("\\", "/").strip("./")
            file_map = {k: v for k, v in file_map.items() if k == norm_prefix or k.startswith(norm_prefix + "/")}

    findings, folded = audit_lines(file_map, baseline)
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    verdict = "BLOCK" if crit > 0 else ("WARN" if findings else "PASS")

    sarif_path = pathlib.Path(sarif_file)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    summary_md = render_summary(verdict, len(file_map), findings, folded)
    if write_summary:
        gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
        if gh_sum:
            with open(gh_sum, "a", encoding="utf-8") as fh:
                fh.write(summary_md)

    write_output("verdict", verdict)
    write_output("findings-count", str(len(findings)))
    write_output("critical-count", str(crit))
    write_output("sarif-file", str(sarif_path))

    print(f"DIFFVISE_VERDICT={verdict} FILES={len(file_map)} FINDINGS={len(findings)} CRITICAL={crit} FOLDED={folded} SARIF={sarif_path}")
    if fail_on_critical and crit > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
