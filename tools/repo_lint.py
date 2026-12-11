"""Repository AST static gates, document budget checks, and zero-trace hygiene scanner."""

from __future__ import annotations

import ast
import pathlib
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Final

AGENTS_MAX_BYTES: Final[int] = 420

SECURITY_GATEWAY_FUNCTIONS: Final[frozenset[str]] = frozenset(
    {
        "inspect_and_sanitize_input",
        "guard_file_input",
        "guard_snapshot_input",
    }
)

EXTERNAL_INPUT_TYPES: Final[frozenset[str]] = frozenset(
    {
        "str",
        "bytes",
        "Path",
        "pathlib.Path",
        "os.PathLike",
        "Sequence[str]",
        "list[str]",
        "tuple[str, ...]",
    }
)

IGNORED_DIRS: Final[frozenset[str]] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".muse_runtime",
        "build",
        "dist",
    }
)

FORBIDDEN_ROOT_DOCS: Final[frozenset[str]] = frozenset(
    {
        "CLAUDE.md",
        "PROMPT.md",
        "PROMPTS.md",
        "INSTRUCTIONS.md",
        "CONTRIBUTING.md",
    }
)

# Generic structured pattern matching invite/referral codes without hardcoding any author's token
INVITE_CODE_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(?:我的|填|填写|输入|使用|注册[^。\n]{0,16})?"
    r"(?:邀请码|推荐码|referral\s+code)"
    r"\s*[：:是为]\s*\*{0,2}[A-Za-z0-9]{5,12}\*{0,2}"
    r"|"
    r"(?:邀请码|推荐码|referral\s+code)\s+\*{1,2}[A-Za-z0-9]{5,12}\*{1,2}",
    re.IGNORECASE,
)

COOKIE_GUIDE_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "cookie_editor_tutorial",
        re.compile(r"(?:装|安装|打开|插件)[^。\n]{0,24}Cookie[\s_-]*Editor", re.IGNORECASE),
    ),
    (
        "cookie_import_guide",
        re.compile(r"(?:先用|通过|导出|复制|粘贴)\s*Cookie\s*(?:导入|发给|登录)", re.IGNORECASE),
    ),
    (
        "cookie_export_menu_guide",
        re.compile(r"点图标选\s*Export", re.IGNORECASE),
    ),
)

DIVERSION_AND_SCHEDULE_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "social_post_schedule",
        re.compile(r"适合\s*[0-9一二三四五六七八九十]{1,3}\s*月[^，,。\n]{0,8}发"),
    ),
    (
        "content_hoarding_note",
        re.compile(r"(?:适合[^。\n]{0,8})?\u56e4\u7a3f"),
    ),
    (
        "human_prompt_template",
        re.compile(r"\u4f60\u53ef\u4ee5\u8fd9\u6837\u8ddf\s*(?:Muse|AI)\s*\u8bf4"),
    ),
    (
        "telegram_diversion_link",
        re.compile(r"https?://t[.]me/[A-Za-z0-9_]+", re.IGNORECASE),
    ),
    (
        "sponsor_asset_reference",
        re.compile(r"assets/spon[s]or/(?:alipay|wechat)\.(?:jpg|png|jpeg)", re.IGNORECASE),
    ),
)

BROKEN_ONE_LIST_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)1\.\s+\S")


@dataclass(frozen=True, slots=True)
class LintViolation:
    """Single deterministic static-gate failure entry."""

    rule: str
    path: str
    line: int
    message: str

    def format(self) -> str:
        return f"[{self.rule}] {self.path}:{self.line}: {self.message}"


def check_csv_skipinitialspace_ast(source: str, rel_path: str) -> list[LintViolation]:
    """Ensure all csv.reader and csv.DictReader calls set skipinitialspace=True explicitly."""
    tree = ast.parse(source, filename=rel_path)
    csv_aliases: set[str] = set()
    direct_readers: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "csv":
                    csv_aliases.add(alias.asname or "csv")
        elif isinstance(node, ast.ImportFrom) and node.module == "csv":
            for alias in node.names:
                if alias.name in {"reader", "DictReader"}:
                    direct_readers.add(alias.asname or alias.name)

    violations: list[LintViolation] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_target = (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in csv_aliases
            and node.func.attr in {"reader", "DictReader"}
        ) or (isinstance(node.func, ast.Name) and node.func.id in direct_readers)

        if not is_target:
            continue

        has_true_kw = any(
            kw.arg == "skipinitialspace"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        )
        if not has_true_kw:
            violations.append(
                LintViolation(
                    rule="AST-CSV-001",
                    path=rel_path,
                    line=node.lineno,
                    message=(
                        "csv.reader / csv.DictReader must explicitly pass skipinitialspace=True."
                    ),
                )
            )
    return violations


def check_billing_no_float_ast(source: str, rel_path: str) -> list[LintViolation]:
    """Forbid float usage inside the billing accounting engine."""
    tree = ast.parse(source, filename=rel_path)
    violations: list[LintViolation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "float":
            violations.append(
                LintViolation(
                    rule="AST-DEC-001",
                    path=rel_path,
                    line=node.lineno,
                    message="float is strictly forbidden in billing engine; use decimal.Decimal.",
                )
            )
        elif isinstance(node, ast.Constant) and isinstance(node.value, float):
            violations.append(
                LintViolation(
                    rule="AST-DEC-002",
                    path=rel_path,
                    line=node.lineno,
                    message="float literal is strictly forbidden in billing engine; use Decimal.",
                )
            )
    return violations


def _annotation_contains_external_input(ann: ast.expr | None) -> bool:
    if ann is None:
        return True
    unparsed = ast.unparse(ann)
    tokens = {tok.strip() for tok in unparsed.split("|")}
    if tokens & EXTERNAL_INPUT_TYPES:
        return True
    return any(
        marker in unparsed
        for marker in ("str", "bytes", "Path", "PathLike", "Snapshot", "Sequence[str]")
    )


def _function_accepts_external_input(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    all_args = [
        *fn.args.posonlyargs,
        *fn.args.args,
        *fn.args.kwonlyargs,
    ]
    if fn.args.vararg is not None:
        all_args.append(fn.args.vararg)
    for arg in all_args:
        if arg.arg in {"self", "cls"}:
            continue
        if _annotation_contains_external_input(arg.annotation):
            return True
    return False


def _extract_called_names(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    called: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                called.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                called.add(node.func.attr)
    return called


def check_workflow_gateway_ast(source: str, rel_path: str) -> list[LintViolation]:
    """Verify public workflow entry points accepting external inputs invoke security gateway."""
    tree = ast.parse(source, filename=rel_path)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions[node.name] = node

    direct_calls: dict[str, set[str]] = {
        name: _extract_called_names(fn) for name, fn in functions.items()
    }

    def _reaches_gateway(start: str) -> bool:
        visited: set[str] = set()
        stack = [start]
        while stack:
            curr = stack.pop()
            if curr in visited:
                continue
            visited.add(curr)
            callees = direct_calls.get(curr, set())
            if callees & SECURITY_GATEWAY_FUNCTIONS:
                return True
            for callee in callees:
                if callee in functions and callee not in visited:
                    stack.append(callee)
        return False

    violations: list[LintViolation] = []
    for name, fn in functions.items():
        if name.startswith("_"):
            continue
        if not _function_accepts_external_input(fn):
            continue
        if not _reaches_gateway(name):
            violations.append(
                LintViolation(
                    rule="AST-SEC-001",
                    path=rel_path,
                    line=fn.lineno,
                    message=(
                        f"Public workflow '{name}' accepts external input without invoking "
                        f"unified security gateway ({sorted(SECURITY_GATEWAY_FUNCTIONS)})."
                    ),
                )
            )
    return violations


def check_markdown_broken_lists(text: str, rel_path: str) -> list[LintViolation]:
    """Detect broken '1. / 1.' consecutive pseudo-numbered Markdown lists."""
    violations: list[LintViolation] = []
    lines = text.splitlines()
    in_fence = False
    for idx in range(len(lines) - 1):
        stripped = lines[idx].lstrip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m1 = BROKEN_ONE_LIST_RE.match(lines[idx])
        m2 = BROKEN_ONE_LIST_RE.match(lines[idx + 1])
        if m1 is not None and m2 is not None and m1.group(1) == m2.group(1):
            violations.append(
                LintViolation(
                    rule="DOC-LIST-001",
                    path=rel_path,
                    line=idx + 2,
                    message="Broken consecutive '1. / 1.' Markdown list numbering detected.",
                )
            )
    return violations


def check_text_hygiene(text: str, rel_path: str) -> list[LintViolation]:
    """Scan file contents for invite codes, Cookie export guides, and diversion/schedule notes."""
    violations: list[LintViolation] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        if INVITE_CODE_PATTERN.search(line):
            violations.append(
                LintViolation(
                    rule="HYG-INV-001",
                    path=rel_path,
                    line=line_no,
                    message="Referral / invite code promotional pattern detected.",
                )
            )
        for rule_tag, pat in COOKIE_GUIDE_PATTERNS:
            if pat.search(line):
                violations.append(
                    LintViolation(
                        rule="HYG-CKI-001",
                        path=rel_path,
                        line=line_no,
                        message=f"Prohibited Cookie export guide phrase ({rule_tag}) detected.",
                    )
                )
        for rule_tag, pat in DIVERSION_AND_SCHEDULE_PATTERNS:
            if pat.search(line):
                violations.append(
                    LintViolation(
                        rule="HYG-DIV-001",
                        path=rel_path,
                        line=line_no,
                        message=f"Prohibited diversion/schedule artifact ({rule_tag}) detected.",
                    )
                )
    return violations


def _iter_repo_files(root: pathlib.Path) -> list[pathlib.Path]:
    collected: list[pathlib.Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        if path.is_file():
            collected.append(path)
    return collected


def check_runtime_permissions_tree(
    runtime_dir: pathlib.Path, rel_base: pathlib.Path
) -> list[LintViolation]:
    """Validate runtime directory (0700) and state/key file (0600) modes if present."""
    violations: list[LintViolation] = []
    if not runtime_dir.exists():
        return violations

    from muse_skills.security.audit import get_effective_permission_mode

    dir_mode = get_effective_permission_mode(runtime_dir)
    if dir_mode != 0o700:
        violations.append(
            LintViolation(
                rule="PERM-DIR-001",
                path=runtime_dir.relative_to(rel_base).as_posix(),
                line=1,
                message=f"Runtime directory must have mode 0700, found {dir_mode:04o}.",
            )
        )
    for child in sorted(runtime_dir.rglob("*")):
        if child.is_file():
            fmode = get_effective_permission_mode(child)
            if fmode != 0o600:
                violations.append(
                    LintViolation(
                        rule="PERM-FILE-001",
                        path=child.relative_to(rel_base).as_posix(),
                        line=1,
                        message=f"Runtime state/key file must have mode 0600, found {fmode:04o}.",
                    )
                )
    return violations


def check_git_index_dirty_assets(root: pathlib.Path) -> list[LintViolation]:
    """Verify removed sponsor/funding assets do not remain tracked in the Git staging index."""
    violations: list[LintViolation] = []
    git_dir = root / ".git"
    if not git_dir.exists():
        return violations
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return violations
    legacy_funding_rel = "/".join([".github", "".join(["FUND", "ING.yml"])])
    legacy_sponsor_prefix = "/".join(["assets", "".join(["spon", "sor"]), ""])
    for line in proc.stdout.splitlines():
        tracked = line.strip().replace("\\", "/")
        if tracked == legacy_funding_rel or tracked.startswith(legacy_sponsor_prefix):
            violations.append(
                LintViolation(
                    rule="GIT-PURGE-001",
                    path=tracked,
                    line=1,
                    message="Purged donation/funding asset is still present in Git index.",
                )
            )
    return violations


def scan_repository(root: pathlib.Path) -> list[LintViolation]:
    """Execute full static AST, document budget, zero-trace, and permission checks."""
    violations: list[LintViolation] = []

    # 1. Dirty asset existence checks
    funding_name = "".join(["FUND", "ING.yml"])
    sponsor_name = "".join(["spon", "sor"])
    funding = root / ".github" / funding_name
    if funding.exists():
        violations.append(
            LintViolation(
                "HYG-ASSET-001",
                f".github/{funding_name}",
                1,
                "Legacy funding config must be deleted.",
            )
        )
    sponsor_dir = root / "assets" / sponsor_name
    if sponsor_dir.exists():
        violations.append(
            LintViolation(
                "HYG-ASSET-002",
                f"assets/{sponsor_name}",
                1,
                "Legacy QR directory must be deleted.",
            )
        )

    # 2. Root AGENTS.md budget & uniqueness check
    agents_md = root / "AGENTS.md"
    if not agents_md.is_file():
        violations.append(
            LintViolation("DOC-AGENTS-001", "AGENTS.md", 1, "Missing root AGENTS.md.")
        )
    else:
        raw_bytes = agents_md.read_bytes()
        if len(raw_bytes) > AGENTS_MAX_BYTES:
            violations.append(
                LintViolation(
                    "DOC-AGENTS-002",
                    "AGENTS.md",
                    1,
                    f"AGENTS.md exceeds {AGENTS_MAX_BYTES} Bytes budget ({len(raw_bytes)} Bytes).",
                )
            )

    for forbidden_doc in sorted(FORBIDDEN_ROOT_DOCS):
        if (root / forbidden_doc).exists():
            violations.append(
                LintViolation(
                    "DOC-AGENTS-003",
                    forbidden_doc,
                    1,
                    "Unstructured agent rules must converge solely into AGENTS.md.",
                )
            )

    # 3. Walk all repository files
    for file_path in _iter_repo_files(root):
        rel = file_path.relative_to(root).as_posix()
        try:
            content = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        violations.extend(check_text_hygiene(content, rel))

        if file_path.suffix.lower() == ".md":
            violations.extend(check_markdown_broken_lists(content, rel))

        if file_path.suffix.lower() == ".py":
            violations.extend(check_csv_skipinitialspace_ast(content, rel))
            if rel == "src/muse_skills/engines/billing.py":
                violations.extend(check_billing_no_float_ast(content, rel))
            if rel == "src/muse_skills/workflows.py":
                violations.extend(check_workflow_gateway_ast(content, rel))

    # 4. Runtime directory permissions & Git index verification
    violations.extend(check_runtime_permissions_tree(root / ".muse_runtime", root))
    violations.extend(check_git_index_dirty_assets(root))

    return violations


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    repo_root = (
        pathlib.Path(args[0]).resolve() if args else pathlib.Path(__file__).resolve().parents[1]
    )
    violations = scan_repository(repo_root)
    if violations:
        for v in violations:
            print(v.format(), file=sys.stderr)
        print(f"FAILED: {len(violations)} static gate violation(s) detected.", file=sys.stderr)
        return 1

    agents_size = (repo_root / "AGENTS.md").stat().st_size
    print(
        f"OK: All AST, zero-trace, permission, and AGENTS.md "
        f"({agents_size}/{AGENTS_MAX_BYTES} B) gates passed."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
