#!/usr/bin/env python3

"""
Code Crackers - Python Debugging Assistant (CLI)

This tool accepts a Python code snippet (via --file, --code, or stdin), then:
  1) Identifies and categorizes issues as syntax, runtime, or logical.
  2) Explains why the issue occurs in human-readable terms.
  3) Suggests a fix with either a corrected snippet or clear steps.

Technical notes:
- Syntax analysis uses the built-in ast module.
- Runtime analysis is attempted by running the snippet in a separate Python
  subprocess with a timeout; exceptions are captured and summarized.
- Logical analysis is rule-based ("pseudo-AI"), scanning for common pitfalls
  like off-by-one errors, mutable default args, improper comparisons with None,
  assigning result of list.append, comparing with `is` for literals, and more.

Security note:
- Executing arbitrary code is inherently unsafe. This tool executes the code in
  a subprocess, but it is NOT a full sandbox. Only use with trusted code. You
  may disable runtime execution using --no-run.
"""

from __future__ import annotations

import argparse
import ast
import builtins
import os
import re
import subprocess
import sys
import textwrap
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

APP_NAME = "Code Crackers"


@dataclass
class Issue:
    """Represents a detected issue with explanation and suggested fix."""

    category: str  # "Syntax", "Runtime", or "Logical"
    kind: str  # e.g., "SyntaxError", "NameError", "OffByOne", "MutableDefaultArg"
    message: str
    explanation: str
    suggestion: str
    fix_snippet: Optional[str] = None
    line: Optional[int] = None


def read_code_from_source(args: argparse.Namespace) -> str:
    if args.code is not None:
        return args.code
    if args.file is not None:
        with open(args.file, "r", encoding="utf-8") as f:
            return f.read()
    # Read from stdin
    return sys.stdin.read()


def parse_python_code(code: str) -> Tuple[Optional[ast.AST], Optional[Issue]]:
    try:
        tree = ast.parse(code, filename="<snippet>")
        return tree, None
    except SyntaxError as exc:
        erroneous_line = None
        try:
            erroneous_line = code.splitlines()[exc.lineno - 1] if exc.lineno else None
        except Exception:
            erroneous_line = None
        explanation = (
            "The Python parser could not understand the code structure. This typically "
            "happens due to issues like missing colons, unmatched parentheses/brackets, "
            "incorrect indentation, or typos in keywords."
        )
        suggestion = (
            "Check the reported line and character position. Ensure colons follow control "
            "statements, parentheses and brackets are balanced, and indentation is consistent."
        )
        message = f"{exc.msg} (line {exc.lineno}, col {exc.offset})"
        fix_snippet = None
        if erroneous_line:
            caret = " " * (max(exc.offset or 1, 1) - 1) + "^"
            fix_snippet = f"{erroneous_line}\n{caret}"
        issue = Issue(
            category="Syntax",
            kind="SyntaxError",
            message=message,
            explanation=explanation,
            suggestion=suggestion,
            fix_snippet=fix_snippet,
            line=exc.lineno,
        )
        return None, issue


def attempt_runtime_execution(code: str, timeout_seconds: int) -> Optional[Issue]:
    """Attempt to execute the code in a subprocess to surface runtime exceptions."""
    try:
        completed = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        return Issue(
            category="Runtime",
            kind="Timeout",
            message=f"Execution exceeded {timeout_seconds}s time limit",
            explanation=(
                "The code ran longer than the allotted timeout. This can indicate an "
                "infinite loop, waiting on external input, or heavy computation."
            ),
            suggestion=(
                "Review loop termination conditions and remove blocking I/O. Consider "
                "adding guards or smaller test inputs during debugging."
            ),
        )
    except Exception as exc:
        return Issue(
            category="Runtime",
            kind="ExecutionError",
            message=str(exc),
            explanation="An unexpected error occurred while trying to run the code.",
            suggestion="Re-run with --no-run to skip execution and focus on static checks first.",
        )

    if completed.returncode == 0:
        return None

    # Parse Python traceback for exception type, message, and line number
    stderr = completed.stderr or ""
    # Example lines:
    #   File "<string>", line 3, in <module>
    #   ZeroDivisionError: division by zero
    line_no = None
    match_line = re.search(r"File \"<string>\", line (\d+)", stderr)
    if match_line:
        try:
            line_no = int(match_line.group(1))
        except ValueError:
            line_no = None

    match_exc = re.search(r"\n([A-Za-z_][A-Za-z0-9_]*): (.*)$", stderr.strip())
    exc_type = match_exc.group(1) if match_exc else "RuntimeError"
    exc_msg = match_exc.group(2) if match_exc else "An error occurred during execution"

    explanation = (
        f"A runtime exception of type {exc_type} occurred. This happens when the code "
        f"executes successfully up to a point but encounters an invalid operation at runtime, "
        f"such as dividing by zero, using an undefined variable, or indexing out of range."
    )
    suggestion = (
        "Inspect the reported line and surrounding logic. Add guards (e.g., zero checks, "
        "length checks, or None checks) and validate assumptions before performing operations."
    )
    return Issue(
        category="Runtime",
        kind=exc_type,
        message=exc_msg,
        explanation=explanation,
        suggestion=suggestion,
        line=line_no,
        fix_snippet=None,
    )


# ---------- Logical rule detectors (pseudo-AI) ----------

class NameUsageCollector(ast.NodeVisitor):
    """Collect assigned and used names to detect potential undefined variables."""

    def __init__(self) -> None:
        self.assigned: set[str] = set()
        self.used: set[str] = set()

    def visit_Assign(self, node: ast.Assign) -> Any:
        for target in node.targets:
            for name in _extract_assigned_names(target):
                self.assigned.add(name)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> Any:
        for name in _extract_assigned_names(node.target):
            self.assigned.add(name)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> Any:
        for name in _extract_assigned_names(node.target):
            self.assigned.add(name)
        self.generic_visit(node)

    def visit_For(self, node: ast.For) -> Any:
        for name in _extract_assigned_names(node.target):
            self.assigned.add(name)
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> Any:
        for item in node.items:
            if item.optional_vars is not None:
                for name in _extract_assigned_names(item.optional_vars):
                    self.assigned.add(name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> Any:
        self.assigned.add(node.name)
        for arg in node.args.args + node.args.kwonlyargs:
            self.assigned.add(arg.arg)
        if node.args.vararg:
            self.assigned.add(node.args.vararg.arg)
        if node.args.kwarg:
            self.assigned.add(node.args.kwarg.arg)
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> Any:
        if isinstance(node.ctx, ast.Load):
            self.used.add(node.id)
        self.generic_visit(node)


def _extract_assigned_names(node: ast.AST) -> List[str]:
    names: List[str] = []
    if isinstance(node, ast.Name):
        names.append(node.id)
    elif isinstance(node, (ast.Tuple, ast.List)):
        for elt in node.elts:
            names.extend(_extract_assigned_names(elt))
    return names


def detect_off_by_one(tree: ast.AST, source: str) -> List[Issue]:
    issues: List[Issue] = []

    class OffByOneVisitor(ast.NodeVisitor):
        def visit_For(self, node: ast.For) -> Any:
            call = node.iter
            if isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "range":
                # range(len(x) + 1) or range(0, len(x) + 1)
                args = call.args
                candidates: List[ast.AST] = []
                if len(args) == 1:
                    candidates = [args[0]]
                elif len(args) >= 2:
                    candidates = [args[0], args[1]]
                for cand in candidates:
                    if _is_len_plus_one(cand):
                        issues.append(
                            Issue(
                                category="Logical",
                                kind="OffByOne",
                                message="Suspicious loop range: possible off-by-one using len(...)+1",
                                explanation=(
                                    "Iterating to len(sequence)+1 will produce an index equal to len(sequence), "
                                    "which is out of range for zero-based indexing."
                                ),
                                suggestion=(
                                    "Use range(len(sequence)) or ensure indexing never reaches len(sequence)."
                                ),
                                line=getattr(node, "lineno", None),
                            )
                        )
            self.generic_visit(node)

        def visit_While(self, node: ast.While) -> Any:
            # while i <= len(x) - 1: can be written while i < len(x):
            if isinstance(node.test, ast.Compare):
                cmp_node = node.test
                if _is_leq_len_minus_one_compare(cmp_node):
                    issues.append(
                        Issue(
                            category="Logical",
                            kind="OffByOne",
                            message="Suspicious while condition: i <= len(x) - 1",
                            explanation=(
                                "Using <= len(x)-1 is equivalent to < len(x). The <= variant is easier to "
                                "get wrong and can hide off-by-one mistakes elsewhere."
                            ),
                            suggestion=(
                                "Prefer while i < len(x) for clarity and to reduce off-by-one risk."
                            ),
                            line=getattr(node, "lineno", None),
                        )
                    )
            self.generic_visit(node)

    OffByOneVisitor().visit(tree)
    return issues


def _is_len_plus_one(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Add)
        and isinstance(node.left, ast.Call)
        and isinstance(node.left.func, ast.Name)
        and node.left.func.id == "len"
        and isinstance(node.right, ast.Constant)
        and node.right.value == 1
    )


def _is_leq_len_minus_one_compare(cmp_node: ast.Compare) -> bool:
    # Pattern: <something> <= len(x) - 1
    if len(cmp_node.ops) != 1:
        return False
    if not isinstance(cmp_node.ops[0], ast.LtE):
        return False
    if len(cmp_node.comparators) != 1:
        return False
    rhs = cmp_node.comparators[0]
    return (
        isinstance(rhs, ast.BinOp)
        and isinstance(rhs.op, ast.Sub)
        and isinstance(rhs.left, ast.Call)
        and isinstance(rhs.left.func, ast.Name)
        and rhs.left.func.id == "len"
        and isinstance(rhs.right, ast.Constant)
        and rhs.right.value == 1
    )


def detect_mutable_default_args(tree: ast.AST) -> List[Issue]:
    issues: List[Issue] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            defaults = list(node.args.defaults or []) + list(node.args.kw_defaults or [])
            for default in defaults:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    arg_name = _find_default_arg_name(node, default)
                    issues.append(
                        Issue(
                            category="Logical",
                            kind="MutableDefaultArg",
                            message=f"Function '{node.name}' has a mutable default argument",
                            explanation=(
                                "Mutable default arguments are evaluated once at function definition time, "
                                "so mutations persist across calls, causing surprising behavior."
                            ),
                            suggestion=(
                                "Use None as the default and initialize inside the function, e.g., "
                                "def f(arg=None):\n    if arg is None: arg = []"
                            ),
                            fix_snippet=textwrap.dedent(
                                f"""
                                def {node.name}(..., {arg_name}=None):
                                    if {arg_name} is None:
                                        {arg_name} = []  # or {{}} / set()
                                """
                            ).strip()
                            if arg_name
                            else None,
                            line=getattr(node, "lineno", None),
                        )
                    )
    return issues


def _find_default_arg_name(fn: ast.FunctionDef | ast.AsyncFunctionDef, default_node: ast.AST) -> Optional[str]:
    # Try to identify which argument the default belongs to
    all_args = fn.args.args
    defaults = fn.args.defaults
    if defaults and len(defaults) <= len(all_args):
        # Map from the right
        start = len(all_args) - len(defaults)
        for idx, d in enumerate(defaults):
            if d is default_node:
                return all_args[start + idx].arg
    return None


def detect_is_comparison_to_literal(tree: ast.AST) -> List[Issue]:
    issues: List[Issue] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for op in node.ops:
                if isinstance(op, (ast.Is, ast.IsNot)):
                    # Detect comparisons to literals other than None/True/False
                    operands = [node.left] + list(node.comparators)
                    for operand in operands:
                        if isinstance(operand, ast.Constant) and operand.value not in (None, True, False):
                            issues.append(
                                Issue(
                                    category="Logical",
                                    kind="IsComparisonToLiteral",
                                    message="Using 'is' / 'is not' with a literal",
                                    explanation=(
                                        "The 'is' operator checks object identity, not value equality. For literals "
                                        "like numbers and strings, use '==' / '!=' instead."
                                    ),
                                    suggestion="Replace 'is' with '==' (or 'is not' with '!=') for value comparison.",
                                    line=getattr(node, "lineno", None),
                                )
                            )
    return issues


def detect_eq_none(tree: ast.AST) -> List[Issue]:
    issues: List[Issue] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            operands = [node.left] + list(node.comparators)
            for operand in operands:
                if isinstance(operand, ast.Constant) and operand.value is None:
                    for op in node.ops:
                        if isinstance(op, (ast.Eq, ast.NotEq)):
                            issues.append(
                                Issue(
                                    category="Logical",
                                    kind="EqualityNone",
                                    message="Comparing to None with == or !=",
                                    explanation=(
                                        "PEP 8 recommends 'is None' or 'is not None' because None is a singleton. "
                                        "Using == can be overridden and is less explicit."
                                    ),
                                    suggestion="Use 'is None' or 'is not None' instead of '==' / '!='.",
                                    line=getattr(node, "lineno", None),
                                )
                            )
    return issues


def detect_assign_append_result(tree: ast.AST) -> List[Issue]:
    issues: List[Issue] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and call.func.attr == "append":
                issues.append(
                    Issue(
                        category="Logical",
                        kind="AssignAppend",
                        message="Assigning the result of list.append(...) to a variable",
                        explanation=(
                            "list.append returns None. Assigning its result overwrites your variable with None."
                        ),
                        suggestion="Call list.append(...) on its own line without assignment.",
                        line=getattr(node, "lineno", None),
                    )
                )
    return issues


def detect_shadow_builtins(tree: ast.AST) -> List[Issue]:
    builtins_set = set(dir(builtins))
    issues: List[Issue] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets: List[ast.AST] = []
            if isinstance(node, ast.Assign):
                targets = node.targets
            else:
                targets = [node.target]
            for target in targets:
                for name in _extract_assigned_names(target):
                    if name in builtins_set:
                        issues.append(
                            Issue(
                                category="Logical",
                                kind="ShadowBuiltin",
                                message=f"Variable '{name}' shadows a Python builtin",
                                explanation=(
                                    "Shadowing builtins like 'list' or 'dict' can lead to confusing errors when "
                                    "you later try to use the builtin."
                                ),
                                suggestion=f"Rename the variable to something other than '{name}'.",
                                line=getattr(node, "lineno", None),
                            )
                        )
    return issues


def detect_potential_undefined_names(tree: ast.AST) -> List[Issue]:
    collector = NameUsageCollector()
    collector.visit(tree)
    builtin_names = set(dir(builtins))
    possibly_undefined = {name for name in collector.used if name not in collector.assigned and name not in builtin_names}

    issues: List[Issue] = []
    for name in sorted(possibly_undefined):
        issues.append(
            Issue(
                category="Logical",
                kind="PotentialUndefinedName",
                message=f"Potentially undefined name: '{name}'",
                explanation=(
                    "This name is used but never assigned in the current module scope. It may cause a "
                    "NameError at runtime if not imported or defined elsewhere."
                ),
                suggestion=f"Ensure '{name}' is defined before use or imported from the correct module.",
            )
        )
    return issues


def detect_bare_except(tree: ast.AST) -> List[Issue]:
    issues: List[Issue] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            issues.append(
                Issue(
                    category="Logical",
                    kind="BareExcept",
                    message="Bare 'except:' catches all exceptions",
                    explanation=(
                        "Catching all exceptions can hide real errors and make debugging difficult."
                    ),
                    suggestion=(
                        "Catch specific exceptions (e.g., 'except ValueError:') or re-raise unexpected ones."
                    ),
                    line=getattr(node, "lineno", None),
                )
            )
    return issues


def analyze_logical_issues(tree: ast.AST, source: str) -> List[Issue]:
    issues: List[Issue] = []
    issues.extend(detect_off_by_one(tree, source))
    issues.extend(detect_mutable_default_args(tree))
    issues.extend(detect_is_comparison_to_literal(tree))
    issues.extend(detect_eq_none(tree))
    issues.extend(detect_assign_append_result(tree))
    issues.extend(detect_shadow_builtins(tree))
    issues.extend(detect_potential_undefined_names(tree))
    issues.extend(detect_bare_except(tree))
    return issues


def format_issue(issue: Issue, idx: int) -> str:
    header = f"{idx}. [{issue.category}] {issue.kind}: {issue.message}"
    body_lines = [
        f"   - Why: {issue.explanation}",
        f"   - Fix: {issue.suggestion}",
    ]
    if issue.line is not None:
        body_lines.insert(0, f"   - Line: {issue.line}")
    if issue.fix_snippet:
        body_lines.append("   - Example:")
        # indent snippet
        snippet = textwrap.indent(issue.fix_snippet, prefix="       ")
        body_lines.append(snippet)
    return "\n".join([header] + body_lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME} - Python Debugging Assistant",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    source_group = parser.add_mutually_exclusive_group()
    source_group.add_argument("--file", type=str, help="Path to a Python source file to analyze")
    source_group.add_argument("--code", type=str, help="Inline code snippet to analyze")

    parser.add_argument("--no-run", action="store_true", help="Skip runtime execution checks")
    parser.add_argument("--timeout", type=int, default=2, help="Runtime execution timeout in seconds")

    args = parser.parse_args(argv)

    code = read_code_from_source(args)

    print(f"{APP_NAME} - Python Debugging Assistant")
    print("=" * 60)

    issues: List[Issue] = []

    # 1) Syntax
    tree, syntax_issue = parse_python_code(code)
    if syntax_issue is not None:
        issues.append(syntax_issue)
        # With a syntax error, further static checks might be misleading. We still show whatever we can.
    else:
        # 2) Logical (only if parsing succeeded)
        issues.extend(analyze_logical_issues(tree, code))

    # 3) Runtime
    if not args.no_run and syntax_issue is None:
        runtime_issue = attempt_runtime_execution(code, timeout_seconds=args.timeout)
        if runtime_issue is not None:
            issues.append(runtime_issue)

    if not issues:
        print("No obvious issues detected.")
        return 0

    # Print issues
    for idx, issue in enumerate(issues, start=1):
        print(format_issue(issue, idx))
        print()

    # Exit non-zero if syntax or runtime errors were found
    has_error = any(i.category in ("Syntax", "Runtime") for i in issues)
    return 1 if has_error else 0


if __name__ == "__main__":
    sys.exit(main())