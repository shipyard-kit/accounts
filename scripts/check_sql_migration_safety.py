#!/usr/bin/env python3
"""Guard against non-transactional CONCURRENTLY DDL in ControlledMigrate SQL.

`internal/migrate/controlled.go` executes each `*.up.sql` migration inside a
single database transaction. PostgreSQL rejects `CREATE INDEX CONCURRENTLY`,
`DROP INDEX CONCURRENTLY`, and `REINDEX ... CONCURRENTLY` inside a transaction
block. This pure-stdlib checker scans newly added/changed migrations strictly
newer than the frozen baseline (`2026122301` by default) after stripping SQL
comments, string literals, double-quoted identifiers, and dollar-quoted bodies.

Exit codes:
  0: all scanned migrations are safe (or skipped as frozen)
  1: one or more safety violations or SQL lexical errors were detected
  2: invalid CLI arguments or unreadable input file
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

DEFAULT_FROZEN_CUTOFF = 2026122301
_VERSION_RE = re.compile(r"^([0-9]+)_")
_IDENT_CHAR_RE = re.compile(r"[A-Za-z0-9_$]")
_DOLLAR_TAG_RE = re.compile(r"^\$([A-Za-z_][A-Za-z0-9_]*)?\$")
_WORD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*")


@dataclass(frozen=True)
class Token:
    kind: str  # "WORD", "IDENT", "STR", "PUNCT"
    value: str  # uppercased for WORD; raw/placeholder for others
    line: int


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    message: str

    def format_text(self) -> str:
        return f"{self.path}:{self.line}: {self.rule}: {self.message}"

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "line": self.line,
            "rule": self.rule,
            "message": self.message,
        }


class SqlLexError(Exception):
    """Raised when SQL contains an unterminated comment, quote, or dollar-quote."""

    def __init__(self, line: int, message: str) -> None:
        super().__init__(message)
        self.line = line
        self.message = message


def migration_version(path: Path) -> Optional[int]:
    """Return numeric version prefix of a migration filename, or None."""
    match = _VERSION_RE.match(path.name)
    if not match:
        return None
    return int(match.group(1))


def tokenize_sql(sql: str) -> List[Token]:
    """Tokenize PostgreSQL SQL while stripping comments and literal payloads.

    Line comments (`-- ...`), nested block comments (`/* ... */`), single-quoted
    strings (`'...'` and `E'...'`), dollar-quoted bodies (`$$...$$`, `$tag$...$tag$`),
    and double-quoted identifiers (`"..."`) are handled accurately so keyword
    matching only inspects unquoted SQL keywords while preserving exact 1-based
    line numbers.
    """
    tokens: List[Token] = []
    n = len(sql)
    i = 0
    line = 1

    while i < n:
        ch = sql[i]

        # Track whitespace and line numbers.
        if ch in " \t\r\n\f\v":
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Single-line comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            i += 2
            while i < n and sql[i] != "\n":
                i += 1
            continue

        # Nested block comment: /* ... */
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            start_line = line
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if sql[i] == "\n":
                        line += 1
                    i += 1
            if depth != 0:
                raise SqlLexError(start_line, "unterminated block comment")
            continue

        # Escape string literal: E'...' or e'...' (not preceded by identifier char)
        if (
            ch in ("e", "E")
            and i + 1 < n
            and sql[i + 1] == "'"
            and (i == 0 or not _IDENT_CHAR_RE.match(sql[i - 1]))
        ):
            start_line = line
            i += 2
            closed = False
            while i < n:
                c = sql[i]
                if c == "\\":
                    if i + 1 < n:
                        if sql[i + 1] == "\n":
                            line += 1
                        i += 2
                        continue
                    i += 1
                    continue
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                i += 1
            if not closed:
                raise SqlLexError(start_line, "unterminated escape string literal")
            tokens.append(Token("STR", "''", start_line))
            continue

        # Standard single-quoted string literal: '...'
        if ch == "'":
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = sql[i]
                if c == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                i += 1
            if not closed:
                raise SqlLexError(start_line, "unterminated single-quoted string literal")
            tokens.append(Token("STR", "''", start_line))
            continue

        # Double-quoted identifier: "..."
        if ch == '"':
            start_line = line
            i += 1
            closed = False
            while i < n:
                c = sql[i]
                if c == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                if c == "\n":
                    line += 1
                i += 1
            if not closed:
                raise SqlLexError(start_line, "unterminated double-quoted identifier")
            tokens.append(Token("IDENT", '""', start_line))
            continue

        # Dollar-quoted body: $$...$$ or $tag$...$tag$
        if ch == "$":
            tag_match = _DOLLAR_TAG_RE.match(sql[i:])
            if tag_match:
                tag = tag_match.group(0)
                start_line = line
                i += len(tag)
                end_pos = sql.find(tag, i)
                if end_pos < 0:
                    raise SqlLexError(
                        start_line, f"unterminated dollar-quoted literal ({tag})"
                    )
                line += sql.count("\n", i, end_pos)
                i = end_pos + len(tag)
                tokens.append(Token("STR", "$$", start_line))
                continue

        # Unquoted keyword or identifier.
        word_match = _WORD_RE.match(sql[i:])
        if word_match:
            word = word_match.group(0)
            tokens.append(Token("WORD", word.upper(), line))
            i += len(word)
            continue

        # Single-character punctuation (notably ';', '(', ')', ',', '.').
        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def split_statements(tokens: Sequence[Token]) -> List[List[Token]]:
    """Split a flat token stream on top-level semicolons."""
    statements: List[List[Token]] = []
    current: List[Token] = []
    for tok in tokens:
        if tok.kind == "PUNCT" and tok.value == ";":
            if current:
                statements.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        statements.append(current)
    return statements


def _is_word(tok: Token, value: str) -> bool:
    return tok.kind == "WORD" and tok.value == value


def scan_sql(sql: str, path_label: str = "<stdin>") -> List[Finding]:
    """Scan SQL text and return all CONCURRENTLY findings (or lex errors)."""
    try:
        tokens = tokenize_sql(sql)
    except SqlLexError as exc:
        return [
            Finding(
                path=path_label,
                line=exc.line,
                rule="sql-lex-error",
                message=exc.message,
            )
        ]

    findings: List[Finding] = []
    for stmt in split_statements(tokens):
        if len(stmt) < 3:
            continue

        # CREATE [UNIQUE] INDEX CONCURRENTLY ...
        if _is_word(stmt[0], "CREATE"):
            if _is_word(stmt[1], "INDEX") and _is_word(stmt[2], "CONCURRENTLY"):
                findings.append(
                    Finding(
                        path=path_label,
                        line=stmt[2].line,
                        rule="ban-concurrent-index-in-controlled-migrate",
                        message=(
                            "CREATE INDEX CONCURRENTLY cannot run inside "
                            "ControlledMigrate's single transaction; pre-create "
                            "online via autocommit psql or omit CONCURRENTLY "
                            "with a documented squawk-ignore rationale"
                        ),
                    )
                )
            elif (
                len(stmt) >= 4
                and _is_word(stmt[1], "UNIQUE")
                and _is_word(stmt[2], "INDEX")
                and _is_word(stmt[3], "CONCURRENTLY")
            ):
                findings.append(
                    Finding(
                        path=path_label,
                        line=stmt[3].line,
                        rule="ban-concurrent-index-in-controlled-migrate",
                        message=(
                            "CREATE UNIQUE INDEX CONCURRENTLY cannot run inside "
                            "ControlledMigrate's single transaction; pre-create "
                            "online via autocommit psql or omit CONCURRENTLY "
                            "with a documented squawk-ignore rationale"
                        ),
                    )
                )
            continue

        # DROP INDEX CONCURRENTLY ...
        if (
            _is_word(stmt[0], "DROP")
            and _is_word(stmt[1], "INDEX")
            and _is_word(stmt[2], "CONCURRENTLY")
        ):
            findings.append(
                Finding(
                    path=path_label,
                    line=stmt[2].line,
                    rule="ban-concurrent-drop-index-in-controlled-migrate",
                    message=(
                        "DROP INDEX CONCURRENTLY cannot run inside "
                        "ControlledMigrate's single transaction; drop online "
                        "via autocommit psql or omit CONCURRENTLY with a "
                        "documented squawk-ignore rationale"
                    ),
                )
            )
            continue

        # REINDEX [(options)] {INDEX|TABLE|SCHEMA|DATABASE|SYSTEM} CONCURRENTLY ...
        if _is_word(stmt[0], "REINDEX"):
            for tok in stmt[1:]:
                if _is_word(tok, "CONCURRENTLY"):
                    findings.append(
                        Finding(
                            path=path_label,
                            line=tok.line,
                            rule="ban-concurrent-reindex-in-controlled-migrate",
                            message=(
                                "REINDEX CONCURRENTLY cannot run inside "
                                "ControlledMigrate's single transaction; run "
                                "online via autocommit psql instead"
                            ),
                        )
                    )
                    break

    return findings


def _load_files_from(list_path: Path) -> List[Path]:
    text = list_path.read_text(encoding="utf-8")
    paths: List[Path] = []
    for raw_line in text.splitlines():
        entry = raw_line.strip()
        if not entry or entry.startswith("#"):
            continue
        paths.append(Path(entry))
    return paths


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Reject CREATE/DROP INDEX CONCURRENTLY and REINDEX CONCURRENTLY "
            "in ControlledMigrate SQL migrations (> frozen baseline)."
        )
    )
    parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        help="Migration SQL files to check.",
    )
    parser.add_argument(
        "--files-from",
        type=Path,
        default=None,
        help="Read migration file paths (one per line, blanks ignored) from a file.",
    )
    parser.add_argument(
        "--min-version",
        type=int,
        default=DEFAULT_FROZEN_CUTOFF,
        help=(
            f"Skip migrations with numeric prefix <= this value "
            f"(default: {DEFAULT_FROZEN_CUTOFF}; use 0 to scan all)."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format for findings (default: text on stderr).",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.min_version < 0:
        print("error: --min-version must be >= 0", file=sys.stderr)
        return 2

    candidates: List[Path] = []
    if args.files_from is not None:
        if not args.files_from.is_file():
            print(f"error: files-from not found: {args.files_from}", file=sys.stderr)
            return 2
        candidates.extend(_load_files_from(args.files_from))
    candidates.extend(args.files)

    # Deduplicate while preserving input order.
    seen = set()
    unique_candidates: List[Path] = []
    for p in candidates:
        key = os.path.normpath(str(p))
        if key not in seen:
            seen.add(key)
            unique_candidates.append(p)

    all_findings: List[Finding] = []
    checked: List[str] = []
    skipped_frozen: List[str] = []

    for path in unique_candidates:
        if not path.is_file():
            print(f"error: migration file not found: {path}", file=sys.stderr)
            return 2

        ver = migration_version(path)
        if args.min_version > 0 and ver is not None and ver <= args.min_version:
            skipped_frozen.append(str(path))
            continue

        try:
            content = path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"error: failed to read {path}: {exc}", file=sys.stderr)
            return 2

        checked.append(str(path))
        all_findings.extend(scan_sql(content, str(path)))

    if args.format == "json":
        payload = {
            "checked_files": checked,
            "skipped_frozen": skipped_frozen,
            "min_version": args.min_version,
            "findings": [f.to_dict() for f in all_findings],
        }
        print(json.dumps(payload, indent=2, sort_keys=False))
    else:
        for f in all_findings:
            print(f.format_text(), file=sys.stderr)
        if not all_findings:
            print(
                f"OK: checked {len(checked)} migration(s), "
                f"skipped {len(skipped_frozen)} frozen (<= {args.min_version})"
            )

    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
