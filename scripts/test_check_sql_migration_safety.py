#!/usr/bin/env python3
"""Unit tests for scripts/check_sql_migration_safety.py (stdlib unittest)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_sql_migration_safety.py"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import check_sql_migration_safety as guard  # noqa: E402


class ScanSqlTests(unittest.TestCase):
    def test_clean_transactional_ddl_passes(self) -> None:
        sql = """
        SET lock_timeout = '5s';
        SET statement_timeout = '30s';
        CREATE INDEX IF NOT EXISTS idx_foo_bar ON public.foo (bar);
        CREATE UNIQUE INDEX IF NOT EXISTS uq_foo_baz ON public.foo (baz);
        DROP INDEX IF EXISTS public.idx_old;
        REINDEX TABLE public.foo;
        """
        self.assertEqual(guard.scan_sql(sql, "clean.up.sql"), [])

    def test_rejects_create_index_concurrently(self) -> None:
        sql = "CREATE INDEX CONCURRENTLY idx_a ON public.t (a);"
        findings = guard.scan_sql(sql, "bad.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 1)
        self.assertEqual(findings[0].rule, "ban-concurrent-index-in-controlled-migrate")

    def test_rejects_create_index_concurrently_if_not_exists_multiline_mixed_case(self) -> None:
        sql = (
            "-- header\n"
            "create\n"
            "  index\n"
            "  Concurrently\n"
            "  if not exists idx_a on public.t (a);\n"
        )
        findings = guard.scan_sql(sql, "bad.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 4)

    def test_rejects_create_unique_index_concurrently(self) -> None:
        sql = "CREATE UNIQUE INDEX CONCURRENTLY uq_a ON public.t (a);"
        findings = guard.scan_sql(sql, "bad.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule, "ban-concurrent-index-in-controlled-migrate")

    def test_rejects_drop_index_concurrently(self) -> None:
        sql = "DROP INDEX CONCURRENTLY IF EXISTS public.idx_old;"
        findings = guard.scan_sql(sql, "bad.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].rule, "ban-concurrent-drop-index-in-controlled-migrate"
        )

    def test_rejects_reindex_concurrently_variants(self) -> None:
        cases = [
            "REINDEX INDEX CONCURRENTLY public.idx_a;",
            "REINDEX TABLE CONCURRENTLY public.t;",
            "REINDEX (VERBOSE) TABLE CONCURRENTLY public.t;",
            "REINDEX DATABASE CONCURRENTLY app;",
            "REINDEX SCHEMA CONCURRENTLY public;",
            "REINDEX CONCURRENTLY public.t;",
        ]
        for sql in cases:
            with self.subTest(sql=sql):
                findings = guard.scan_sql(sql, "bad.up.sql")
                self.assertEqual(len(findings), 1)
                self.assertEqual(
                    findings[0].rule, "ban-concurrent-reindex-in-controlled-migrate"
                )

    def test_ignores_comments_and_nested_block_comments(self) -> None:
        sql = """
        -- CREATE INDEX CONCURRENTLY idx_commented ON public.t (a);
        /* DROP INDEX CONCURRENTLY idx_block;
           /* nested comment REINDEX TABLE CONCURRENTLY public.t; */
           still inside outer block comment: CREATE UNIQUE INDEX CONCURRENTLY uq;
        */
        CREATE INDEX idx_safe ON public.t (a);
        """
        self.assertEqual(guard.scan_sql(sql, "comments.up.sql"), [])

    def test_ignores_strings_escape_strings_and_dollar_quotes(self) -> None:
        sql = r"""
        INSERT INTO public.notes (body) VALUES
          ('CREATE INDEX CONCURRENTLY should_be_ignored'),
          ('escaped '' quote DROP INDEX CONCURRENTLY ignored'),
          (E'backslash \' quote REINDEX TABLE CONCURRENTLY ignored');
        CREATE OR REPLACE FUNCTION public.f() RETURNS text LANGUAGE plpgsql AS $fn$
        BEGIN
            -- CREATE INDEX CONCURRENTLY inside function body
            RETURN 'DROP INDEX CONCURRENTLY; REINDEX CONCURRENTLY;';
        END;
        $fn$;
        DO $$
        BEGIN
            PERFORM 'CREATE UNIQUE INDEX CONCURRENTLY ignored';
        END;
        $$;
        """
        self.assertEqual(guard.scan_sql(sql, "strings.up.sql"), [])

    def test_ignores_double_quoted_identifiers_named_concurrently(self) -> None:
        sql = """
        CREATE INDEX "concurrently" ON public.t (a);
        CREATE INDEX "my""concurrently" ON public.t (b);
        DROP INDEX "concurrently";
        REINDEX TABLE "concurrently";
        """
        self.assertEqual(guard.scan_sql(sql, "idents.up.sql"), [])

    def test_comment_between_keywords_does_not_bypass_detection(self) -> None:
        sql = (
            "CREATE /* note */ UNIQUE -- inline\n"
            "INDEX /* nested /* x */ y */ CONCURRENTLY\n"
            "idx_bypass ON public.t (a);\n"
        )
        findings = guard.scan_sql(sql, "bypass.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)

    def test_line_numbers_preserved_after_multiline_dollar_quote(self) -> None:
        sql = (
            "CREATE FUNCTION public.x() RETURNS void AS $$\n"
            "BEGIN\n"
            "  NULL;\n"
            "END;\n"
            "$$ LANGUAGE plpgsql;\n"
            "DROP INDEX CONCURRENTLY public.idx_z;\n"
        )
        findings = guard.scan_sql(sql, "lines.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 6)

    def test_identifier_ending_in_e_before_string_is_not_escape_string(self) -> None:
        sql = (
            "SELECT true'';\n"
            "CREATE INDEX CONCURRENTLY idx_after ON public.t (a);\n"
        )
        # Ensure lexer doesn't treat `e''` suffix inside `true''` as E'...' escape string.
        findings = guard.scan_sql(sql, "esc.up.sql")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)

    def test_unterminated_constructs_fail_closed(self) -> None:
        bad_inputs = [
            "/* unterminated comment",
            "SELECT 'unterminated string",
            "SELECT E'unterminated escape",
            'SELECT "unterminated ident',
            "CREATE FUNCTION f() AS $tag$ BEGIN NULL;",
        ]
        for sql in bad_inputs:
            with self.subTest(sql=sql):
                findings = guard.scan_sql(sql, "broken.up.sql")
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].rule, "sql-lex-error")

    def test_multiple_violations_all_reported(self) -> None:
        sql = (
            "CREATE INDEX CONCURRENTLY idx_1 ON public.t (a);\n"
            "DROP INDEX CONCURRENTLY idx_2;\n"
            "REINDEX TABLE CONCURRENTLY public.t;\n"
        )
        findings = guard.scan_sql(sql, "multi.up.sql")
        self.assertEqual([f.line for f in findings], [1, 2, 3])


class CliTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_frozen_cutoff_skips_legacy_and_checks_new(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frozen = root / "2026122301_frozen_legacy.up.sql"
            frozen.write_text(
                "CREATE INDEX CONCURRENTLY idx_legacy ON public.t (a);\n",
                encoding="utf-8",
            )
            newer = root / "2026122302_new_safe.up.sql"
            newer.write_text(
                "CREATE INDEX idx_safe ON public.t (a);\n",
                encoding="utf-8",
            )
            proc = self._run_cli("--format", "json", str(frozen), str(newer))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["checked_files"], [str(newer)])
            self.assertEqual(payload["skipped_frozen"], [str(frozen)])
            self.assertEqual(payload["findings"], [])

    def test_files_from_ignores_blanks_and_rejects_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "2026122501_bad.up.sql"
            bad.write_text(
                "DROP INDEX CONCURRENTLY IF EXISTS public.idx_old;\n",
                encoding="utf-8",
            )
            listing = root / "changed-up.txt"
            listing.write_text(f"\n# comment\n{bad}\n\n", encoding="utf-8")

            proc = self._run_cli("--files-from", str(listing))
            self.assertEqual(proc.returncode, 1)
            self.assertIn("ban-concurrent-drop-index-in-controlled-migrate", proc.stderr)

    def test_missing_file_returns_exit_2(self) -> None:
        proc = self._run_cli("/nonexistent/2026122501_missing.up.sql")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not found", proc.stderr)

    def test_current_repo_new_migrations_pass(self) -> None:
        migrations = sorted((REPO_ROOT / "sql" / "migrations").glob("*.up.sql"))
        self.assertTrue(migrations, "expected checked-in migrations")
        proc = self._run_cli(*[str(p) for p in migrations])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("OK:", proc.stdout)


if __name__ == "__main__":
    unittest.main()
