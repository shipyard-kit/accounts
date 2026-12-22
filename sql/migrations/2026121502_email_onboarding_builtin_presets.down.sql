BEGIN;
-- No-op down migration: reversing built-in preset upgrades would risk destroying
-- or reverting bilingual content and window settings that admins may have saved.
COMMIT;
