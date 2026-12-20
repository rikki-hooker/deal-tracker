-- Execute only in a DISCONNECTED, separately approved restored staging database as migration owner.
-- First verify target identity and network isolation out-of-band. Never run on live source.
BEGIN;
DO $$ BEGIN IF current_database() NOT IN ('tracker_restore','tracker_staging_restore') THEN RAISE EXCEPTION 'Not an isolated restore target'; END IF; END $$;
SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='60s';
SELECT pg_advisory_xact_lock(490049);
UPDATE tracker_release_gate SET enabled=false,draining=true,generation=generation+1 WHERE id=1;
DELETE FROM tracker_sessions;
DELETE FROM tracker_challenges;
DELETE FROM tracker_oauth_states;
DELETE FROM tracker_oauth_tokens;
DELETE FROM tracker_browser_handoffs;
DELETE FROM tracker_release_approvals;
DO $$ BEGIN
IF NOT EXISTS(SELECT 1 FROM tracker_release_gate WHERE id=1 AND NOT enabled AND draining) THEN RAISE EXCEPTION 'Restore gate unavailable'; END IF;
END $$;
COMMIT;
