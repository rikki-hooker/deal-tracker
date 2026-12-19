-- Isolated migration after v047/atomic.sql. No raw cookie or session identifiers.
CREATE TABLE tracker_browser_handoffs(binding text PRIMARY KEY, expires bigint NOT NULL, session_digest text);
CREATE INDEX tracker_browser_handoffs_expiry ON tracker_browser_handoffs(expires);
REVOKE ALL ON tracker_browser_handoffs FROM PUBLIC,tracker_runtime;
GRANT SELECT,INSERT,UPDATE,DELETE ON tracker_browser_handoffs TO tracker_auth;
