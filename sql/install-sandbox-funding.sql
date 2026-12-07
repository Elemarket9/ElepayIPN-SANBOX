-- SANDBOX ONLY. Run after install-sandbox-onboarding.sql. Records signed funding in the onboarding audit trail.
BEGIN;
ALTER TABLE sandbox.access_events DROP CONSTRAINT access_events_action_check;
ALTER TABLE sandbox.access_events ADD CONSTRAINT access_events_action_check
 CHECK(action IN ('INVITE','INVITE_REVOKED','REGISTER','REGISTER_REFUSED','ACCESS_REVOKED','FUNDING'));
COMMIT;
