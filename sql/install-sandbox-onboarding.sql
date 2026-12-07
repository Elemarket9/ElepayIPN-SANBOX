-- SANDBOX ONLY. Invitation-based institutional onboarding records. Run as the schema owner after
-- install-sandbox-cap.sql. Separate schema: no engine table or function is changed.
BEGIN;
DO $$
BEGIN
 IF public.ipn_network_id() IS DISTINCT FROM 'elepay-ipn-sandbox-v1' THEN
   RAISE EXCEPTION 'sandbox network identity required' USING ERRCODE='23514';
 END IF;
END $$;
CREATE SCHEMA sandbox;
REVOKE ALL ON SCHEMA sandbox FROM PUBLIC;

-- One-time invitations. Only a SHA-256 of the token is stored; the token itself is shown once to the operator.
CREATE TABLE sandbox.invitations(
 id uuid PRIMARY KEY,
 participant text NOT NULL CHECK(participant ~ '^SBX-[A-Z0-9][A-Z0-9-]{1,27}$'),
 legal_name text NOT NULL CHECK(char_length(legal_name) BETWEEN 2 AND 80 AND legal_name !~ '[[:cntrl:]]' AND btrim(legal_name)=legal_name),
 institution_type text NOT NULL CHECK(institution_type IN ('BANK','MOBILE_MONEY','SAVINGS_AND_LOANS','RURAL_BANK','MICROFINANCE')),
 contact_email text NOT NULL CHECK(contact_email ~ '^[^@[:space:]]{1,64}@[^@[:space:]]{1,190}\.[A-Za-z]{2,24}$'),
 token_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(token_sha256)=32),
 created_by name NOT NULL DEFAULT session_user,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 used_at timestamptz,
 revoked_at timestamptz,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 days 1 minute')
);
CREATE UNIQUE INDEX invitations_open_participant ON sandbox.invitations(participant) WHERE used_at IS NULL AND revoked_at IS NULL;

CREATE TABLE sandbox.institutions(
 participant text PRIMARY KEY REFERENCES public.participants(id),
 invitation uuid NOT NULL UNIQUE REFERENCES sandbox.invitations(id),
 legal_name text NOT NULL,
 contact_email text NOT NULL,
 gateway_login name NOT NULL,
 onboarded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 access_revoked_at timestamptz,
 revoke_reason text CHECK(revoke_reason IS NULL OR char_length(revoke_reason) BETWEEN 3 AND 300)
);

-- Append-only audit of every onboarding action.
CREATE TABLE sandbox.access_events(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 at timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor name NOT NULL DEFAULT session_user,
 action text NOT NULL CHECK(action IN ('INVITE','INVITE_REVOKED','REGISTER','REGISTER_REFUSED','ACCESS_REVOKED')),
 participant text NOT NULL,
 detail text NOT NULL CHECK(char_length(detail) BETWEEN 1 AND 300)
);
CREATE TRIGGER access_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON sandbox.access_events
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

-- Invitations change only by being used or revoked, once.
CREATE FUNCTION sandbox.invitation_once() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NEW.id<>OLD.id OR NEW.participant<>OLD.participant OR NEW.token_sha256<>OLD.token_sha256 OR NEW.expires_at<>OLD.expires_at
 OR NEW.legal_name<>OLD.legal_name OR NEW.contact_email<>OLD.contact_email OR NEW.institution_type<>OLD.institution_type
 OR (OLD.used_at IS NOT NULL AND NEW.used_at IS DISTINCT FROM OLD.used_at)
 OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
 THEN RAISE EXCEPTION 'invitation changes only by first use or revocation' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER invitation_once BEFORE UPDATE ON sandbox.invitations FOR EACH ROW EXECUTE FUNCTION sandbox.invitation_once();
CREATE TRIGGER invitation_kept BEFORE DELETE OR TRUNCATE ON sandbox.invitations
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();

-- Claims an invitation atomically: unknown, used, revoked or expired tokens all fail the same way.
CREATE FUNCTION sandbox.claim_invitation(token_hash bytea) RETURNS sandbox.invitations
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE inv sandbox.invitations;
BEGIN
 UPDATE sandbox.invitations SET used_at=clock_timestamp()
 WHERE token_sha256=token_hash AND used_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()
 RETURNING * INTO inv;
 IF NOT FOUND THEN RAISE EXCEPTION 'invitation not valid' USING ERRCODE='28000'; END IF;
 RETURN inv;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA sandbox FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sandbox FROM PUBLIC;
GRANT USAGE ON SCHEMA sandbox TO ipn_recovery_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA sandbox TO ipn_recovery_reader;   -- offline checkpoint covers every table
COMMIT;
