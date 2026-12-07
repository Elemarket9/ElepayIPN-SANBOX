-- SANDBOX ONLY. Institution dashboard: invitation + password + authenticator-app sign-in, read-only views.
-- Run as the schema owner after install-sandbox-funding.sql. No engine table or function is changed.
--
-- Isolation is enforced here, not in the web process: every data function takes the caller's session token hash and
-- resolves the institution from it on EVERY call (session live, user active, institution not revoked). Nothing about a
-- session's permissions is cached, so a revoked user or institution loses access on the next request, and a bug in the
-- web process cannot read another institution's data without that institution's own valid session.
BEGIN;
CREATE ROLE sandbox_dashboard NOLOGIN;
GRANT USAGE ON SCHEMA sandbox TO sandbox_dashboard;

CREATE TABLE sandbox.dashboard_invites(
 id uuid PRIMARY KEY,
 participant text NOT NULL REFERENCES sandbox.institutions(participant),
 email text NOT NULL CHECK(email ~ '^[^@[:space:]]{1,64}@[^@[:space:]]{1,190}\.[A-Za-z]{2,24}$'),
 token_sha256 bytea NOT NULL UNIQUE CHECK(octet_length(token_sha256)=32),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 used_at timestamptz,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '30 days 1 minute')
);
CREATE TABLE sandbox.dashboard_users(
 id uuid PRIMARY KEY,
 participant text NOT NULL REFERENCES sandbox.institutions(participant),
 email text NOT NULL UNIQUE,
 password_hash text NOT NULL CHECK(password_hash ~ '^pbkdf2-sha256\$[0-9]+\$[A-Za-z0-9_-]+\$[A-Za-z0-9_-]+$'),
 totp_secret text NOT NULL CHECK(totp_secret ~ '^[A-Z2-7]{32}$'),
 totp_last_step bigint NOT NULL DEFAULT 0,
 active boolean NOT NULL DEFAULT false,
 failed_attempts integer NOT NULL DEFAULT 0,
 locked_until timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 disabled_at timestamptz
);
CREATE TABLE sandbox.dashboard_sessions(
 token_sha256 bytea PRIMARY KEY CHECK(octet_length(token_sha256)=32),
 user_id uuid NOT NULL REFERENCES sandbox.dashboard_users(id),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_seen timestamptz NOT NULL DEFAULT clock_timestamp(),
 ended_at timestamptz
);
CREATE TABLE sandbox.dashboard_events(
 sequence bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 at timestamptz NOT NULL DEFAULT clock_timestamp(),
 user_id uuid,
 participant text,
 action text NOT NULL CHECK(action IN ('INVITED','REGISTERED','ACTIVATED','SIGN_IN','SIGN_IN_FAILED','LOCKED','SIGN_OUT','DISABLED')),
 detail text NOT NULL CHECK(char_length(detail) BETWEEN 1 AND 200)
);
CREATE TRIGGER dashboard_events_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON sandbox.dashboard_events
 FOR EACH STATEMENT EXECUTE FUNCTION public.deny_journal_mutation();
REVOKE ALL ON sandbox.dashboard_invites,sandbox.dashboard_users,sandbox.dashboard_sessions,sandbox.dashboard_events FROM PUBLIC;
GRANT SELECT ON sandbox.dashboard_invites,sandbox.dashboard_users,sandbox.dashboard_sessions,sandbox.dashboard_events TO ipn_recovery_reader;

-- Sign-in settings an operator may tune without editing code: UPDATE sandbox.dashboard_settings SET value=... WHERE key=...
CREATE TABLE sandbox.dashboard_settings(
 key text PRIMARY KEY,
 value integer NOT NULL,
 min_value integer NOT NULL,
 max_value integer NOT NULL,
 description text NOT NULL,
 CHECK (value BETWEEN min_value AND max_value)
);
INSERT INTO sandbox.dashboard_settings VALUES
 ('idle_minutes', 30, 1, 240, 'Minutes without a request before a dashboard session ends'),
 ('session_hours', 12, 1, 24, 'Hours after sign-in before a dashboard session ends regardless of activity'),
 ('max_failures', 5, 3, 20, 'Failed sign-ins in a row before the account is locked'),
 ('lock_minutes', 15, 1, 1440, 'Minutes an account stays locked after too many failed sign-ins');
REVOKE ALL ON sandbox.dashboard_settings FROM PUBLIC;
GRANT SELECT ON sandbox.dashboard_settings TO ipn_recovery_reader;
CREATE FUNCTION sandbox.dash_setting(name text) RETURNS integer LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $$
DECLARE v integer;
BEGIN
 SELECT value INTO v FROM sandbox.dashboard_settings WHERE key=name;
 IF v IS NULL THEN RAISE EXCEPTION 'unknown dashboard setting %', name; END IF;
 RETURN v;
END $$;

-- The one place a session becomes an institution. Every data function goes through it.
CREATE FUNCTION sandbox.dash_resolve(token_hash bytea) RETURNS TABLE(user_id uuid,participant text,email text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RETURN QUERY UPDATE sandbox.dashboard_sessions s SET last_seen=clock_timestamp()
  FROM sandbox.dashboard_users u JOIN sandbox.institutions i ON i.participant=u.participant
  WHERE s.token_sha256=token_hash AND s.user_id=u.id AND s.ended_at IS NULL
    AND s.last_seen>clock_timestamp()-sandbox.dash_setting('idle_minutes')*interval '1 minute'
    AND s.created_at>clock_timestamp()-sandbox.dash_setting('session_hours')*interval '1 hour'
    AND u.active AND u.disabled_at IS NULL AND i.access_revoked_at IS NULL
  RETURNING u.id,u.participant,u.email;
 IF NOT FOUND THEN RAISE EXCEPTION 'not signed in' USING ERRCODE='28000'; END IF;
END $$;

CREATE FUNCTION sandbox.dash_claim_invite(token_hash bytea) RETURNS TABLE(invite uuid,participant text,email text,legal_name text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RETURN QUERY SELECT d.id,d.participant,d.email,i.legal_name FROM sandbox.dashboard_invites d JOIN sandbox.institutions i ON i.participant=d.participant
  WHERE d.token_sha256=token_hash AND d.used_at IS NULL AND d.expires_at>clock_timestamp() AND i.access_revoked_at IS NULL;
 IF NOT FOUND THEN RAISE EXCEPTION 'invitation not valid' USING ERRCODE='28000'; END IF;
END $$;

-- Uses the invitation and creates the (not yet active) user; the password hash and secret are made by the web process.
CREATE FUNCTION sandbox.dash_register(token_hash bytea,user_id uuid,hash text,secret text) RETURNS text
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE inv sandbox.dashboard_invites;
BEGIN
 UPDATE sandbox.dashboard_invites SET used_at=clock_timestamp()
  WHERE token_sha256=token_hash AND used_at IS NULL AND expires_at>clock_timestamp() RETURNING * INTO inv;
 IF NOT FOUND THEN RAISE EXCEPTION 'invitation not valid' USING ERRCODE='28000'; END IF;
 INSERT INTO sandbox.dashboard_users(id,participant,email,password_hash,totp_secret) VALUES(user_id,inv.participant,inv.email,hash,secret);
 INSERT INTO sandbox.dashboard_events(user_id,participant,action,detail) VALUES(user_id,inv.participant,'REGISTERED',inv.email);
 RETURN inv.participant;
END $$;

-- What the web process needs to check a sign-in. The password and code are checked in the web process, the result
-- recorded by dash_sign_in, which also refuses a code step already used (no replay) and locks after repeated failures.
CREATE FUNCTION sandbox.dash_credentials(login text) RETURNS TABLE(user_id uuid,password_hash text,totp_secret text,active boolean,locked boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT u.id,u.password_hash,u.totp_secret,u.active,coalesce(u.locked_until>clock_timestamp(),false)
 FROM sandbox.dashboard_users u JOIN sandbox.institutions i ON i.participant=u.participant
 WHERE u.email=lower(login) AND u.disabled_at IS NULL AND i.access_revoked_at IS NULL
$$;
CREATE FUNCTION sandbox.dash_sign_in(uid uuid,ok boolean,step bigint,token_hash bytea) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE u sandbox.dashboard_users;
BEGIN
 SELECT * INTO u FROM sandbox.dashboard_users WHERE id=uid AND disabled_at IS NULL FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 IF ok AND (u.locked_until IS NULL OR u.locked_until<=clock_timestamp()) AND step>u.totp_last_step THEN
   UPDATE sandbox.dashboard_users SET failed_attempts=0,locked_until=NULL,totp_last_step=step,active=true WHERE id=uid;
   INSERT INTO sandbox.dashboard_sessions(token_sha256,user_id) VALUES(token_hash,uid);
   INSERT INTO sandbox.dashboard_events(user_id,participant,action,detail) VALUES(uid,u.participant,CASE WHEN u.active THEN 'SIGN_IN' ELSE 'ACTIVATED' END,u.email);
   RETURN true;
 END IF;
 UPDATE sandbox.dashboard_users SET failed_attempts=failed_attempts+1,
   locked_until=CASE WHEN failed_attempts+1>=sandbox.dash_setting('max_failures') THEN clock_timestamp()+sandbox.dash_setting('lock_minutes')*interval '1 minute' ELSE locked_until END
  WHERE id=uid;
 INSERT INTO sandbox.dashboard_events(user_id,participant,action,detail)
  VALUES(uid,u.participant,CASE WHEN u.failed_attempts+1>=sandbox.dash_setting('max_failures') THEN 'LOCKED' ELSE 'SIGN_IN_FAILED' END,u.email);
 RETURN false;
END $$;
CREATE FUNCTION sandbox.dash_sign_out(token_hash bytea) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE s record;
BEGIN
 UPDATE sandbox.dashboard_sessions SET ended_at=clock_timestamp() WHERE token_sha256=token_hash AND ended_at IS NULL RETURNING user_id INTO s;
 IF FOUND THEN INSERT INTO sandbox.dashboard_events(user_id,participant,action,detail)
   SELECT u.id,u.participant,'SIGN_OUT',u.email FROM sandbox.dashboard_users u WHERE u.id=s.user_id; END IF;
END $$;

-- ---------------- read-only views, one institution at a time ----------------

CREATE FUNCTION sandbox.dash_overview(token_hash bytea)
RETURNS TABLE(participant text,legal_name text,email text,opening numeric,available numeric,reserved numeric,
              sent_today bigint,sent_value_today numeric,received_today bigint,received_value_today numeric,in_flight bigint,liquidity_low boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE me record; day_start timestamptz:=(date_trunc('day',clock_timestamp() AT TIME ZONE 'Africa/Accra') AT TIME ZONE 'Africa/Accra');
BEGIN
 SELECT * INTO me FROM sandbox.dash_resolve(token_hash);
 RETURN QUERY SELECT me.participant,i.legal_name,me.email,
  coalesce((SELECT a.opening FROM public.position_accounts a WHERE a.participant=me.participant),0),
  coalesce((SELECT sum(s.available) FROM public.position_stripes s WHERE s.participant=me.participant),0),
  coalesce((SELECT sum(s.reserved) FROM public.position_stripes s WHERE s.participant=me.participant),0),
  (SELECT count(*) FROM public.transfers t WHERE t.sender=me.participant AND t.state='SETTLED_FINAL' AND t.decided_at>=day_start),
  (SELECT coalesce(sum(t.amount),0) FROM public.transfers t WHERE t.sender=me.participant AND t.state='SETTLED_FINAL' AND t.decided_at>=day_start),
  (SELECT count(*) FROM public.transfers t WHERE t.receiver=me.participant AND t.state='SETTLED_FINAL' AND t.decided_at>=day_start),
  (SELECT coalesce(sum(t.amount),0) FROM public.transfers t WHERE t.receiver=me.participant AND t.state='SETTLED_FINAL' AND t.decided_at>=day_start),
  (SELECT count(*) FROM public.transfers t WHERE (t.sender=me.participant OR t.receiver=me.participant) AND t.state IN ('AWAITING','PENDING_INQUIRY')),
  coalesce((SELECT l.low FROM public.liquidity_alert_state l WHERE l.participant=me.participant),false)
 FROM sandbox.institutions i WHERE i.participant=me.participant;
END $$;

CREATE FUNCTION sandbox.dash_payments(token_hash bytea,max_rows integer)
RETURNS TABLE(transfer uuid,direction text,counterparty text,amount numeric,state text,created_at timestamptz,decided_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE me record;
BEGIN
 SELECT * INTO me FROM sandbox.dash_resolve(token_hash);
 RETURN QUERY SELECT t.id,CASE WHEN t.sender=me.participant THEN 'SENT' ELSE 'RECEIVED' END,
   CASE WHEN t.sender=me.participant THEN t.receiver ELSE t.sender END,t.amount,t.state,t.created_at,t.decided_at
  FROM public.transfers t WHERE t.sender=me.participant OR t.receiver=me.participant
  ORDER BY t.created_at DESC LIMIT least(greatest(max_rows,1),500);
END $$;

-- Requests the switch refused before any money moved (bad signature, limit, unknown payee, ...).
CREATE FUNCTION sandbox.dash_refusals(token_hash bytea,max_rows integer)
RETURNS TABLE(request_id uuid,operation text,error_code text,processed_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE me record;
BEGIN
 SELECT * INTO me FROM sandbox.dash_resolve(token_hash);
 RETURN QUERY SELECT r.request_id,a.operation,r.error_code,r.processed_at
  FROM public.iso_processing_results r JOIN public.authenticated_requests a ON a.participant=r.participant AND a.request_id=r.request_id
  WHERE r.participant=me.participant AND r.error_code IS NOT NULL
  ORDER BY r.processed_at DESC LIMIT least(greatest(max_rows,1),500);
END $$;

CREATE FUNCTION sandbox.dash_reviews(token_hash bytea)
RETURNS TABLE(transfer uuid,reason text,amount numeric,raised_at timestamptz,decision text,decided_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE me record;
BEGIN
 SELECT * INTO me FROM sandbox.dash_resolve(token_hash);
 RETURN QUERY SELECT a.transfer,a.reason,a.amount,a.created_at,d.decision,d.decided_at
  FROM public.customer_review_alerts a LEFT JOIN public.customer_review_decisions d ON d.recipient=a.recipient AND d.transfer=a.transfer
  WHERE a.recipient=me.participant ORDER BY a.created_at DESC LIMIT 200;
END $$;

CREATE FUNCTION sandbox.dash_settlement(token_hash bytea,max_rows integer)
RETURNS TABLE(shard smallint,shard_seq bigint,transfer uuid,direction text,counterparty text,amount numeric,entry_hash text,finality_published boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE me record;
BEGIN
 SELECT * INTO me FROM sandbox.dash_resolve(token_hash);
 RETURN QUERY SELECT j.shard,j.shard_seq,j.transfer,CASE WHEN j.debit=me.participant THEN 'DEBIT' ELSE 'CREDIT' END,
   CASE WHEN j.debit=me.participant THEN j.credit ELSE j.debit END,j.amount,encode(j.entry_hash,'hex'),
   EXISTS(SELECT 1 FROM public.core_finality_proofs f WHERE f.transfer=j.transfer)
  FROM public.journal j WHERE j.debit=me.participant OR j.credit=me.participant
  ORDER BY j.seq DESC LIMIT least(greatest(max_rows,1),500);
END $$;

-- The institution's own balance check, from the same sources the witness uses.
CREATE FUNCTION sandbox.dash_reconciliation(token_hash bytea)
RETURNS TABLE(signed_funding numeric,opening numeric,credits numeric,debits numeric,expected_total numeric,actual_total numeric,
              reserved numeric,balanced boolean,open_witness_alarms bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE me record; f numeric; o numeric; c numeric; d numeric; a numeric; r numeric;
BEGIN
 SELECT * INTO me FROM sandbox.dash_resolve(token_hash);
 SELECT coalesce(sum(CASE direction WHEN 'FUND' THEN amount ELSE -amount END),0) INTO f FROM public.funding_instructions WHERE participant=me.participant;
 SELECT coalesce((SELECT x.opening FROM public.position_accounts x WHERE x.participant=me.participant),0) INTO o;
 SELECT coalesce(sum(amount),0) INTO c FROM public.journal WHERE credit=me.participant;
 SELECT coalesce(sum(amount),0) INTO d FROM public.journal WHERE debit=me.participant;
 SELECT coalesce(sum(s.available+s.reserved),0),coalesce(sum(s.reserved),0) INTO a,r FROM public.position_stripes s WHERE s.participant=me.participant;
 RETURN QUERY SELECT f,o,c,d,o+c-d,a,r,(f=o AND o+c-d=a),
  (SELECT count(*) FROM public.witness_alarms w WHERE w.participant=me.participant AND w.kind<>'CLEARED'
     AND NOT EXISTS(SELECT 1 FROM public.witness_alarms x WHERE x.participant=w.participant AND x.kind='CLEARED' AND x.sequence>w.sequence));
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sandbox FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sandbox.dash_resolve(bytea),sandbox.dash_claim_invite(bytea),sandbox.dash_register(bytea,uuid,text,text),
 sandbox.dash_credentials(text),sandbox.dash_sign_in(uuid,boolean,bigint,bytea),sandbox.dash_sign_out(bytea),
 sandbox.dash_overview(bytea),sandbox.dash_payments(bytea,integer),sandbox.dash_refusals(bytea,integer),sandbox.dash_reviews(bytea),
 sandbox.dash_settlement(bytea,integer),sandbox.dash_reconciliation(bytea) TO sandbox_dashboard;
COMMIT;
