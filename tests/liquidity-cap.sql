-- Disposable CI SQL-only test. Dummy signature fields below test the funding
-- transaction and budget, NOT cryptographic authenticity. Never run against hosted data.
BEGIN;
DO $$
BEGIN
 IF public.ipn_network_id() IS DISTINCT FROM 'elepay-ipn-sandbox-v1'
 OR EXISTS(SELECT 1 FROM public.participants) THEN RAISE EXCEPTION 'fresh sandbox test database required'; END IF;
END $$;
INSERT INTO public.participants(id) VALUES('SBX-BANK-A'),('SBX-BANK-B');
CREATE FUNCTION pg_temp.test_funding(i uuid, p text, d text, a numeric, domain text DEFAULT 'ELEPAY-IPN-FUNDING-PRODUCTION-V2:elepay-ipn-sandbox-v1')
RETURNS text LANGUAGE sql AS $$
 SELECT replace(encode(convert_to(concat_ws(chr(10),domain,i::text,p,d,a::text,'2026-12-07T00:00:00Z','sql-fixture'),'UTF8'),'base64'),chr(10),'')
 || '|fixture|fixture|fixture|fixture|fixture'
$$;
DO $$
DECLARE i uuid:=gen_random_uuid(); failed boolean; v numeric;
BEGIN
 PERFORM public.ipn_apply_funding(pg_temp.test_funding(i,'SBX-BANK-A','FUND',3500000000.00));
 PERFORM public.ipn_apply_funding(pg_temp.test_funding(gen_random_uuid(),'SBX-BANK-B','FUND',1500000000.00));
 SELECT net_issued INTO v FROM public.sandbox_liquidity_budget; IF v<>5000000000 THEN RAISE EXCEPTION 'cap mismatch'; END IF;
 BEGIN
   PERFORM public.ipn_apply_funding(pg_temp.test_funding(gen_random_uuid(),'SBX-BANK-B','FUND',0.01));
   RAISE EXCEPTION 'over-cap funding accepted';
 EXCEPTION WHEN check_violation THEN NULL; END;
 BEGIN
   PERFORM public.ipn_apply_funding(pg_temp.test_funding(gen_random_uuid(),'SBX-BANK-B','DEFUND',1500000000.01));
   RAISE EXCEPTION 'excess defund accepted';
 EXCEPTION WHEN SQLSTATE 'P3403' THEN NULL; END;
 IF (SELECT net_issued FROM public.sandbox_liquidity_budget)<>5000000000 THEN RAISE EXCEPTION 'failed instruction changed budget'; END IF;
 PERFORM public.ipn_apply_funding(pg_temp.test_funding(gen_random_uuid(),'SBX-BANK-A','DEFUND',0.01));
 BEGIN
   PERFORM public.ipn_apply_funding(pg_temp.test_funding(i,'SBX-BANK-A','FUND',0.01));
   RAISE EXCEPTION 'duplicate instruction accepted';
 EXCEPTION WHEN unique_violation THEN NULL; END;
 IF (SELECT net_issued FROM public.sandbox_liquidity_budget)<>4999999999.99 THEN RAISE EXCEPTION 'duplicate changed budget'; END IF;
 PERFORM public.ipn_apply_funding(pg_temp.test_funding(gen_random_uuid(),'SBX-BANK-B','FUND',0.01));
 BEGIN
   PERFORM public.ipn_apply_funding(pg_temp.test_funding(gen_random_uuid(),'SBX-BANK-A','DEFUND',0.01,'ELEPAY-IPN-FUNDING-PRODUCTION-V2:other-network'));
   RAISE EXCEPTION 'foreign domain accepted';
 EXCEPTION WHEN invalid_parameter_value THEN NULL; END;
 IF (SELECT sum(opening) FROM public.positions)<>5000000000 THEN RAISE EXCEPTION 'positions mismatch'; END IF;
 IF (SELECT net_issued FROM public.sandbox_liquidity_budget)<>5000000000 THEN RAISE EXCEPTION 'budget mismatch'; END IF;
 IF has_table_privilege('ipn_app','public.sandbox_liquidity_budget','UPDATE') OR has_table_privilege('ipn_gateway','public.sandbox_liquidity_budget','UPDATE') THEN RAISE EXCEPTION 'runtime has budget write access'; END IF;
END $$;
ROLLBACK;
SELECT 'PASS: sandbox funding ceiling, rollback, domain and privilege checks' AS result;
