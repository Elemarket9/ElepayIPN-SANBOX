-- SANDBOX ONLY. Run as the isolated schema owner after the upstream migrations,
-- before provisioning any participants. This does NOT mint money.
BEGIN;
LOCK TABLE public.participants, public.funding_instructions, public.ipn_network_identity IN ACCESS EXCLUSIVE MODE;
DO $$
BEGIN
 IF public.ipn_network_id() IS DISTINCT FROM 'elepay-ipn-sandbox-v1' THEN
   RAISE EXCEPTION 'sandbox network identity required' USING ERRCODE='23514';
 END IF;
 IF EXISTS(SELECT 1 FROM public.participants) OR EXISTS(SELECT 1 FROM public.funding_instructions) THEN
   RAISE EXCEPTION 'fresh sandbox database required' USING ERRCODE='23514';
 END IF;
END $$;
CREATE TABLE public.sandbox_liquidity_budget (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 net_issued numeric(20,4) NOT NULL CHECK(net_issued BETWEEN 0 AND 5000000000.0000)
);
INSERT INTO public.sandbox_liquidity_budget VALUES(true,0);
REVOKE ALL ON public.sandbox_liquidity_budget FROM PUBLIC, ipn_app, ipn_gateway, ipn_authority, ipn_finality, ipn_witness;
GRANT SELECT ON public.sandbox_liquidity_budget TO ipn_recovery_reader;

-- Serialize competing FUND / DEFUND instructions on the singleton row. The budget
-- changes in the same transaction as the existing funding instruction and positions.
-- Any later error, duplicate, or insufficient defund rolls the entire update back.
CREATE FUNCTION public.sandbox_funding_budget_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE delta numeric;
BEGIN
 IF public.ipn_network_id() IS DISTINCT FROM 'elepay-ipn-sandbox-v1' THEN
   RAISE EXCEPTION 'sandbox network identity required' USING ERRCODE='23514';
 END IF;
 IF NEW.direction='FUND' THEN delta:=NEW.amount;
 ELSIF NEW.direction='DEFUND' THEN delta:=-NEW.amount;
 ELSE RAISE EXCEPTION 'invalid direction' USING ERRCODE='23514'; END IF;
 UPDATE public.sandbox_liquidity_budget SET net_issued=net_issued+delta
 WHERE singleton AND net_issued+delta BETWEEN 0 AND 5000000000.0000;
 IF NOT FOUND THEN RAISE EXCEPTION 'sandbox synthetic liquidity ceiling or floor exceeded' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION public.sandbox_funding_budget_guard() FROM PUBLIC;
CREATE TRIGGER sandbox_funding_budget BEFORE INSERT ON public.funding_instructions
 FOR EACH ROW EXECUTE FUNCTION public.sandbox_funding_budget_guard();
COMMIT;
