DO $checks$
DECLARE
  table_count integer;
  rls_count integer;
  policy_count integer;
  function_count integer;
BEGIN
  IF NOT has_schema_privilege('anon', 'public', 'USAGE')
    OR NOT has_schema_privilege('authenticated', 'public', 'USAGE') THEN
    RAISE EXCEPTION 'anon/authenticated require USAGE on public for explicitly granted API objects';
  END IF;

  IF has_schema_privilege('anon', 'public', 'CREATE')
    OR has_schema_privilege('authenticated', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'anon/authenticated must not have CREATE on schema public';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname LIKE 'ada_%'
      AND c.relkind IN ('r','p','S')
      AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname='postgres')
  ) THEN
    RAISE EXCEPTION 'ADAE tables/sequences must remain owned by postgres so reviewed default privileges apply';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public' AND p.proname LIKE 'ada_%'
      AND p.proowner <> (SELECT oid FROM pg_roles WHERE rolname='postgres')
  ) THEN
    RAISE EXCEPTION 'ADAE functions must remain owned by postgres so reviewed default privileges apply';
  END IF;

  SELECT count(*) INTO table_count
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind='r' AND c.relname LIKE 'ada_%';
  IF table_count <> 46 THEN
    RAISE EXCEPTION 'ADAE bootstrap expected 46 public tables, found %', table_count;
  END IF;

  IF has_table_privilege('anon', 'public.ada_crypto_policy_trust_keys', 'SELECT,INSERT,UPDATE,DELETE')
    OR has_table_privilege('authenticated', 'public.ada_crypto_policy_trust_keys', 'SELECT,INSERT,UPDATE,DELETE')
    OR has_table_privilege('service_role', 'public.ada_crypto_policy_trust_keys', 'SELECT,INSERT,UPDATE,DELETE')
    OR has_table_privilege('anon', 'public.ada_crypto_policy_versions', 'SELECT,INSERT,UPDATE,DELETE')
    OR has_table_privilege('authenticated', 'public.ada_crypto_policy_versions', 'SELECT,INSERT,UPDATE,DELETE')
    OR has_table_privilege('service_role', 'public.ada_crypto_policy_versions', 'SELECT,INSERT,UPDATE,DELETE') THEN
    RAISE EXCEPTION 'crypto-policy tables must be inaccessible directly to API/runtime roles';
  END IF;

  IF has_table_privilege('anon', 'public.ada_transport_observer_nonces', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('authenticated', 'public.ada_transport_observer_nonces', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('service_role', 'public.ada_transport_observer_nonces', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('anon', 'public.ada_transport_observer_trust_keys', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('authenticated', 'public.ada_transport_observer_trust_keys', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('service_role', 'public.ada_transport_observer_trust_keys', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') THEN
    RAISE EXCEPTION 'transport-observer tables must be inaccessible directly to API/runtime roles';
  END IF;

  IF has_function_privilege('anon', 'public.ada_transport_observer_register_key_v1(uuid,text,text,bytea,text,timestamp with time zone,timestamp with time zone)', 'EXECUTE')
    OR has_function_privilege('authenticated', 'public.ada_transport_observer_register_key_v1(uuid,text,text,bytea,text,timestamp with time zone,timestamp with time zone)', 'EXECUTE')
    OR has_function_privilege('anon', 'public.ada_transport_observer_revoke_key_v1(uuid,text)', 'EXECUTE')
    OR has_function_privilege('authenticated', 'public.ada_transport_observer_revoke_key_v1(uuid,text)', 'EXECUTE')
    OR has_function_privilege('anon', 'public.ada_transport_observer_consume_nonce_v1(uuid,text,text,text,bigint,text,text,text,bytea,text,timestamp with time zone)', 'EXECUTE')
    OR has_function_privilege('authenticated', 'public.ada_transport_observer_consume_nonce_v1(uuid,text,text,text,bigint,text,text,text,bytea,text,timestamp with time zone)', 'EXECUTE')
    OR NOT has_function_privilege('service_role', 'public.ada_transport_observer_register_key_v1(uuid,text,text,bytea,text,timestamp with time zone,timestamp with time zone)', 'EXECUTE')
    OR NOT has_function_privilege('service_role', 'public.ada_transport_observer_revoke_key_v1(uuid,text)', 'EXECUTE')
    OR NOT has_function_privilege('service_role', 'public.ada_transport_observer_consume_nonce_v1(uuid,text,text,text,bigint,text,text,text,bytea,text,timestamp with time zone)', 'EXECUTE') THEN
    RAISE EXCEPTION 'transport-observer RPC execution must be limited to service_role';
  END IF;

  IF (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relname IN (
        'ada_transport_observer_nonces', 'ada_transport_observer_trust_keys'
      ) AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity) <> 2 THEN
    RAISE EXCEPTION 'both transport-observer tables must enforce row-level security';
  END IF;

  IF has_function_privilege('anon', 'public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamp with time zone,timestamp with time zone)', 'EXECUTE')
    OR has_function_privilege('authenticated', 'public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamp with time zone,timestamp with time zone)', 'EXECUTE')
    OR NOT has_function_privilege('service_role', 'public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamp with time zone,timestamp with time zone)', 'EXECUTE')
    OR NOT has_function_privilege('service_role', 'public.ada_crypto_policy_append_v1(uuid,text,bigint,text,text,text,text,text,text,text,timestamp with time zone,timestamp with time zone,timestamp with time zone)', 'EXECUTE') THEN
    RAISE EXCEPTION 'crypto-policy service access must be limited to reviewed RPC entry points';
  END IF;

  SELECT count(*) INTO rls_count
  FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname='public' AND c.relkind='r' AND c.relname LIKE 'ada_%' AND c.relrowsecurity;
  IF rls_count <> table_count THEN
    RAISE EXCEPTION 'RLS must be enabled on every ADAE table (% of % enabled)', rls_count, table_count;
  END IF;

  SELECT count(*) INTO policy_count
  FROM pg_policies WHERE schemaname='public' AND tablename LIKE 'ada_%';
  -- The private TUS checkpoint, both RPC-only crypto-policy tables, and
  -- both RPC-only transport-observer tables intentionally have no Data API
  -- policies; they are reached only through narrowly scoped SECURITY DEFINER RPCs.
  IF policy_count < table_count - 5 THEN
    RAISE EXCEPTION 'expected policies on all client-facing ADAE tables; found % policies for % tables', policy_count, table_count;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname='public' AND tablename='ada_tus_upload_checkpoints'
  ) THEN
    RAISE EXCEPTION 'TUS checkpoint metadata must have no client-facing RLS policies';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname='public' AND tablename IN (
      'ada_crypto_policy_trust_keys', 'ada_crypto_policy_versions'
    )
  ) THEN
    RAISE EXCEPTION 'crypto-policy tables must not expose client-facing RLS policies';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname='public' AND tablename IN (
      'ada_transport_observer_nonces', 'ada_transport_observer_trust_keys'
    )
  ) THEN
    RAISE EXCEPTION 'transport-observer tables must not expose client-facing RLS policies';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname='ada_tus_upload_checkpoints'
      AND c.relkind='r'
      AND (
        has_table_privilege('anon',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
        OR has_table_privilege('authenticated',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      )
  ) THEN
    RAISE EXCEPTION 'anon/authenticated must have no privileges on encrypted TUS checkpoint metadata';
  END IF;

  IF EXISTS (
    SELECT 1
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname='ada_tus_upload_checkpoints'
      AND c.relkind='r'
      AND has_table_privilege('service_role',c.oid,'DELETE,TRUNCATE,REFERENCES,TRIGGER')
  ) THEN
    RAISE EXCEPTION 'service_role must not have delete/truncate/schema mutation privileges on TUS checkpoints';
  END IF;

  SELECT count(*) INTO function_count
  FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
  WHERE n.nspname='public' AND p.proname LIKE 'ada_%';
  IF function_count < 30 THEN
    RAISE EXCEPTION 'ADAE RPC/trigger function set is incomplete: % functions', function_count;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public' AND p.proname LIKE 'ada_%' AND p.prosecdef
      AND (p.proconfig IS NULL OR NOT EXISTS (
        SELECT 1 FROM unnest(p.proconfig) setting
        WHERE setting LIKE 'search_path=pg_catalog%'
      ))
  ) THEN
    RAISE EXCEPTION 'every ADAE SECURITY DEFINER function must pin search_path to pg_catalog first';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
    WHERE n.nspname='public' AND p.proname LIKE 'ada_%'
      AND p.prorettype <> 'trigger'::regtype
      AND (has_function_privilege('anon',p.oid,'EXECUTE')
        OR has_function_privilege('authenticated',p.oid,'EXECUTE'))
  ) THEN
    RAISE EXCEPTION 'anon/authenticated must not have direct ADAE function execution grants';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relkind='r' AND c.relname LIKE 'ada_%'
      AND (has_table_privilege('anon',c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
        OR has_table_privilege('authenticated',c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'))
  ) THEN
    RAISE EXCEPTION 'anon/authenticated must not have direct ADAE table write grants';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relkind='S' AND c.relname LIKE 'ada_%'
      AND (has_sequence_privilege('anon',c.oid,'USAGE,SELECT,UPDATE')
        OR has_sequence_privilege('authenticated',c.oid,'USAGE,SELECT,UPDATE'))
  ) THEN
    RAISE EXCEPTION 'anon/authenticated must not access internal ADAE sequences';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_default_acl d
    CROSS JOIN LATERAL aclexplode(d.defaclacl) acl
    WHERE d.defaclrole=(SELECT oid FROM pg_roles WHERE rolname='postgres')
      AND d.defaclobjtype='f' AND d.defaclnamespace=0
      AND acl.privilege_type='EXECUTE' AND acl.grantee=0
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not receive EXECUTE on future postgres-owned functions';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_default_acl d
    CROSS JOIN LATERAL aclexplode(d.defaclacl) acl
    WHERE d.defaclrole=(SELECT oid FROM pg_roles WHERE rolname='postgres')
      AND d.defaclnamespace=(SELECT oid FROM pg_namespace WHERE nspname='public')
      AND acl.grantee IN (SELECT oid FROM pg_roles WHERE rolname IN ('anon','authenticated','service_role'))
      AND ((d.defaclobjtype='r' AND acl.privilege_type IN ('SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'))
        OR (d.defaclobjtype='S' AND acl.privilege_type IN ('USAGE','SELECT','UPDATE')))
  ) THEN
    RAISE EXCEPTION 'future public tables/sequences must not be auto-granted to API/runtime roles';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
    WHERE schemaname='public' AND tablename='ada_trust_anchor_challenges'
      AND policyname='deny client access to trust anchor challenges'
      AND roles && ARRAY['anon','authenticated']::name[]
  ) THEN
    RAISE EXCEPTION 'trust-anchor challenges must retain their explicit client-deny policy';
  END IF;

  -- Probe effective ACLs on newly-created objects. pg_default_acl alone does
  -- not prove PostgreSQL's implicit PUBLIC function EXECUTE default is revoked.
  EXECUTE 'CREATE TABLE public.adae_default_acl_probe_table (id bigint)';
  EXECUTE 'CREATE SEQUENCE public.adae_default_acl_probe_sequence';
  EXECUTE 'CREATE FUNCTION public.adae_default_acl_probe_function() RETURNS integer LANGUAGE sql AS ''SELECT 1''';

  IF has_table_privilege('anon', 'public.adae_default_acl_probe_table', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('authenticated', 'public.adae_default_acl_probe_table', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    OR has_table_privilege('service_role', 'public.adae_default_acl_probe_table', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') THEN
    RAISE EXCEPTION 'future public tables must not be auto-granted to API/runtime roles';
  END IF;

  IF has_sequence_privilege('anon', 'public.adae_default_acl_probe_sequence', 'USAGE,SELECT,UPDATE')
    OR has_sequence_privilege('authenticated', 'public.adae_default_acl_probe_sequence', 'USAGE,SELECT,UPDATE')
    OR has_sequence_privilege('service_role', 'public.adae_default_acl_probe_sequence', 'USAGE,SELECT,UPDATE') THEN
    RAISE EXCEPTION 'future public sequences must not be auto-granted to API/runtime roles';
  END IF;

  IF has_function_privilege('anon', 'public.adae_default_acl_probe_function()', 'EXECUTE')
    OR has_function_privilege('authenticated', 'public.adae_default_acl_probe_function()', 'EXECUTE')
    OR has_function_privilege('service_role', 'public.adae_default_acl_probe_function()', 'EXECUTE') THEN
    RAISE EXCEPTION 'future public functions must not be auto-executable by PUBLIC/API/runtime roles';
  END IF;

  EXECUTE 'DROP FUNCTION public.adae_default_acl_probe_function()';
  EXECUTE 'DROP SEQUENCE public.adae_default_acl_probe_sequence';
  EXECUTE 'DROP TABLE public.adae_default_acl_probe_table';

  RAISE NOTICE 'ADAE bootstrap security checks passed: % tables, % RLS policies, % functions',
    table_count, policy_count, function_count;
END
$checks$;
