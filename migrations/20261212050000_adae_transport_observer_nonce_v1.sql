BEGIN;

-- One-time use of an ML-DSA transport-observer nonce must be shared across
-- every ASGI process and host. The table is never directly exposed to roles.
CREATE TABLE IF NOT EXISTS public.ada_transport_observer_nonces (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  observer_kid text NOT NULL CHECK (observer_kid ~ '^[A-Za-z0-9._:-]{1,128}$'),
  nonce text NOT NULL CHECK (nonce ~ '^[0-9a-f]{64}$'),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, observer_kid, nonce),
  CHECK (expires_at > consumed_at),
  CHECK (expires_at <= consumed_at + interval '30 seconds')
);

COMMENT ON TABLE public.ada_transport_observer_nonces IS
  'Tenant-scoped, durable one-time nonce consumption for ML-DSA-signed TLS transport-observer attestations. Expired rows may be pruned; live rows are immutable.';

CREATE INDEX IF NOT EXISTS ada_transport_observer_nonces_expiry_idx
  ON public.ada_transport_observer_nonces (tenant_id, expires_at);

ALTER TABLE public.ada_transport_observer_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_transport_observer_nonces FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.ada_transport_observer_nonces FROM PUBLIC, anon, authenticated, service_role;


-- Observer signing keys are public-only, tenant-scoped and independently
-- revocable. The proxy private seed is never stored in PostgreSQL.
CREATE TABLE IF NOT EXISTS public.ada_transport_observer_trust_keys (
  tenant_id uuid NOT NULL REFERENCES public.ada_tenants(id) ON DELETE RESTRICT,
  observer_kid text NOT NULL CHECK (observer_kid ~ '^[A-Za-z0-9._:-]{1,128}$'),
  algorithm text NOT NULL CHECK (algorithm IN ('ML-DSA-44','ML-DSA-65','ML-DSA-87')),
  public_key_bytes bytea NOT NULL,
  public_key_sha256 text NOT NULL CHECK (public_key_sha256 ~ '^[0-9a-f]{64}$'),
  not_before timestamptz,
  not_after timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id,observer_kid),
  CHECK (
    (algorithm='ML-DSA-44' AND octet_length(public_key_bytes)=1312)
    OR (algorithm='ML-DSA-65' AND octet_length(public_key_bytes)=1952)
    OR (algorithm='ML-DSA-87' AND octet_length(public_key_bytes)=2592)
  ),
  CHECK (not_before IS NULL OR not_after IS NULL OR not_after > not_before)
);

COMMENT ON TABLE public.ada_transport_observer_trust_keys IS
  'Public-only, tenant-scoped ML-DSA transport observer trust keys. Key material is immutable; revocation is terminal.';

CREATE OR REPLACE FUNCTION public.ada_guard_transport_observer_trust_key_v1()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF TG_OP='DELETE' THEN
    PERFORM pg_advisory_xact_lock(
      hashtextextended(OLD.tenant_id::text || ':ada-transport-observer',0)
    );
    RAISE EXCEPTION 'transport observer trust keys cannot be deleted'
      USING ERRCODE='55000';
  ELSE
    PERFORM pg_advisory_xact_lock(
      hashtextextended(NEW.tenant_id::text || ':ada-transport-observer',0)
    );
  END IF;
  IF TG_OP='INSERT' AND NEW.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'transport observer trust keys cannot be inserted as revoked'
      USING ERRCODE='55000';
  END IF;
  IF TG_OP='UPDATE' THEN
    IF ROW(NEW.tenant_id,NEW.observer_kid,NEW.algorithm,NEW.public_key_bytes,
           NEW.public_key_sha256,NEW.not_before,NEW.not_after,NEW.created_at)
       IS DISTINCT FROM
       ROW(OLD.tenant_id,OLD.observer_kid,OLD.algorithm,OLD.public_key_bytes,
           OLD.public_key_sha256,OLD.not_before,OLD.not_after,OLD.created_at) THEN
      RAISE EXCEPTION 'transport observer key material is immutable'
        USING ERRCODE='55000';
    END IF;
    IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
      RAISE EXCEPTION 'transport observer key revocation is terminal'
        USING ERRCODE='55000';
    END IF;
    IF NEW.revoked_at > clock_timestamp() THEN
      RAISE EXCEPTION 'transport observer key revocation cannot be future-dated'
        USING ERRCODE='22023';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

DROP TRIGGER IF EXISTS ada_transport_observer_trust_key_guard ON public.ada_transport_observer_trust_keys;
CREATE TRIGGER ada_transport_observer_trust_key_guard
  BEFORE INSERT OR UPDATE OR DELETE ON public.ada_transport_observer_trust_keys
  FOR EACH ROW EXECUTE FUNCTION public.ada_guard_transport_observer_trust_key_v1();

ALTER TABLE public.ada_transport_observer_trust_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ada_transport_observer_trust_keys FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.ada_transport_observer_trust_keys FROM PUBLIC, anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION public.ada_transport_observer_register_key_v1(
  p_tenant_id uuid,
  p_observer_kid text,
  p_algorithm text,
  p_public_key_bytes bytea,
  p_public_key_sha256 text,
  p_not_before timestamptz DEFAULT NULL,
  p_not_after timestamptz DEFAULT NULL
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  existing public.ada_transport_observer_trust_keys%ROWTYPE;
  inserted_kid text;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_tenant_id::text || ':ada-transport-observer',0)
  );
  INSERT INTO public.ada_transport_observer_trust_keys(
    tenant_id,observer_kid,algorithm,public_key_bytes,public_key_sha256,not_before,not_after
  ) VALUES (
    p_tenant_id,p_observer_kid,p_algorithm,p_public_key_bytes,p_public_key_sha256,p_not_before,p_not_after
  )
  ON CONFLICT (tenant_id,observer_kid) DO NOTHING
  RETURNING observer_kid INTO inserted_kid;
  IF FOUND THEN
    RETURN true;
  END IF;

  SELECT * INTO existing
    FROM public.ada_transport_observer_trust_keys
   WHERE tenant_id=p_tenant_id AND observer_kid=p_observer_kid;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'transport observer key disappeared during registration'
      USING ERRCODE='40001';
  END IF;
  IF existing.algorithm IS DISTINCT FROM p_algorithm
     OR existing.public_key_bytes IS DISTINCT FROM p_public_key_bytes
     OR existing.public_key_sha256 IS DISTINCT FROM p_public_key_sha256
     OR existing.not_before IS DISTINCT FROM p_not_before
     OR existing.not_after IS DISTINCT FROM p_not_after THEN
    RAISE EXCEPTION 'transport observer key id is already bound to different immutable material'
      USING ERRCODE='22023';
  END IF;
  IF existing.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'a revoked transport observer key id cannot be reactivated'
      USING ERRCODE='55000';
  END IF;
  RETURN false;
END
$$;

CREATE OR REPLACE FUNCTION public.ada_transport_observer_revoke_key_v1(
  p_tenant_id uuid,
  p_observer_kid text
)
RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  existing_revoked_at timestamptz;
  result_revoked_at timestamptz;
BEGIN
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_tenant_id::text || ':ada-transport-observer',0)
  );
  SELECT revoked_at INTO existing_revoked_at
    FROM public.ada_transport_observer_trust_keys
   WHERE tenant_id=p_tenant_id AND observer_kid=p_observer_kid
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'transport observer trust key is unknown'
      USING ERRCODE='22023';
  END IF;
  IF existing_revoked_at IS NOT NULL THEN
    RETURN existing_revoked_at;
  END IF;
  UPDATE public.ada_transport_observer_trust_keys
     SET revoked_at=clock_timestamp()
   WHERE tenant_id=p_tenant_id AND observer_kid=p_observer_kid
  RETURNING revoked_at INTO result_revoked_at;
  RETURN result_revoked_at;
END
$$;

CREATE OR REPLACE FUNCTION public.ada_transport_observer_consume_nonce_v1(
  p_tenant_id uuid,
  p_observer_kid text,
  p_observer_key_sha256 text,
  p_target_spiffe_id text,
  p_policy_epoch bigint,
  p_policy_digest text,
  p_policy_signer_key_id text,
  p_policy_signing_algorithm text,
  p_policy_signer_public_key_bytes bytea,
  p_nonce text,
  p_expires_at timestamptz
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  inserted_nonce text;
  db_now timestamptz := clock_timestamp();
  observer_key public.ada_transport_observer_trust_keys%ROWTYPE;
  current_policy public.ada_crypto_policy_versions%ROWTYPE;
  policy_signing_key public.ada_crypto_policy_trust_keys%ROWTYPE;
BEGIN
  IF p_tenant_id IS NULL
     OR p_observer_kid IS NULL
     OR p_observer_kid !~ '^[A-Za-z0-9._:-]{1,128}$'
     OR p_observer_key_sha256 IS NULL
     OR p_observer_key_sha256 !~ '^[0-9a-f]{64}$'
     OR p_target_spiffe_id IS NULL
     OR length(p_target_spiffe_id) NOT BETWEEN 1 AND 512
     OR p_target_spiffe_id !~ '^spiffe://[^/?#]+(/[^?#]+)?$'
     OR p_policy_epoch IS NULL OR p_policy_epoch < 1
     OR p_policy_digest IS NULL OR p_policy_digest !~ '^sha256:[0-9a-f]{64}$'
     OR p_policy_signer_key_id IS NULL OR p_policy_signer_key_id !~ '^[A-Za-z0-9._:-]{1,128}$'
     OR p_policy_signing_algorithm NOT IN ('ML-DSA-44','ML-DSA-65','ML-DSA-87')
     OR p_policy_signer_public_key_bytes IS NULL
     OR NOT (
       (p_policy_signing_algorithm='ML-DSA-44' AND octet_length(p_policy_signer_public_key_bytes)=1312)
       OR (p_policy_signing_algorithm='ML-DSA-65' AND octet_length(p_policy_signer_public_key_bytes)=1952)
       OR (p_policy_signing_algorithm='ML-DSA-87' AND octet_length(p_policy_signer_public_key_bytes)=2592)
     )
     OR p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{64}$'
     OR p_expires_at IS NULL
     OR p_expires_at <= db_now
     OR p_expires_at > db_now + interval '30 seconds' THEN
    RAISE EXCEPTION 'transport observer nonce request is invalid or outside its lifetime'
      USING ERRCODE='22023';
  END IF;

  -- Serialize against policy publication and policy-key revocation. This
  -- prevents a new epoch from being appended between the high-water read and
  -- nonce commit (the policy writer uses the same tenant advisory lock).
  PERFORM pg_advisory_xact_lock(
    hashtextextended(p_tenant_id::text || ':ada-crypto-policy',0)
  );

  -- Shared row locks serialize admission with terminal observer-key and
  -- policy-signing-key revocation. A revocation that commits first wins.
  SELECT * INTO observer_key
    FROM public.ada_transport_observer_trust_keys
   WHERE tenant_id=p_tenant_id AND observer_kid=p_observer_kid
   FOR SHARE;
  IF NOT FOUND OR observer_key.public_key_sha256 IS DISTINCT FROM p_observer_key_sha256
     OR observer_key.revoked_at IS NOT NULL
     OR (observer_key.not_before IS NOT NULL AND observer_key.not_before > db_now)
     OR (observer_key.not_after IS NOT NULL AND observer_key.not_after <= db_now) THEN
    RAISE EXCEPTION 'transport observer key is unknown, mismatched, revoked or expired'
      USING ERRCODE='28000';
  END IF;

  SELECT * INTO current_policy
    FROM public.ada_crypto_policy_versions
   WHERE tenant_id=p_tenant_id AND target_spiffe_id=p_target_spiffe_id
   ORDER BY epoch DESC
   LIMIT 1
   FOR SHARE;
  IF NOT FOUND OR current_policy.epoch <> p_policy_epoch
     OR current_policy.policy_digest IS DISTINCT FROM p_policy_digest
     OR current_policy.signing_key_id IS DISTINCT FROM p_policy_signer_key_id
     OR current_policy.signing_algorithm IS DISTINCT FROM p_policy_signing_algorithm
     OR current_policy.not_before > db_now OR current_policy.expires_at <= db_now THEN
    RAISE EXCEPTION 'transport observer policy is stale, unknown or expired'
      USING ERRCODE='28000';
  END IF;

  SELECT * INTO policy_signing_key
    FROM public.ada_crypto_policy_trust_keys
   WHERE tenant_id=p_tenant_id AND key_id=current_policy.signing_key_id
   FOR SHARE;
  IF NOT FOUND
     OR policy_signing_key.algorithm IS DISTINCT FROM p_policy_signing_algorithm
     OR policy_signing_key.public_key_bytes IS DISTINCT FROM p_policy_signer_public_key_bytes
     OR policy_signing_key.revoked_at IS NOT NULL
     OR (policy_signing_key.not_before IS NOT NULL AND policy_signing_key.not_before > db_now)
     OR (policy_signing_key.not_after IS NOT NULL AND policy_signing_key.not_after <= db_now) THEN
    RAISE EXCEPTION 'transport observer policy signing key is revoked, unknown or expired'
      USING ERRCODE='28000';
  END IF;

  -- Bounded opportunistic cleanup avoids unbounded work on the request path.
  WITH expired AS (
    SELECT ctid
      FROM public.ada_transport_observer_nonces
     WHERE tenant_id=p_tenant_id AND expires_at<=db_now
     ORDER BY expires_at
     LIMIT 256
     FOR UPDATE SKIP LOCKED
  )
  DELETE FROM public.ada_transport_observer_nonces n
   USING expired e
   WHERE n.ctid=e.ctid;

  INSERT INTO public.ada_transport_observer_nonces(
    tenant_id,observer_kid,nonce,expires_at
  )
  VALUES (p_tenant_id,p_observer_kid,p_nonce,p_expires_at)
  ON CONFLICT (tenant_id,observer_kid,nonce) DO NOTHING
  RETURNING nonce INTO inserted_nonce;

  RETURN inserted_nonce IS NOT NULL;
END
$$;

REVOKE ALL ON FUNCTION public.ada_transport_observer_register_key_v1(uuid,text,text,bytea,text,timestamptz,timestamptz)
  FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_transport_observer_revoke_key_v1(uuid,text)
  FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.ada_transport_observer_consume_nonce_v1(uuid,text,text,text,bigint,text,text,text,bytea,text,timestamptz)
  FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ada_transport_observer_register_key_v1(uuid,text,text,bytea,text,timestamptz,timestamptz)
  TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_transport_observer_revoke_key_v1(uuid,text)
  TO service_role;
GRANT EXECUTE ON FUNCTION public.ada_transport_observer_consume_nonce_v1(uuid,text,text,text,bigint,text,text,text,bytea,text,timestamptz)
  TO service_role;

COMMIT;
