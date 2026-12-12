from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parents[1]


HOSTED_MIGRATION_MIRROR = {
    "20261201091123_adae_initial_schema_bootstrap.sql": "database/baselines/adae_public_schema_snapshot.sql",
    "20261201091219_shared_postgres_ledger_v2.sql": "migrations/202611300001_shared_postgres_ledger_v2.sql",
    "20261201091227_distributed_delegation_revocation_transparency.sql": "migrations/202611300002_distributed_delegation_revocation_transparency.sql",
    "20261201091235_revocation_ack_exact_epoch.sql": "migrations/202611300003_revocation_ack_exact_epoch.sql",
    "20261201091249_atomic_revocation_action_linearization.sql": "migrations/202611300004_atomic_revocation_action_linearization.sql",
    "20261201091302_revocation_consumer_outbox_v1.sql": "migrations/202611300005_revocation_consumer_outbox_v1.sql",
    "20261201091310_execution_enforcement_v1.sql": "migrations/202611300006_execution_enforcement_v1.sql",
    "20261201091315_ada_trust_anchor_challenge_deny_policy_v1.sql": "migrations/20261130180033_ada_trust_anchor_challenge_deny_policy_v1.sql",
    "20261201091333_atomic_revocation_action_linearization.sql": "migrations/202611300004_atomic_revocation_action_linearization.sql",
    "20261201091403_adae_restrict_internal_sequence_grants.sql": "migrations/20261201090408_adae_restrict_internal_sequence_grants.sql",
    "20261201091426_adae_pin_execution_trigger_search_paths.sql": "migrations/20261201091426_adae_pin_execution_trigger_search_paths.sql",
    "20261201202517_adae_private_backup_storage_bucket_v1.sql": "migrations/20261201202517_adae_private_backup_storage_bucket_v1.sql",
    "20261201225948_adae_temporary_pitr_archive_drill_20261201.sql": "migrations/20261201225948_adae_temporary_pitr_archive_drill_20261201.sql",
    "20261201225959_adae_remove_temporary_pitr_archive_drill_20261201.sql": "migrations/20261201225959_adae_remove_temporary_pitr_archive_drill_20261201.sql",
    "20261201233434_adae_tus_upload_checkpoints_v1.sql": "migrations/20261201233434_adae_tus_upload_checkpoints_v1.sql",
    "20261202000100_h1_qualify_digest_pin_search_paths.sql": "migrations/20261202000100_h1_qualify_digest_pin_search_paths.sql",
    "20261202000950_revoke_legacy_v3_acceptance.sql": "migrations/20261202000950_revoke_legacy_v3_acceptance.sql",
    "20261202000900_accept_action_v4.sql": "migrations/20261202000900_accept_action_v4.sql",
    "20261202000600_cross_org_liability.sql": "migrations/20261202000600_cross_org_liability.sql",
    "20261202000500_signed_receipts_transparency.sql": "migrations/20261202000500_signed_receipts_transparency.sql",
    "20261202000400_dual_layer_binding.sql": "migrations/20261202000400_dual_layer_binding.sql",
    "20261202000300_scoped_identity_revocation.sql": "migrations/20261202000300_scoped_identity_revocation.sql",
    "20261202000200_single_request_path_bindings.sql": "migrations/20261202000200_single_request_path_bindings.sql",
    "20261203011500_adae_x509_crl_shared_state_v1.sql": "migrations/20261203011500_adae_x509_crl_shared_state_v1.sql",
}


PENDING_MIGRATION_MIRROR = {
    "20261203044000_v4_attested_receipts.sql": "migrations/20261203044000_v4_attested_receipts.sql",
    "20261203041900_atomic_v4_receipt_context.sql": "migrations/20261203041900_atomic_v4_receipt_context.sql",
    "20261202001000_revocation_authority_subject_binding.sql": "migrations/20261202001000_revocation_authority_subject_binding.sql",
    "20261210055000_adae_crypto_policy_state_v1.sql": "migrations/20261210055000_adae_crypto_policy_state_v1.sql",
    "20261212050000_adae_transport_observer_nonce_v1.sql": "migrations/20261212050000_adae_transport_observer_nonce_v1.sql",
}


def test_supabase_cli_migrations_match_hosted_history_plus_explicit_pending_sql():
    supabase_dir = ROOT / "supabase" / "migrations"
    actual = {path.name for path in supabase_dir.glob("*.sql")}
    assert actual == set(HOSTED_MIGRATION_MIRROR) | set(PENDING_MIGRATION_MIRROR)
    for target_name, source_relative in (HOSTED_MIGRATION_MIRROR | PENDING_MIGRATION_MIRROR).items():
        target = supabase_dir / target_name
        source = ROOT / source_relative
        assert target.read_bytes() == source.read_bytes(), f"Supabase migration drift: {target_name}"


def test_local_supabase_data_api_does_not_auto_expose_new_tables():
    config = (ROOT / "supabase" / "config.jsonc").read_text(encoding="utf-8")
    api = config.split('"api": {', 1)[1].split('\n  },', 1)[0]
    assert '"auto_expose_new_tables": false' in api


def test_migration_version_prefixes_are_unique_in_both_migration_trees():
    for directory in (ROOT / "migrations", ROOT / "supabase" / "migrations"):
        versions = [path.name.split("_", 1)[0] for path in directory.glob("*.sql")]
        assert len(versions) == len(set(versions)), f"duplicate migration version in {directory}"


def test_crypto_policy_migration_uses_restricted_rpc_and_no_direct_service_role_table_grants() -> None:
    migration = (ROOT / "migrations/20261210055000_adae_crypto_policy_state_v1.sql").read_text()
    assert "REVOKE ALL ON TABLE public.ada_crypto_policy_trust_keys FROM PUBLIC, anon, authenticated, service_role" in migration
    assert "REVOKE ALL ON TABLE public.ada_crypto_policy_versions FROM PUBLIC, anon, authenticated, service_role" in migration
    assert "SECURITY DEFINER" in migration
    assert "SET search_path = pg_catalog, public, pg_temp" in migration
    assert "GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_register_trust_key_v1" in migration
    assert "GRANT EXECUTE ON FUNCTION public.ada_crypto_policy_append_v1" in migration
    assert "GRANT SELECT,INSERT,UPDATE ON TABLE public.ada_crypto_policy_trust_keys TO service_role" not in migration



def test_transport_observer_nonce_migration_exposes_only_atomic_consume_rpc() -> None:
    migration = (ROOT / "migrations/20261212050000_adae_transport_observer_nonce_v1.sql").read_text()
    assert "ENABLE ROW LEVEL SECURITY" in migration
    assert "FORCE ROW LEVEL SECURITY" in migration
    assert "REVOKE ALL ON TABLE public.ada_transport_observer_nonces FROM PUBLIC, anon, authenticated, service_role" in migration
    assert "ON CONFLICT (tenant_id,observer_kid,nonce) DO NOTHING" in migration
    assert "FOR UPDATE SKIP LOCKED" in migration
    assert "SECURITY DEFINER" in migration
    assert "SET search_path = pg_catalog, public, pg_temp" in migration
    assert "GRANT EXECUTE ON FUNCTION public.ada_transport_observer_consume_nonce_v1" in migration
    assert "ada_transport_observer_register_key_v1" in migration
    assert "ada_transport_observer_revoke_key_v1" in migration
    assert "ada_transport_observer_trust_keys" in migration
    assert "p_observer_key_sha256" in migration
    assert "p_policy_epoch" in migration
    assert "ada-crypto-policy" in migration
    assert "p_policy_signer_public_key_bytes" in migration
    assert "current_policy.signing_key_id IS DISTINCT FROM p_policy_signer_key_id" in migration
