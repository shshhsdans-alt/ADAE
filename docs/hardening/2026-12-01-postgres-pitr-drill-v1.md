# ADAE PostgreSQL encrypted PITR drill v1

**Date:** 2026-12-01  
**Branch:** `milestone/postgres-pitr-verified-v1`  
**Scope:** physical PostgreSQL base backup, archived-WAL continuity, authenticated encryption, detached manifest signature, and a timestamp-targeted restore in disposable local containers.

## What was implemented

- `scripts/postgres_pitr_bundle.py` creates and verifies a versioned backup bundle. A physical base-backup archive and each required WAL segment are encrypted in 1 MiB chunks with AES-256-GCM. Every chunk gets a fresh 96-bit nonce and binds the logical artifact name and chunk index as authenticated additional data.
- The manifest records PostgreSQL system identifier, version, timeline, base-backup start WAL/LSN, PITR end WAL/LSN, segment size, the required contiguous WAL inventory, recovery target, ciphertext and plaintext hashes, and artifact sizes.
- The canonical manifest is signed with Ed25519. Verification requires a separately supplied trusted public key and checks its SHA-256 fingerprint; a public key inside the backup bundle is not accepted as a trust anchor.
- Verification rejects altered or missing artifacts, unexpected unmanifested files, wrong key material, duplicate/missing/reordered/cross-timeline WAL segments, unsupported crypto formats, and expired trust policy. Restore uses authenticated decryption, refuses non-empty or overlapping output paths, and safely rejects archive path traversal and symlink/hard-link members.
- `scripts/run_postgres_pitr_drill.py` starts disposable PostgreSQL 17.12 source and restore containers, uses `pg_basebackup -X stream`, archives the required WAL interval, encrypts and signs the artifacts, creates `recovery.signal`, and performs PITR with `restore_command` and `recovery_target_time`.

All source data, plaintext backup/WAL staging, keys, decrypted restore files and containers are temporary. The lab stages plaintext under `/dev/shm` and removes that workspace on exit. `pg_basebackup` runs as the host runner UID so its output remains readable to non-root CI workers; after database containers stop, a short-lived root helper container returns PostgreSQL-owned workspace files to the runner UID before secure tmpfs cleanup. The committed JSON evidence contains measurements and identifiers, not keys, connection passwords or backup data.

## Recorded live run

The final recorded run completed on PostgreSQL 17.12:

| Measurement | Result |
|---|---:|
| Required WAL segments | 3 contiguous segments |
| Encrypted artifacts | 4 (one physical base backup + three WAL files) |
| Encrypted artifact bytes | 54,404,330 |
| Measured restore-and-ready time | 1.0783 seconds |
| Intentional time between target and later committed row | 2.0060 seconds |
| Target recovery | Timestamp-based; archive recovery completed and promoted |
| Recovered rows | `before_basebackup`, `after_basebackup_one` |
| Excluded row | `after_basebackup_two` |
| Result | **Passed** |

The later row was committed before restore began, so its absence demonstrates a real point-in-time cutoff rather than merely restoring a backup that predates it. The target row was present and the recovered cluster reported `pg_is_in_recovery() = false` after promotion.

Machine-readable evidence: `docs/benchmark-evidence/2026-12-01/postgres-pitr-drill-v1.json`.

## Focused test coverage

`tests/test_postgres_pitr_bundle.py`: **13 passed**. The complete ADAE unit and PostgreSQL integration suite on a fresh PostgreSQL 17.12 database: **367 passed**, zero failures or skips, in 44.84 seconds. Repository-wide Ruff, `compileall` across `src`, `tests` and `scripts`, and `git diff --check` also passed. Coverage includes encrypted round-trip, ciphertext tampering, missing WAL, wrong encryption key, expired trust policy, signer/public-key mismatch, manifest mutation, unmanifested artifacts, non-empty/overlapping restore targets, hostile tar paths, WAL gaps, duplicates and mixed timelines.

## Reproduce

Requirements: Docker, Python 3.11.4+, and the project dependencies (`psycopg` and `cryptography`). No AWS, cloud, database-vendor or third-party account is needed.

```bash
python scripts/run_postgres_pitr_drill.py \
  --json-out build/recovery/postgres-pitr-drill.json

pytest -q tests/test_postgres_pitr_bundle.py
```

The complete unit/integration suite still uses the separate disposable database configured by `ADA_TEST_DATABASE_URL`; this PITR lab creates and removes its own containers.

## Explicit limitations

This proves a local one-timeline PostgreSQL 17.12 PITR scenario with an ephemeral key and memory-backed staging. It does **not** prove production backup durability, retention, object-lock immutability, multi-region replication, failover, large-database restore throughput, external key custody, KMS/HSM integration, disaster recovery staffing, or production RPO/RTO. The trust anchor is supplied out of band for the lab and the measured restore time is not a service-level objective. The base-backup archive extractor intentionally rejects symlinks and hard links; external tablespace layouts need a separately designed and tested restore path.

Production readiness still requires durable off-host encrypted storage, independently controlled key custody and rotation/revocation, retention/deletion governance, multi-timeline and missing-WAL chaos drills, independent-host restores, scheduled restore verification, and measured recovery objectives.
