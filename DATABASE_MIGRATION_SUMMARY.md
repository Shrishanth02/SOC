# Database Migration Summary — Tasks 1–5

All migrations are **additive only** (no `DROP`/`RENAME` of existing
tables/columns). They live in `migrations/` and are applied, in order, by
`php cli/migrate.php` after the idempotent `schema.sql`. Each applied file is
recorded in `schema_migrations` so re-runs are safe; statements that fail with
tolerable "already exists / duplicate column / duplicate key" errors are
treated as success.

## Migration files

| File | Task | Adds |
|------|------|------|
| `0001_task1_auth_session_security.sql` | 1 | 5 tables + 2 user columns |
| `0002_task2_detection_engine.sql` | 2 | 3 tables + 6 detection columns |
| `0003_task3_correlation.sql` | 3 | 6 tables |
| `0004_task4_ueba.sql` | 4 | 2 tables + 2 ueba_baselines columns |
| Task 5 | 5 | **no DB migration** (OpenSearch is external; MySQL unchanged) |

A `schema_migrations (version PK, applied_at)` table is auto-created by the runner.

## New tables and indexes

### Task 1 — Auth & Session Security
| Table | Key columns | Indexes / constraints |
|-------|-------------|-----------------------|
| `auth_sessions` | id, tenant_id, user_id, fingerprint, ip_address, geo_*, risk_score, mfa_satisfied, expires_at, revoked_at | `idx_authsess_user(user_id,revoked_at)`, `idx_authsess_tenant(tenant_id,last_seen_at)`, FK→users, FK→tenants |
| `refresh_tokens` | id, family_id, token_hash (UNIQUE), parent_id, used_at, revoked_at, expires_at | `idx_rt_user(user_id,revoked_at)`, `idx_rt_family(family_id)`, FK→users/tenants |
| `jwt_keys` | kid (PK), secret_enc, algorithm, status | `idx_jwtkeys_status(status)` |
| `login_history` | id, user_id, ip_address, fingerprint, geo_*, risk_score, risk_factors, outcome, occurred_at | `idx_lh_user_time`, `idx_lh_tenant_time` |
| `webauthn_credentials` | id, user_id, credential_id (UNIQUE), public_key, sign_count, aaguid | `idx_wac_user`, FK→users/tenants |
| `users` (+columns) | `mfa_enforced TINYINT`, `risk_baseline_cc VARCHAR(8)` | — |

### Task 2 — Detection Engine 2.0
| Table | Key columns | Indexes / constraints |
|-------|-------------|-----------------------|
| `detection_versions` | id, detection_id, version, rule_yaml, change_note, author | `uniq_det_version(detection_id,version)`, FK→detections |
| `detection_simulations` | id, detection_id, tenant_id, event_id, severity, entities, matched_at | `idx_ds_detection_time`, `idx_ds_tenant_time`, FK→detections |
| `detection_tests` | id, detection_id, name, sample_event, expect_match, last_result | `idx_dt_detection`, FK→detections |
| `detections` (+columns) | `depends_on JSON`, `perf_score DECIMAL(5,2)`, `avg_eval_us INT`, `eval_samples INT`, `last_tested_at DATETIME`, `test_status ENUM` | — |

### Task 3 — Correlation Engine 2.0
| Table | Key columns | Indexes / constraints |
|-------|-------------|-----------------------|
| `attack_chains` | id, tenant_id, name, pivot_type, pivot_value, tactics, techniques, alert_ids, story, score | `uniq_chain(tenant_id,name,pivot_type,pivot_value)`, `idx_chain_tenant_time`, FK→tenants |
| `entity_relationships` | id, src_type/value, dst_type/value, relation, weight | `uniq_edge(...)`, `idx_edge_src`, `idx_edge_dst`, FK→tenants |
| `campaigns` | id, tenant_id, name, severity, actor_id, indicators, entity_count, alert_count | `uniq_campaign(tenant_id,name)`, `idx_campaign_tenant`, FK→tenants |
| `campaign_members` | campaign_id, ref_type, ref_value (composite PK) | FK→campaigns |
| `threat_actors` | id, tenant_id (NULL=global), name, aliases, techniques, indicators | `idx_actor_tenant` |
| `actor_sightings` | id, actor_id, tenant_id, indicator, kind, alert_id, observed_at | `idx_sighting_actor`, `idx_sighting_tenant` |

### Task 4 — UEBA 2.0
| Table | Key columns | Indexes / constraints |
|-------|-------------|-----------------------|
| `ueba_entity_scores` | id, tenant_id, entity_type, entity_key, entity_class, risk_score, behavior_score, peer_outlier, ato_score, insider_score, factors | `uniq_entity_score(tenant_id,entity_type,entity_key)`, `idx_es_tenant_risk`, FK→tenants |
| `ueba_peer_groups` | id, tenant_id, group_key, entity_type, member_count, feature_stats, outliers | `uniq_peer_group(tenant_id,group_key,entity_type)`, `idx_pg_tenant`, FK→tenants |
| `ueba_baselines` (+columns) | `ewma_value DOUBLE`, `ewma_var DOUBLE` | — |

## Backward-compatibility considerations
- **Additive only.** No existing column/table/index is removed or renamed.
- **Guarded reads.** Code paths that use new columns (`Engine::loadRules`,
  detections list, JwtKeys, all Task 3/4 modules) catch errors / probe
  availability and fall back to pre-migration behavior, so the app runs
  **before** migrations are applied.
- **One intentional behavior change (Task 2):** rules with `status='shadow'`
  now record to `detection_simulations` instead of creating alerts (true
  simulation mode). Reversible by dropping `0002` or re-statusing rules to
  `production`.
- **Rollback recipes** are in the header comment of each migration file.

## Rollback (all tasks)
```sql
-- Task 4
DROP TABLE IF EXISTS ueba_entity_scores, ueba_peer_groups;
ALTER TABLE ueba_baselines DROP COLUMN ewma_value, DROP COLUMN ewma_var;
-- Task 3
DROP TABLE IF EXISTS actor_sightings, threat_actors, campaign_members,
                     campaigns, entity_relationships, attack_chains;
-- Task 2
DROP TABLE IF EXISTS detection_simulations, detection_tests, detection_versions;
ALTER TABLE detections DROP COLUMN depends_on, DROP COLUMN perf_score,
  DROP COLUMN avg_eval_us, DROP COLUMN eval_samples,
  DROP COLUMN last_tested_at, DROP COLUMN test_status;
-- Task 1
DROP TABLE IF EXISTS webauthn_credentials, login_history, jwt_keys,
                     refresh_tokens, auth_sessions;
ALTER TABLE users DROP COLUMN mfa_enforced, DROP COLUMN risk_baseline_cc;
```
