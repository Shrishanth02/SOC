# Enterprise Integrations (Task 15)

A unified ingestion framework that normalizes enterprise security sources into
the platform's ECS-lite event schema, so detection, correlation, UEBA, and
hunting all work uniformly regardless of vendor.

## Supported vendors

| Domain | Vendors |
|--------|---------|
| Cloud | `aws_cloudtrail`, `azure_signin`, `gcp_audit`, `m365`, `k8s_audit` |
| EDR | `defender`, `crowdstrike` |
| Identity | `okta`, `duo` |
| Network / firewall | `palo_alto`, `fortinet`, `checkpoint`, `cisco_asa` |

`GET /api/v1/integrations/catalog` returns the live list.

## How it works

`Modules\Integrations\Normalizer::normalize(vendor, record)` maps a single
vendor record to an ECS-lite event (`occurred_at`, `category`, `action`,
`outcome`, `severity`, `src_ip`, `dst_ip`, `user_name`, `host_name`,
`mitre_technique`, …) and preserves the original under `raw`. Parsers are pure
and unit-tested. Unknown vendors return `null` (skipped).

Ingestion endpoint (API-key auth, same as `/events`):
```
POST /api/v1/integrations/ingest
{ "vendor": "okta", "records": [ { …vendor record… }, … ] }
```
Each record is normalized → inserted into `events` → run through the detection
engine → mirrored to the data lake (if enabled). Per-tenant event quotas and
usage metering (Task 14) apply. Up to 1000 records/request.

## Live API polling

The normalization framework is the reusable core. Pulling logs *from* each
vendor's API (OAuth client credentials, pagination, checkpoints) is
connection-specific and configured per deployment — point your existing log
shipper / SIEM forwarder / serverless function at `integrations/ingest`, or add
a poller that calls the vendor API and forwards normalized batches. The event
`source` is tagged `integration:<vendor>` for filtering.

## Example
```bash
curl -X POST https://soc/api/v1/integrations/ingest \
  -H "X-API-Key: <prefix.secret>" -H 'Content-Type: application/json' \
  -d '{"vendor":"aws_cloudtrail","records":[
        {"eventTime":"2026-06-11T10:00:00Z","eventName":"ConsoleLogin",
         "sourceIPAddress":"1.2.3.4","userIdentity":{"userName":"alice"},
         "errorCode":"AccessDenied"}]}'
```

## Tests
`php tests/run.php Task15Integrations` — vendor catalog + AWS/Azure/Okta/
CrowdStrike/Palo Alto/Fortinet normalization (categories, outcomes, severity).
