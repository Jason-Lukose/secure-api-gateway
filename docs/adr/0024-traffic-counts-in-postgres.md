# 24. Traffic counts for the charts

Date: 2026-12-30. Status: accepted.

## Context
The console shows traffic, errors, latency, and limited requests (S-30) at no cost, on the laptop and in the cloud.

## Options
1. Read them from logs or Cloud Monitoring. Works only in the cloud.
2. Run Prometheus. Another service, with its own storage.
3. Count in each gateway and add the counts to Postgres.

## Decision
Option 3: one row for each route and minute, saved every 10 seconds and kept for 30 days. Latency is counted in fixed buckets, because percentiles of several instances cannot be added up, but buckets can.

## Downsides accepted
- P50 and P95 are estimates.
- A crash loses up to 10 seconds of counts. If a save times out, those counts can be lost or added twice.
- This is for charts, not for billing.
