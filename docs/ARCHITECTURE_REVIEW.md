# Architecture review: the cloud design

Date: 2027-01-01. This reviews the design in [deploy/cloud](../deploy/cloud), **before its first run**. Nothing here was observed in a cloud. Part 4B must confirm or correct it.

**Verdict:** good for a demo with made-up data. Not ready for real partners, mainly because the database is one small machine without backups.

```
partner -> Cloud Run: gateway (0 to 2) -- mutual TLS --> VM: sample backend
admin   -> Cloud Run: console (0 to 1) ---- TLS -------> VM: Postgres
           Cloud Run: worker (1) --------- TLS -------> VM: Postgres
           gateway ------------------- TLS -----------> VM: Postgres
           gateway ------------------- password ------> VM: Redis
           worker -> partners' webhook addresses
```

| Area | What is good | What is weak | For real use |
|---|---|---|---|
| **Security** | The VM has no public address. Each program has its own account, secret, and database role. No key files. The laptop and GitHub use one limited account | That account can read the database passwords and run code as every program, so whoever controls `main` controls the demo. Redis traffic has a password, but no TLS of its own | A second person approves each deploy. TLS to Redis |
| **Reliability** | Postgres or Redis can be away briefly: routes stay loaded, and each route says what happens without limits. Events wait in Postgres and are retried | One VM in one zone holds Postgres, Redis, and the backend. Its disk is deleted with it, and there are no backups. API keys stop working about 10 seconds after Postgres does | Managed Postgres with a standby and tested restores. Managed Redis |
| **Performance** | On a laptop, all checks add 0.634 ms at p95 ([result](results/2026-12-31-access-2508842/README.md)) | No cloud number exists. The first request after a quiet time waits for a start. 1 GB of memory is tight for the VM | Keep one gateway running. Measure from outside |
| **Cost** | Planned to stay within free amounts for short demos ([PLAN.md](../PLAN.md), "Cost") | The worker runs all the time, so its free hours last about 106 hours a month. A budget alert stops nothing | Managed databases cost money even while idle. Price them first |

## The same design on AWS

Services with the same job, not identical ones. The pairs for Cloud Run and Secret Manager follow [Google's comparison](https://docs.cloud.google.com/docs/get-started/aws-azure-gcp-service-comparison).

| Here | On AWS | What changes |
|---|---|---|
| Cloud Run services | ECS Express Mode on Fargate | It adds a load balancer, which costs money while idle. App Runner was closer, but [takes no new customers](https://docs.aws.amazon.com/apprunner/latest/dg/apprunner-availability-change.html) |
| Cloud Run worker pool and jobs | ECS on Fargate: a service without a load balancer, and single tasks | Little |
| A host for each tenant from revision tags | Load balancer rules for each host | Needs our own domain and certificates |
| `e2-micro` VM | EC2. For real use: RDS for Postgres and ElastiCache | Little for the VM |
| Direct VPC egress | Tasks run inside the VPC | Webhooks then need a NAT gateway or public addresses, and both cost money |
| Firewall rules | Security groups | Rules can name a group, not only addresses |
| Secret Manager | Secrets Manager or Parameter Store | Little |
| GitHub trust (workload identity federation) | An IAM OIDC provider and a role | The same idea: no stored key |
| Service accounts | IAM roles for tasks | Little |
| Artifact Registry, Cloud Storage | ECR, S3 | Little |
| Cloud Logging, budget alerts | CloudWatch Logs, AWS Budgets | Little |

## What 4B must answer

1. Do the tenant addresses work? If not, each tenant needs another kind of host.
2. Are the deploy account's rights enough, and is any of them unnecessary?
3. Does 1 GB of memory hold Postgres, Redis, and the backend?
4. How long does the first request take after a quiet time?
5. What did one demo really cost?

`make cloud-smoke` answers the first. The others need a look at Terraform's output, the VM, and the billing page.
