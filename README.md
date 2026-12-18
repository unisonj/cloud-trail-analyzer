# CloudTrail Security Analyzer

A lightweight Python CLI tool that scans compressed AWS CloudTrail log archives (`*.json.gz`) for high-risk security events and exports findings to the terminal, JSON, or Markdown. Built using only the Python standard library (`argparse`, `gzip`, `json`, `pathlib`) with zero external dependencies.

## Detection Rules

| Rule | Severity | What It Detects |
| --- | --- | --- |
| `root_usage` | CRITICAL | Any API call made by the AWS account `Root` identity |
| `security_group_change` | HIGH | Security group modifications (`CreateSecurityGroup`, `DeleteSecurityGroup`, `AuthorizeSecurityGroupIngress`, `AuthorizeSecurityGroupEgress`, `RevokeSecurityGroupIngress`, `RevokeSecurityGroupEgress`) |
| `iam_change` | HIGH | Privilege and identity changes (`CreatePolicy`, `CreatePolicyVersion`, `CreateRole`, `AttachRolePolicy`, `PutRolePolicy`, `AddRoleToInstanceProfile`) |
| `access_denied` | MEDIUM | Failed API calls returning `AccessDenied` or `UnauthorizedOperation` in `errorCode` |

## Usage

Run against the included sanitized demo logs:

```bash
python3 analyzer.py --logs-dir demo_logs
```

Export findings to JSON and Markdown reports:

```bash
python3 analyzer.py --logs-dir demo_logs --json-out report.json --md-out report.md
```

View all CLI options:

```bash
python3 analyzer.py --help
```

## Sample Output

```text
Events scanned: 5
Findings: 4
SEVERITY   RULE                    EVENT                           ACTOR                    REGION      TIME
------------------------------------------------------------------------------------------------------------------------
CRITICAL   root_usage              ConsoleLogin                    Root                     us-east-1   2026-12-10T09:00:00Z
HIGH       security_group_change   AuthorizeSecurityGroupIngress   DemoAdminRole            us-east-1   2026-12-10T09:05:12Z
HIGH       iam_change              AttachRolePolicy                demo-dev                 us-east-1   2026-12-10T09:10:45Z
MEDIUM     access_denied           ListBuckets                     demo-intern              us-east-2   2026-12-10T09:15:30Z
```

## Design Decisions

* **In-memory `gzip` streaming:** Reads `.json.gz` archives directly via `gzip.open(..., "rt")` instead of extracting files to disk, avoiding temporary file sprawl and leftover log cleanup.
* **Defensive `.get()` parsing:** Uses `.get()` fallbacks for optional CloudTrail keys (such as `errorCode` and nested `userIdentity` fields) so inconsistent event schemas do not crash the pipeline with a `KeyError`.
* **Sanitized demo fixtures vs. real logs:** Real AWS logs (`sample_logs/`) and generated reports (`report.json`, `report.md`) are gitignored to prevent leaking account IDs or resource names, while `demo_logs/` provides safe synthetic events covering all four detection rules.≈
