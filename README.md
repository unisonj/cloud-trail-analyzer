# AWS Security Lab & CloudTrail Analyzer

A zero-dependency Python CLI for flagging risky AWS CloudTrail events, paired with the `us-east-2` AWS lab setup that generated the logs.

## CloudTrail Analyzer

`analyzer.py` streams compressed CloudTrail archives (`*.json.gz`) in memory using only the Python standard library (`argparse`, `gzip`, `json`, `pathlib`) and outputs findings to the terminal, JSON, or Markdown.

### Rules

| Rule | Severity | Triggers On |
| --- | --- | --- |
| `root_usage` | CRITICAL | Any API call made by the AWS account `Root` identity |
| `security_group_change` | HIGH | `CreateSecurityGroup`, `DeleteSecurityGroup`, `AuthorizeSecurityGroupIngress`, `AuthorizeSecurityGroupEgress`, `RevokeSecurityGroupIngress`, `RevokeSecurityGroupEgress` |
| `iam_change` | HIGH | `CreatePolicy`, `CreatePolicyVersion`, `CreateRole`, `AttachRolePolicy`, `PutRolePolicy`, `AddRoleToInstanceProfile` |
| `access_denied` | MEDIUM | Failed calls with `AccessDenied` or `UnauthorizedOperation` in `errorCode` |

### Usage

Run on the included sanitized logs:

```bash
python3 analyzer.py --logs-dir demo_logs
```

Export to JSON and Markdown:

```bash
python3 analyzer.py --logs-dir demo_logs --json-out report.json --md-out report.md
```

Check available flags:

```bash
python3 analyzer.py --help
```

### Example Output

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

### Notes

- Reads `.json.gz` files directly via `gzip.open(..., "rt")` instead of extracting archives to disk.
- Uses `.get()` lookups on optional CloudTrail fields (`errorCode`, nested `userIdentity` keys) so missing fields do not raise a `KeyError`.
- Real AWS logs (`sample_logs/`) and generated reports (`report.json`, `report.md`) are gitignored; `demo_logs/demo_events.json.gz` contains synthetic events covering all four rules.

---

## AWS Lab Setup (`us-east-2`)

- **VPC (`myvpc`, `10.0.0.0/16`):** Split into `public-subnet` (`10.0.1.0/24` via `lab-igw`) and an isolated `private-subnet` (`10.0.2.0/24`) with no internet route.
- **EC2 (`myUbuntuServer`, Ubuntu `t3.micro`):** IMDSv2 required, security group TCP `22` and `80` locked to a single `/32` IP, `nginx` behind `ufw` (default deny incoming), password SSH disabled, and a non-root sudo user (`unison`).
- **IAM (`ec2-s3-unison-buck`):** Attached `s3-readonly-policy` scoped to `s3:ListBucket` on `unisons-lab-bucket` and `s3:GetObject` on `unisons-lab-bucket/*` with no static keys on disk. Tested with AWS CLI v2 (`ListBucket` and `GetObject` succeeded; `PutObject` and `ListAllMyBuckets` returned `AccessDenied`).
- **Logging:** Multi-region CloudTrail (`management-events`) writing to a private, versioned, SSE-S3 bucket with log file validation, plus VPC Flow Logs sent to CloudWatch (`mycloudwatchflowlog`).

### Screenshots

**VPC layout (public vs. isolated private subnet)**

<img src="docs/screenshots/01-vpc-resource-map.png" alt="VPC Resource Map" width="1120">

<br>

<br>

**EC2 IAM role and `/32` security group rules**

<img src="docs/screenshots/02-ec2-security-group.png" alt="EC2 Security Group Rules" width="1200">

<br>

<br>

**UFW rules, listening ports (`ss -tulpn`), and key-only SSH check**

<img src="docs/screenshots/03-ufw-ssh-hardening.png" alt="UFW and SSH Hardening" width="1050">

<br>

<br>

**Multi-region CloudTrail trail**

<img src="docs/screenshots/04-cloudtrail-multi-region.png" alt="CloudTrail Multi-Region Trail" width="1000">

<br>

<br>

**VPC Flow Logs baseline (external scan `REJECT OK` and HTTPS `ACCEPT OK`)**

<img src="docs/screenshots/05-vpc-flow-logs-baseline.png" alt="VPC Flow Logs Baseline" width="1000">

<br>

<br>

**CloudWatch Live Tail during a port 80 security group block test (`REJECT OK`)**

<img src="docs/screenshots/06-flow-logs-sg-breakfix.png" alt="Flow Logs Live Tail Break-Fix" width="1000">

<br>

<br>

---

## Security Group Auto-Remediation (`us-east-2`)

EventBridge and Lambda automatically catch and revoke open inbound security group rules within seconds of creation or modification.

- **Detection:** EventBridge rule `detect-sg-ingress` watches CloudTrail API calls (`AuthorizeSecurityGroupIngress` and `ModifySecurityGroupRules`) via [remediation/eventbridge-pattern.json](remediation/eventbridge-pattern.json).
- **Remediation:** The rule triggers Lambda function `remediate-open-sg` ([remediation/lambda_function.py](remediation/lambda_function.py)), which runs under the least-privilege `lambda-sg-remediation-role` ([remediation/iam-policy.json](remediation/iam-policy.json)) with `ec2:DescribeSecurityGroups` and `ec2:RevokeSecurityGroupIngress`.
- **Rule filtering:** The function pulls the security group ID from the event, inspects its live inbound rules, and revokes any `0.0.0.0/0` rule that exposes all traffic (`-1`), SSH (`22`), or RDP (`3389`), while leaving safe rules like HTTPS (`443`) intact.
- **Troubleshooting:** See [failure-log.md](failure-log.md) for why `ModifySecurityGroupRules` initially bypassed the rule and how switching to live `describe_security_groups` lookups fixed it.

### Screenshots

**EventBridge rule (`detect-sg-ingress`) matching both ingress and modify calls**

<img src="docs/screenshots/07-eventbridge-detect-sg-ingress.png" alt="EventBridge detect-sg-ingress Rule" width="1000">

<br>

<br>

**Lambda function (`remediate-open-sg`) overview and EventBridge trigger**

<img src="docs/screenshots/08-lambda-remediate-open-sg-overview.png" alt="Lambda remediate-open-sg Overview" width="1000">

<br>

<br>

**Least-privilege IAM role (`lambda-sg-remediation-role`)**

<img src="docs/screenshots/09-lambda-least-privilege-iam-role.png" alt="Lambda Least-Privilege IAM Role" width="1000">

<br>

<br>

**CloudWatch Logs showing automatic revocation of `-1` and TCP `22` rules**

<img src="docs/screenshots/10-cloudwatch-auto-remediation-logs.png" alt="CloudWatch Auto-Remediation Logs" width="1000">

<br>

<br>

**EC2 security group after remediation with HTTPS (`443`) still intact**

<img src="docs/screenshots/11-sg-post-remediation-https-intact.png" alt="Security Group Post-Remediation with HTTPS Intact" width="1000">

<br>

<br>

---

## Planned

- Terraform config (`main.tf`) with Checkov scans to rebuild and tear down the AWS setup in one command.