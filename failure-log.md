# Failure Log

## 1. Security group auto-remediation missed edited rules

**Date:** 2026-12-21  
**Area:** EventBridge (`detect-sg-ingress`) and Lambda (`remediate-open-sg`)

### What happened
While testing on `test-remediation-sg`, adding a new inbound SSH rule (TCP 22 from `0.0.0.0/0`) triggered EventBridge and Lambda removed it right away. When I edited an existing rule to allow all traffic (`-1` from `0.0.0.0/0`) instead of adding a new one, nothing triggered and the rule stayed open.

### Why it happened
There were two issues:
1. `detect-sg-ingress` only matched `AuthorizeSecurityGroupIngress`. When I checked CloudTrail, editing an existing rule logged `ModifySecurityGroupRules` instead, so EventBridge never fired.
2. My original Lambda pulled the rule details straight from CloudTrail's `requestParameters`, which uses lowercase keys and nested `items` lists. `ModifySecurityGroupRules` puts the security group ID under `ModifySecurityGroupRulesRequest.GroupId` and uses a different layout, so the same parser couldn't handle both events.

### What I changed
1. Added `ModifySecurityGroupRules` to the `detect-sg-ingress` EventBridge pattern next to `AuthorizeSecurityGroupIngress`.
2. Updated `remediate-open-sg` to grab `groupId` from either event format, then call `ec2.describe_security_groups` to read the current rules directly from AWS instead of relying on the CloudTrail payload.
3. Updated the loop to read boto3's PascalCase `IpPermissions` list and keep revoking only `0.0.0.0/0` rules that open all traffic (`-1`), SSH (`22`), or RDP (`3389`).

### How I tested it
I added and edited open rules on `test-remediation-sg` again. CloudWatch Logs showed Lambda revoking both the all-traffic (`-1`, `0.0.0.0/0`) rule and the SSH (`TCP 22`, `0.0.0.0/0`) rule automatically. In the EC2 console, the `HTTPS` (`TCP 443`, `0.0.0.0/0`) rule was still there and untouched.

### What I learned
One CloudTrail event doesn't always cover every way a resource can be changed in the console. Using the event just to get the security group ID and then checking the live state with `describe_security_groups` is simpler and doesn't break when AWS uses different event formats.
