import argparse
import gzip
import json
from pathlib import Path


def load_events(logs_dir):
    logs_dir = Path(logs_dir)
    all_events = []
    for i in sorted(logs_dir.rglob("*.json.gz")):
        with gzip.open(i, "rt", encoding="utf-8") as ff:
            data = json.load(ff)
            records = data.get("Records", [])
            all_events.extend(records)
    return all_events


def extract_actor(event):
    identity = event.get("userIdentity", {})
    identity_type = identity.get("type", "")
    if identity_type == "Root":
        return "Root"
    elif identity_type == "IAMUser":
        IAMUser = identity.get("userName")
        if IAMUser:
            return IAMUser
    elif identity_type == "AssumedRole":
        session_context = identity.get("sessionContext", {})
        session_issuer = session_context.get("sessionIssuer", {})
        role_name = session_issuer.get("userName", "")
        if role_name:
            return role_name

    return identity.get("arn") or "Unknown"

SG_EVENTS = {"AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress", "RevokeSecurityGroupEgress", "CreateSecurityGroup", "DeleteSecurityGroup"}
IAM_EVENTS = {"CreatePolicy", "CreatePolicyVersion", "CreateRole", "AttachRolePolicy", "PutRolePolicy", "AddRoleToInstanceProfile"}
def analyze_events(events):
    findings = []
    for event in events:
        event_name = event.get("eventName", "")
        actor = extract_actor(event)
        error_code = event.get("errorCode", "")
        if actor == "Root":
            findings.append({"rule": "root_usage", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", ""), "severity": "CRITICAL"})
        if event_name in SG_EVENTS:
            findings.append({"rule": "security_group_change", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", ""), "severity": "HIGH"})
        if event_name in IAM_EVENTS:
            findings.append({"rule": "iam_change", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", ""), "severity": "HIGH"})
        if "AccessDenied" in error_code or "UnauthorizedOperation" in error_code:
            findings.append({"rule": "access_denied", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", ""), "errorCode": error_code, "severity": "MEDIUM"})
        
    return findings

def print_table(findings):
    print(f"{'SEVERITY':<10} {'RULE':<23} {'EVENT':<31} {'ACTOR':<24} {'REGION':<11} {'TIME'}")
    print("-" * 120)
    for i in findings:
        print(f"{i['severity']:<10} {i['rule']:<23} {i['eventName']:<31} {i['actor']:<24} {i['awsRegion']:<11} {i['eventTime']}")

def main():
    
    parser = argparse.ArgumentParser(
        description="parse thru the logs"
    )

    parser.add_argument("--logs-dir", default="sample_logs", help="logs")
    parser.add_argument("--json-out", default=None, help="jsons")
    parser.add_argument("--md-out", default=None, help="mds")
    args = parser.parse_args()
    events = load_events(args.logs_dir)
    findings = analyze_events(events)
    print(f"Events scanned: {len(events)}")
    print(f"Findings: {len(findings)}")
    
    print_table(findings)
    if args.json_out:
        write_json_report(findings, args.json_out)

    if args.md_out:
        write_md_report(findings, len(events), args.md_out)

def write_json_report(findings, output_path):
    output_path = Path(output_path)
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(findings, f, indent=2)

def write_md_report(findings, total_Event_Count, output_path):
    output_path = Path(output_path)

    with output_path.open("w", encoding="utf-8") as f:
        f.write("# CloudTrail Report\n")
        f.write(f"Events scanned: {total_Event_Count} | Findings: {len(findings)}\n\n")
        f.write("| Severity | Rule | Event | Actor | Region | Time |\n")
        f.write("| --- | --- | --- | --- | --- |\n")
        for i in findings:
            f.write(f"{i['severity']}  | {i['rule']} |  {i['eventName']} | {i['actor']} | {i['awsRegion']} | {i['eventTime']} |\n")
            

if __name__ == "__main__":
        main()

