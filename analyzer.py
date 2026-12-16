from pathlib import Path
import gzip
import json
import argparse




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
            findings.append({"rule": "root_usage", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", "") })
        if event_name in SG_EVENTS:
            findings.append({"rule": "security_group_change", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", "")})
        if event_name in IAM_EVENTS:
            findings.append({"rule": "iam_change", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", "")})
        if "AccessDenied" in error_code or "UnauthorizedOperation" in error_code:
            findings.append({"rule": "access_denied", "eventName": event_name, "actor": actor, "eventTime": event.get("eventTime", ""), "awsRegion": event.get("awsRegion", ""), "errorCode": error_code})
        
    return findings

def main():
    
    parser = argparse.ArgumentParser(
        description="parse thru the logs"
    )

    parser.add_argument("--logs-dir", default="sample_logs", help="logs")
    args = parser.parse_args()
    events = load_events(args.logs_dir)
    findings = analyze_events(events)
    print(len(events))
    print(len(findings))
    for i in findings:
        print(i)
if __name__ == "__main__":
        main()
