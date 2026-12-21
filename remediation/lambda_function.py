import boto3
from botocore.exceptions import ClientError

ec2 = boto3.client("ec2")
DRYRUN = False


def lambda_handler(event, context):
    requestParameters = event.get("detail", {}).get("requestParameters", {})
    groupId = requestParameters.get("groupId") or requestParameters.get(
        "ModifySecurityGroupRulesRequest", {}
    ).get("GroupId", "")

    if not groupId:
        return {"groupId": groupId, "Dryrun": DRYRUN, "flagged": [], "revoked": []}

    try:
        response = ec2.describe_security_groups(GroupIds=[groupId])
    except ClientError as e:
        print(f"[ERROR] {groupId} {e}")
        return {"groupId": groupId, "Dryrun": DRYRUN, "flagged": [], "revoked": []}

    groups = response.get("SecurityGroups", [])
    if not groups:
        return {"groupId": groupId, "Dryrun": DRYRUN, "flagged": [], "revoked": []}

    ipPermissions = groups[0].get("IpPermissions", [])
    flagged = []
    revoked = []

    for rule in ipPermissions:
        ips = rule.get("IpRanges", [])
        ipProtocol = rule.get("IpProtocol", "")
        fromPort = rule.get("FromPort")
        toPort = rule.get("ToPort")
        isAllTraffic = ipProtocol == "-1"

        for ip_range in ips:
            cidr = ip_range.get("CidrIp", "")
            if cidr != "0.0.0.0/0":
                continue

            noNone = fromPort is not None and toPort is not None
            exposesAdminPort = noNone and (
                (fromPort <= 22 and toPort >= 22)
                or (fromPort <= 3389 and toPort >= 3389)
            )

            if isAllTraffic or exposesAdminPort:
                flagged.append(
                    {
                        "ipProtocol": ipProtocol,
                        "fromPort": fromPort,
                        "toPort": toPort,
                        "ipCidr": cidr,
                    }
                )
                if DRYRUN:
                    print(f"Would revoke {rule}")
                else:
                    botoPermissions = {
                        "IpProtocol": ipProtocol,
                        "IpRanges": [{"CidrIp": cidr}],
                    }
                    if noNone and not isAllTraffic:
                        botoPermissions["FromPort"] = fromPort
                        botoPermissions["ToPort"] = toPort
                    try:
                        ec2.revoke_security_group_ingress(
                            GroupId=groupId, IpPermissions=[botoPermissions]
                        )
                        revoked.append(
                            {
                                "ipProtocol": ipProtocol,
                                "fromPort": fromPort,
                                "toPort": toPort,
                                "ipCidr": cidr,
                            }
                        )
                        print(f"[REVOKED] {groupId} {botoPermissions}")
                    except ClientError as e:
                        print(f"[ERROR] {groupId} {e}")

    print(groupId)
    return {"groupId": groupId, "Dryrun": DRYRUN, "flagged": flagged, "revoked": revoked}
