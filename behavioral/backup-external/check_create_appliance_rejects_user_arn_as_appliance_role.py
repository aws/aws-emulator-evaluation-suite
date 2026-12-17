"""create-appliance-rejects-user-arn-as-appliance-role."""
from __future__ import annotations

import ipaddress
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-appliance-rejects-user-arn-as-appliance-role"
GROUP = "appliance-validation"
SERVICES = ["backup-external"]

_LAN = "172.20.8.0/24"
# The refusal quotes the role-ARN pattern without its anchors.
_ROLE_PATTERN = "arn:aws[a-z0-9-]{0,30}:iam::[0-9]{12}:role/[a-zA-Z0-9+=,.@_/-]+"
# Answers CreateAppliance gives until IAM has propagated a freshly created role and its policy.
_NOT_YET = {
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds.",
}


def _gone_ok(undo, *codes: str):
    """Run ``undo`` at cleanup; only the listed not-found codes are swallowed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _site_network() -> dict:
    lan = ipaddress.ip_network(_LAN)
    hosts = list(lan.hosts())
    return {
        "SubnetGateway": str(hosts[0]),
        "SubnetMask": str(lan.netmask),
        "DnsServers": [str(hosts[9]), str(hosts[10])],
        "NtpServers": [str(hosts[19])],
    }


def _remove_appliance(bx, arn: str, ctx) -> None:
    """DeleteAppliance, then wait until GetAppliance reports DELETED or not found."""
    try:
        bx.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    left = ctx.time_left()
    stop = time.monotonic() + (min(left, 180.0) if left is not None else 180.0)
    while time.monotonic() < stop:
        try:
            state = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        time.sleep(2)
    raise AssertionError("the appliance did not finish deleting")


def _appliance_names(bx) -> set:
    out = set()
    for page in bx.get_paginator("list_appliances").paginate():
        out.update(item["ApplianceName"] for item in page["Appliances"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAppliance refuses an IAM user ARN where the appliance role ARN belongs, by its
    role-ARN pattern, and accepts the same request naming a real role in its place.
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    part = iam.meta.partition
    role_name = ctx.unique_name("sim2real-behav-bxp-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:{part}:backup-external:*:{ctx.account}:appliance:*"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="platform-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["backup-external:AppliancePlatform", "cloudwatch:PutMetricData"],
                "Resource": "*",
            }],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="platform-access"),
        "NoSuchEntity",
    ))

    user_arn = f"arn:{part}:iam::{ctx.account}:user/{role_name}"
    bad_name = ctx.unique_name("sim2real-behav-bxp-user-")
    try:
        accepted = bx.create_appliance(
            ApplianceName=bad_name, EnvironmentType="EC2", ApplianceIamRoleArn=user_arn,
            NodeFaultTolerance=1, NetworkConfiguration=_site_network(),
            ClientToken=str(uuid.uuid4()), Tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        refusal = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda a=accepted["ApplianceArn"]: _remove_appliance(bx, a, ctx))
        raise AssertionError("an IAM user ARN was accepted as the appliance role")
    assert refusal == (
        "ValidationException",
        "1 validation error detected: Value at 'applianceIamRoleArn' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {_ROLE_PATTERN}",
    ), f"the user ARN was refused with {refusal!r}"

    good_name = ctx.unique_name("sim2real-behav-bxp-")
    made = None
    for attempt in range(8):
        try:
            made = bx.create_appliance(
                ApplianceName=good_name, EnvironmentType="EC2", ApplianceIamRoleArn=role_arn,
                NodeFaultTolerance=1, NetworkConfiguration=_site_network(),
                ClientToken=str(uuid.uuid4()), Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") not in _NOT_YET:
                raise
            time.sleep(min(2 ** attempt, 16))
    assert made is not None, "the role never became usable for CreateAppliance"
    arn = made["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _remove_appliance(bx, a, ctx))
    expected_prefix = f"arn:{part}:backup-external:{ctx.region}:{ctx.account}:appliance:"
    assert arn.startswith(expected_prefix) and len(arn) == len(expected_prefix) + 36, (
        f"appliance ARN shape is off: {len(arn)} characters"
    )

    read = bx.get_appliance(ApplianceArn=arn)
    assert read["ApplianceIamRoleArn"] == role_arn, "GetAppliance holds a different role ARN"
    assert read["EnvironmentType"] == "EC2", f"environment read back as {read['EnvironmentType']!r}"
    names = _appliance_names(bx)
    assert bad_name not in names, "the refused request left an appliance behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
