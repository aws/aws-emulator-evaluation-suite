"""list-appliances-pages-one-at-a-time-with-issued-token."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-appliances-pages-one-at-a-time-with-issued-token"
GROUP = "appliance-listing"
SERVICES = ["backup-external"]

_SEGMENT = "10.128.16.0/28"
_ARN_SHAPE = r"^arn:aws[a-z0-9-]{0,30}:backup-external:[a-z0-9-]{1,30}:[0-9]{12}:appliance:[a-zA-Z0-9-]{36}$"
# Refusals CreateAppliance gives while IAM is still propagating a just-created role and policy.
_ROLE_NOT_READY = {
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds.",
}


def _swallow_missing(fn, *codes: str):
    def wrapped() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return wrapped


def _net() -> dict:
    seg = ipaddress.ip_network(_SEGMENT)
    gw = seg.network_address + 1
    return {
        "SubnetGateway": str(gw),
        "SubnetMask": str(seg.netmask),
        "DnsServers": [str(gw + 1)],
        "NtpServers": [str(gw + 2)],
    }


def _retire(bx, arn: str, ctx) -> None:
    """Delete one appliance and wait for it to read DELETED or vanish."""
    try:
        bx.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    left = ctx.time_left()
    end = time.monotonic() + (min(left, 150.0) if left is not None else 150.0)
    while time.monotonic() < end:
        try:
            if bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"] == "DELETED":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("an appliance was still deleting when cleanup gave up")


def _make(bx, name: str, role_arn: str) -> str:
    for attempt in range(8):
        try:
            return bx.create_appliance(
                ApplianceName=name, EnvironmentType="VMWARE", ApplianceIamRoleArn=role_arn,
                NodeFaultTolerance=2, NetworkConfiguration=_net(),
                ClientToken=str(uuid.uuid4()), Tags={"sim2real": CHECK},
            )["ApplianceArn"]
        except ClientError as exc:
            if exc.response["Error"].get("Message") not in _ROLE_NOT_READY:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("CreateAppliance never accepted the new role")


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAppliances with a page size of one returns one appliance and a token that, sent back,
    yields a different appliance; a token over 5000 characters is refused by its length bound.
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    part = iam.meta.partition
    role = ctx.unique_name("sim2real-behav-bxg-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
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
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role,
        PolicyName="platform",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["backup-external:AppliancePlatform", "cloudwatch:PutMetricData"],
                "Resource": "*",
            }],
        }),
    )
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="platform"), "NoSuchEntity"
    ))

    mine = {}
    for _ in range(2):
        name = ctx.unique_name("sim2real-behav-bxg-")
        arn = _make(bx, name, role_arn)
        ctx.on_cleanup(lambda a=arn: _retire(bx, a, ctx))
        assert re.match(_ARN_SHAPE, arn), f"CreateAppliance returned an ARN of {len(arn)} characters"
        mine[arn] = name

    first = bx.list_appliances(MaxResults=1)
    assert len(first["Appliances"]) == 1, f"a page size of 1 returned {len(first['Appliances'])} items"
    token = first.get("NextToken")
    assert token, "a one-item page of an account holding two appliances carried no NextToken"
    second = bx.list_appliances(MaxResults=1, NextToken=token)
    assert len(second["Appliances"]) == 1, f"the next page held {len(second['Appliances'])} items"
    assert second["Appliances"][0]["ApplianceArn"] != first["Appliances"][0]["ApplianceArn"], (
        "the issued token returned the same appliance again"
    )

    try:
        bx.list_appliances(NextToken="T" * 5001)
    except ClientError as exc:
        refusal = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
    else:
        raise AssertionError("a 5001-character token was accepted")
    assert refusal == (
        "ValidationException",
        "1 validation error detected: Value at 'nextToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 5000",
    ), f"a 5001-character token was refused with {refusal!r}"

    seen = {}
    for page in bx.get_paginator("list_appliances").paginate():
        for item in page["Appliances"]:
            seen[item["ApplianceArn"]] = item
    for arn, name in mine.items():
        assert arn in seen, "an appliance this run created is missing from the full listing"
        assert seen[arn]["ApplianceName"] == name, f"listed name is {seen[arn]['ApplianceName']!r}"
        assert seen[arn]["ApplianceManagementStatus"] == "PENDING", (
            f"a new appliance lists as {seen[arn]['ApplianceManagementStatus']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
