"""create-appliance-client-token-reused-with-other-parameters-rejected."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-appliance-client-token-reused-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["backup-external"]

# A private block the appliance is told it sits in; every address below is derived from it.
_BLOCK = "10.72.16.0/24"


def _network_config() -> dict:
    """Gateway, mask, DNS and NTP servers taken from the private block, plus a domain."""
    block = ipaddress.ip_network(_BLOCK)
    hosts = list(block.hosts())
    return {
        "SubnetGateway": str(hosts[0]),
        "SubnetMask": str(block.netmask),
        "DnsServers": [str(hosts[1]), str(hosts[2])],
        "NtpServers": [str(hosts[3])],
        "DomainName": "backup.example.com",
        "SearchDomains": ["backup.example.com", "example.com"],
    }


def _appliance_role(ctx, iam) -> str:
    """A role the service may assume for this account's appliances, holding the platform action."""
    name = ctx.unique_name("bx-appliance-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:*:backup-external:*:{ctx.account}:appliance:*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for {name!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="appliance-platform",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "backup-external:AppliancePlatform",
                           "Resource": "*"}],
        }),
    )
    return arn


def _drop_role(iam, name: str) -> None:
    for fn in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="appliance-platform"),
               lambda: iam.delete_role(RoleName=name)):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _retire_appliance(bx, arn: str) -> None:
    """Delete the appliance and wait until it reports DELETED; not-found means gone."""
    try:
        bx.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 60
    while True:
        try:
            state = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"appliance still {state!r} 60 s after DeleteAppliance")
        time.sleep(2)


def _create_appliance(ctx, bx, **request) -> dict:
    """CreateAppliance, retrying only while the new role is still propagating to the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            created = bx.create_appliance(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "ValidationException" and "retry in a few seconds" in err.get(
                "Message", "")
            if not settling or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 10.0)
            continue
        ctx.on_cleanup(lambda a=created["ApplianceArn"]: _retire_appliance(bx, a))
        return created
    raise AssertionError("CreateAppliance never ran")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _live_named(bx, name: str) -> list:
    """ARNs of the appliances named ``name`` that are not DELETED, across every page."""
    return [
        item["ApplianceArn"]
        for page in bx.get_paginator("list_appliances").paginate()
        for item in page["Appliances"]
        if item["ApplianceName"] == name and item["ApplianceManagementStatus"] != "DELETED"
    ]


def _until_listed(bx, name: str, arn: str) -> list:
    deadline = time.monotonic() + 60
    while True:
        live = _live_named(bx, name)
        if arn in live:
            return live
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAppliances never showed the appliance named {name!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAppliance replayed with its client token returns the same appliance and makes no
    second one; the token reused with other parameters is refused and creates nothing.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-deploy.html
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    role_arn = _appliance_role(ctx, iam)
    name = ctx.unique_name("bx-token-")
    other = f"{name}-renamed"
    token = str(uuid.uuid4())
    request = {
        "ApplianceName": name,
        "EnvironmentType": "EC2",
        "ApplianceIamRoleArn": role_arn,
        "NodeFaultTolerance": 1,
        "NetworkConfiguration": _network_config(),
        "ClientToken": token,
        "Tags": {"purpose": CHECK},
    }

    first = _create_appliance(ctx, bx, **request)
    arn = first["ApplianceArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:backup-external:{ctx.region}:{ctx.account}:appliance:[0-9a-f-]{{36}}", arn
    ), "CreateAppliance returned an ApplianceArn that is not an appliance ARN of this account"

    replay = _create_appliance(ctx, bx, **request)
    assert replay["ApplianceArn"] == arn, "the replayed CreateAppliance named a different appliance"
    assert replay["CreatedAt"] == first["CreatedAt"], (
        f"the replay reports CreatedAt {replay['CreatedAt']!r}, the first call {first['CreatedAt']!r}"
    )
    live = _until_listed(bx, name, arn)
    assert live == [arn], f"{len(live)} live appliances carry the name after the replay, expected 1"

    got = _refusal(lambda: bx.create_appliance(**dict(request, ApplianceName=other)))
    assert got == ("ValidationException",
                   "The clientToken was already used with different request parameters."), (
        f"reusing the client token with another name gave {got!r}"
    )
    assert bx.get_appliance(ApplianceArn=arn)["ApplianceName"] == name, (
        "the refused request renamed the appliance that owns the client token"
    )

    fresh = _create_appliance(ctx, bx, **dict(request, ApplianceName=other,
                                              ClientToken=str(uuid.uuid4())))
    assert fresh["ApplianceArn"] != arn, "a new client token returned the first appliance"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:backup-external:{ctx.region}:{ctx.account}:appliance:[0-9a-f-]{{36}}",
        fresh["ApplianceArn"],
    ), "CreateAppliance with a fresh token returned an ApplianceArn of unexpected shape"
    # Once the fresh appliance lists, an appliance the refused request made would list beside it.
    named = _until_listed(bx, other, fresh["ApplianceArn"])
    assert named == [fresh["ApplianceArn"]], (
        f"{len(named)} live appliances carry the second name, expected only the fresh-token one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
