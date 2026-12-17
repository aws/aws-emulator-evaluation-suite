"""list-appliances-item-agrees-with-get-appliance."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-appliances-item-agrees-with-get-appliance"
GROUP = "appliances"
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


_LISTED = ("ApplianceArn", "ApplianceManagementStatus", "ApplianceName", "ApplianceOperationMode",
           "CreatedAt", "DeletedAt", "EnvironmentType", "HealthStatus", "Notifications", "PatchedAt")


def _listed_item(bx, arn: str, status: str) -> dict:
    """The ListAppliances item for ``arn`` once it reports ``status``, walking every page."""
    deadline = time.monotonic() + 60
    while True:
        seen = None
        for page in bx.get_paginator("list_appliances").paginate():
            for item in page["Appliances"]:
                if item["ApplianceArn"] == arn:
                    seen = item
        if seen is not None and seen["ApplianceManagementStatus"] == status:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListAppliances did not show the appliance as {status!r} within 60 s; "
                                 f"last item: {seen!r}")
        time.sleep(2)


def _agree(item: dict, got: dict, phase: str, sent: dict) -> None:
    """Both reads carry ``sent`` with its values, and agree on every other member they share."""
    for member, want in sent.items():
        for where, read in (("the list item", item), ("GetAppliance", got)):
            assert read.get(member) == want, (
                f"{phase}: {member} in {where} is {read.get(member)!r}, expected {want!r}"
            )
    for member in _LISTED:
        assert (member in item) == (member in got), (
            f"{phase}: {member} is {'present' if member in item else 'absent'} in the list item but "
            f"{'present' if member in got else 'absent'} in GetAppliance"
        )
        if member == "ApplianceArn":
            assert item[member] == got[member], f"{phase}: list item and GetAppliance name different ARNs"
        elif member in item:
            assert item[member] == got[member], (
                f"{phase}: {member} is {item[member]!r} in the list item, {got[member]!r} in GetAppliance"
            )


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListAppliances item and GetAppliance carry the name, environment and creation time the
    create set and agree on every member they share, while PENDING and after deletion.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-delete.html
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    role_arn = _appliance_role(ctx, iam)
    name = ctx.unique_name("bx-list-")
    created = _create_appliance(
        ctx, bx,
        ApplianceName=name,
        EnvironmentType="EC2",
        ApplianceIamRoleArn=role_arn,
        NodeFaultTolerance=1,
        NetworkConfiguration=_network_config(),
        ClientToken=str(uuid.uuid4()),
        Tags={"purpose": CHECK},
    )
    arn = created["ApplianceArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:backup-external:{ctx.region}:{ctx.account}:appliance:[0-9a-f-]{{36}}", arn
    ), "CreateAppliance returned an ApplianceArn that is not an appliance ARN of this account"
    sent = {"ApplianceArn": arn, "ApplianceName": name, "EnvironmentType": "EC2",
            "CreatedAt": created["CreatedAt"]}

    pending = _listed_item(bx, arn, "PENDING")
    _agree(pending, bx.get_appliance(ApplianceArn=arn), "while PENDING", sent)
    assert "DeletedAt" not in pending, f"a live appliance lists DeletedAt {pending['DeletedAt']!r}"

    gone = bx.delete_appliance(ApplianceArn=arn)
    assert gone["ApplianceArn"] == arn, "DeleteAppliance answered for a different appliance"
    deleted = _listed_item(bx, arn, "DELETED")
    after = bx.get_appliance(ApplianceArn=arn)
    _agree(deleted, after, "after DeleteAppliance", sent)
    assert "DeletedAt" in deleted and deleted["DeletedAt"] >= deleted["CreatedAt"], (
        f"a deleted appliance lists DeletedAt {deleted.get('DeletedAt')!r}, "
        f"expected a time at or after CreatedAt {deleted['CreatedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
