"""deleted-appliance-stays-readable-as-deleted."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-appliance-stays-readable-as-deleted"
GROUP = "lifecycle"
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


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted appliance stays readable as DELETED with DeletedAt, a repeated delete succeeds,
    and updates and activation credentials are then refused, unlike for an ARN never created.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-delete.html
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    role_arn = _appliance_role(ctx, iam)
    name = ctx.unique_name("bx-deleted-")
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
    shape = re.fullmatch(
        rf"arn:aws[a-z-]*:backup-external:{ctx.region}:{ctx.account}:appliance:([0-9a-f-]{{36}})", arn
    )
    assert shape, "CreateAppliance returned an ApplianceArn that is not an appliance ARN of this account"
    appliance_id = shape.group(1)

    creds = bx.get_activation_credentials(ApplianceArn=arn)
    assert isinstance(creds.get("ActivationToken"), str) and creds["ActivationToken"], (
        "GetActivationCredentials returned no activation token for a live appliance"
    )
    assert creds["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"the reissued token expires at {creds['ActivationTokenExpiresAt']!r}, not after creation"
    )
    renamed = f"{name}-r"
    assert bx.update_appliance(ApplianceArn=arn, ApplianceName=renamed)["ApplianceName"] == renamed, (
        "UpdateAppliance did not rename the PENDING appliance"
    )

    gone = bx.delete_appliance(ApplianceArn=arn)
    assert gone["ApplianceManagementStatus"] in ("DELETING", "DELETED"), (
        f"DeleteAppliance answered {gone['ApplianceManagementStatus']!r}"
    )
    deadline = time.monotonic() + 60
    while True:
        after = bx.get_appliance(ApplianceArn=arn)
        if after["ApplianceManagementStatus"] == "DELETED":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"appliance still {after['ApplianceManagementStatus']!r} after 60 s")
        time.sleep(2)
    assert after["ApplianceName"] == renamed, f"the deleted record is named {after['ApplianceName']!r}"
    assert "DeletedAt" in after and after["DeletedAt"] >= after["CreatedAt"], (
        f"the deleted appliance reports DeletedAt {after.get('DeletedAt')!r}"
    )

    again = bx.delete_appliance(ApplianceArn=arn)
    assert again["ApplianceManagementStatus"] == "DELETED", (
        f"a second DeleteAppliance answered {again['ApplianceManagementStatus']!r}, expected 'DELETED'"
    )

    got = _refusal(lambda: bx.update_appliance(ApplianceArn=arn, ApplianceName=f"{name}-z"))
    assert got == ("ConflictException",
                   f"Cannot update appliance {appliance_id}: appliance is in state DELETED; "
                   "must be AVAILABLE."), f"renaming the deleted appliance gave {got!r}"
    got = _refusal(lambda: bx.get_activation_credentials(ApplianceArn=arn))
    assert got == ("ConflictException",
                   f"Cannot get activation credentials for appliance {appliance_id}: "
                   "appliance is in state DELETED."), f"credentials for the deleted appliance gave {got!r}"
    assert bx.get_appliance(ApplianceArn=arn)["ApplianceName"] == renamed, (
        "the refused update still renamed the deleted appliance"
    )

    never_id = str(uuid.uuid4())
    never = arn[: -len(appliance_id)] + never_id
    got = _refusal(lambda: bx.get_appliance(ApplianceArn=never))
    assert got == ("ResourceNotFoundException", f"Appliance not found: {never_id}"), (
        f"reading an appliance never created gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
