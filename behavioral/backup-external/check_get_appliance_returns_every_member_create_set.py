"""get-appliance-returns-every-member-create-set."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-appliance-returns-every-member-create-set"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetAppliance returns every member CreateAppliance set, each with the value it was given,
    and the appliance's tags read back identically through ListTags.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-deploy.html
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    role_arn = _appliance_role(ctx, iam)
    name = ctx.unique_name("bx-member-")
    network = _network_config()
    labels = {"purpose": CHECK, "team": "storage-ops", "tier": "gold"}

    created = _create_appliance(
        ctx, bx,
        ApplianceName=name,
        EnvironmentType="VMWARE",
        ApplianceIamRoleArn=role_arn,
        NodeFaultTolerance=2,
        NetworkConfiguration=network,
        ClientToken=str(uuid.uuid4()),
        Tags=labels,
    )
    arn = created["ApplianceArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:backup-external:{ctx.region}:{ctx.account}:appliance:[0-9a-f-]{{36}}", arn
    ), "CreateAppliance returned an ApplianceArn that is not an appliance ARN of this account"
    assert isinstance(created.get("ActivationToken"), str) and created["ActivationToken"], (
        "CreateAppliance returned no activation token"
    )
    assert created["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"the activation token expires at {created['ActivationTokenExpiresAt']!r}, "
        f"not after the creation time {created['CreatedAt']!r}"
    )

    got = bx.get_appliance(ApplianceArn=arn)
    expected = {
        "ApplianceArn": arn,
        "ApplianceName": name,
        "EnvironmentType": "VMWARE",
        "NodeFaultTolerance": 2,
        "CreatedAt": created["CreatedAt"],
    }
    for member, want in expected.items():
        assert got.get(member) == want, f"GetAppliance {member} is {got.get(member)!r}, expected {want!r}"
    assert got.get("ApplianceIamRoleArn") == role_arn, (
        "GetAppliance ApplianceIamRoleArn is not the role the appliance was created with"
    )
    assert got.get("NetworkConfiguration") == network, (
        f"GetAppliance NetworkConfiguration is {got.get('NetworkConfiguration')!r}, expected {network!r}"
    )
    assert got.get("Tags") == labels, f"GetAppliance Tags are {got.get('Tags')!r}, expected {labels!r}"
    assert got["ApplianceManagementStatus"] == "PENDING", (
        f"an appliance with no nodes reports {got['ApplianceManagementStatus']!r}, expected 'PENDING'"
    )

    listed = bx.list_tags(ResourceArn=arn)
    assert listed.get("Tags") == labels, f"ListTags returned {listed.get('Tags')!r}, expected {labels!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
