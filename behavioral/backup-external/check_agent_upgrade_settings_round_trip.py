"""agent-upgrade-settings-round-trip."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'agent-upgrade-settings-round-trip'
GROUP = 'appliance-settings'
SERVICES = ['backup-external']

# The appliance's own network: TEST-NET-1 (RFC 5737), built from its integer form.
_NET = ipaddress.IPv4Network((0xC0000200, 24))
# What CreateAppliance answers while a new role or its policy is still propagating.
_PROPAGATING = (
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds.",
)
_APPLIANCE_ARN = r"^arn:aws[a-z0-9-]*:backup-external:[a-z0-9-]+:\d{12}:appliance:[a-zA-Z0-9-]{36}$"


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _make_role(ctx, iam) -> str:
    """A role only this account's appliances may assume, as the appliance guide prescribes."""
    name = ctx.unique_name("sim2real-bx-upg-")
    partition = iam.meta.partition
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:{partition}:backup-external:*:{ctx.account}:appliance:*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    platform = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "backup-external:AppliancePlatform", "Resource": "*"},
            {
                "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
                "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/Backup/Appliance"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="appliance-platform",
                        PolicyDocument=json.dumps(platform))
    ctx.on_cleanup(lambda: _gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="appliance-platform"),
        "NoSuchEntity"))
    return arn


def _delete_appliance(bx, arn: str) -> None:
    """Delete the appliance and wait until a read no longer finds it live."""
    _gone(lambda: bx.delete_appliance(ApplianceArn=arn), "ResourceNotFoundException")
    for attempt in range(60):
        try:
            status = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"appliance still {status!r} after its delete")


def _create_appliance(ctx, bx, role_arn: str) -> str:
    """A VMware appliance record that waits for nodes that never come, so it stays PENDING."""
    hosts = list(_NET.hosts())
    request = dict(
        ApplianceName=ctx.unique_name("sim2real-bx-upg-"),
        EnvironmentType="VMWARE",
        ApplianceIamRoleArn=role_arn,
        NodeFaultTolerance=1,
        NetworkConfiguration={
            "SubnetGateway": str(hosts[0]),
            "SubnetMask": str(_NET.netmask),
            "DnsServers": [str(hosts[1])],
            "NtpServers": [str(hosts[2])],
        },
        ClientToken=str(uuid.uuid4()),
        Tags={"sim2real": CHECK},
    )
    for attempt in range(8):
        try:
            out = bx.create_appliance(**request)
            break
        except ClientError as exc:
            # A just-created role and its policy take a few seconds to reach the service.
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or err["Message"] not in _PROPAGATING:
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    arn = out["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _delete_appliance(bx, a))
    assert re.match(_APPLIANCE_ARN, arn), f"ApplianceArn has an unexpected shape: {arn!r}"
    assert out.get("ActivationToken"), "CreateAppliance returned no ActivationToken"
    expires = out["ActivationTokenExpiresAt"]
    now = datetime.datetime.now(datetime.timezone.utc)
    assert expires > now, f"ActivationTokenExpiresAt {expires.isoformat()} is not in the future"
    return arn


def _settle(read, want: dict, label: str) -> dict:
    """Poll ``read()`` until each member of ``want`` holds its value; raise quoting the last read."""
    deadline = time.monotonic() + 30
    while True:
        got = read()
        if all(got.get(k) == v for k, v in want.items()):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: read back {got!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Agent upgrade settings put on an appliance are what a later read returns, member by member,
    and each put replaces the stored settings: one that omits the window leaves no hours to read.
    """
    bx = ctx.client("backup-external")
    iam = ctx.client("iam")
    arn = _create_appliance(ctx, bx, _make_role(ctx, iam))

    def read():
        return bx.get_agent_upgrade_settings(ApplianceArn=arn)

    first = {"EnableAutoUpgrade": True, "StartHourUtc": 2, "EndHourUtc": 6}
    bx.put_agent_upgrade_settings(ApplianceArn=arn, **first)
    _settle(read, first, "after the first put")

    second = {"EnableAutoUpgrade": True, "StartHourUtc": 20, "EndHourUtc": 23}
    bx.put_agent_upgrade_settings(ApplianceArn=arn, **second)
    _settle(read, second, "after the second put")

    bx.put_agent_upgrade_settings(ApplianceArn=arn, EnableAutoUpgrade=False)
    got = _settle(read, {"EnableAutoUpgrade": False}, "after turning auto-upgrade off")
    kept = {k: got[k] for k in ("StartHourUtc", "EndHourUtc") if k in got}
    assert not kept, f"a put without a window still reads the earlier hours {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
