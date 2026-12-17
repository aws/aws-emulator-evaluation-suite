"""pending-appliance-rejects-empty-agent-upgrade-window."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-appliance-rejects-empty-agent-upgrade-window"
GROUP = "appliance"
SERVICES = ["backup-external"]

_NETWORK = ipaddress.IPv4Network("192.0.2.0/24")
_GATEWAY = "192.0.2.1"
_MASK = str(_NETWORK.netmask)
_DNS = ["192.0.2.53"]
_NTP = ["192.0.2.123"]


def _left(ctx, default_s: float) -> float:
    """The check's time left in seconds, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _error(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _create_role(ctx, iam) -> str:
    """A role the appliance service may assume for appliances of this account and Region only."""
    name = ctx.unique_name("sim2real-behav-appl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {
                    "aws:SourceArn": f"arn:aws:backup-external:{ctx.region}:{ctx.account}:appliance:*"
                },
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    platform = {
        "Version": "2012-10-17",
        "Statement": [
            {
                # The action takes no resource type, so only "*" grants it.
                "Effect": "Allow",
                "Action": "backup-external:AppliancePlatform",
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": "cloudwatch:PutMetricData",
                "Resource": "*",
                "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/Backup/Appliance"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="appliance-platform",
                        PolicyDocument=json.dumps(platform))
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _appliance_status(be, arn: str):
    """The appliance's management status, or None once it is not found."""
    try:
        return be.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_gone(ctx, be, arn: str) -> str:
    """Poll until the appliance reads DELETED or not found; the role is released only after."""
    deadline = time.monotonic() + max(60.0, _left(ctx, 300.0) - 30.0)
    while True:
        status = _appliance_status(be, arn)
        if status in (None, "DELETED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"appliance still {status!r} when the wait for its deletion ended")
        time.sleep(2)


def _delete_appliance(ctx, be, arn: str) -> None:
    status = _appliance_status(be, arn)
    if status in (None, "DELETED"):
        return
    if status != "DELETING":
        be.delete_appliance(ApplianceArn=arn)
    _wait_gone(ctx, be, arn)


def _create_appliance(be, name: str, role_arn: str) -> dict:
    """CreateAppliance, retried while the new role is not yet assumable (IAM propagation)."""
    request = {
        "ApplianceName": name,
        "EnvironmentType": "EC2",
        "ApplianceIamRoleArn": role_arn,
        "NodeFaultTolerance": 1,
        "NetworkConfiguration": {
            "SubnetGateway": _GATEWAY, "SubnetMask": _MASK, "DnsServers": _DNS, "NtpServers": _NTP,
        },
        "ClientToken": name,
        "Tags": {"sim2real": CHECK},
    }
    for attempt in range(8):
        try:
            return be.create_appliance(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            # A role or policy still propagating is refused with a request to retry shortly.
            propagating = (err["Code"] == "ValidationException"
                           and err.get("Message", "").endswith("retry in a few seconds."))
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _settings(be, arn: str) -> dict:
    out = be.get_agent_upgrade_settings(ApplianceArn=arn)
    return {k: out.get(k) for k in ("EnableAutoUpgrade", "StartHourUtc", "EndHourUtc")}


def _poll_settings(ctx, be, arn: str, want: dict) -> dict:
    """Read the upgrade settings until the fields in ``want`` hold, bounded by the check budget."""
    deadline = time.monotonic() + max(20.0, min(60.0, _left(ctx, 300.0) - 60.0))
    while True:
        got = _settings(be, arn)
        if all(got[k] == v for k, v in want.items()):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"upgrade settings never read {want!r}; last read {got!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PENDING appliance hands out activation credentials, stores a wrap-around agent upgrade
    window, and refuses a window whose start hour equals its end hour, leaving it unchanged."""
    iam = ctx.client("iam")
    be = ctx.client("backup-external")
    role_arn = _create_role(ctx, iam)
    name = ctx.unique_name("sim2real-behav-appl-")

    created = _create_appliance(be, name, role_arn)
    arn = created["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _delete_appliance(ctx, be, a))

    arn_re = rf"arn:aws:backup-external:{re.escape(ctx.region)}:{ctx.account}:appliance:[a-zA-Z0-9-]{{36}}"
    assert re.fullmatch(arn_re, arn), f"ApplianceArn has an unexpected form ({len(arn)} chars)"
    assert isinstance(created.get("ActivationToken"), str) and created["ActivationToken"], (
        "CreateAppliance returned no ActivationToken"
    )
    assert created["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"activation token expires at {created['ActivationTokenExpiresAt']!r}, "
        f"not after creation at {created['CreatedAt']!r}"
    )
    image = created.get("Image") or ""
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), (
        f"an EC2 appliance's Image is not an AMI id ({len(image)} chars)"
    )

    got = be.get_appliance(ApplianceArn=arn)
    echoed = {k: got.get(k) for k in ("ApplianceName", "EnvironmentType", "ApplianceIamRoleArn",
                                       "NodeFaultTolerance", "ApplianceManagementStatus")}
    assert echoed == {
        "ApplianceName": name, "EnvironmentType": "EC2", "ApplianceIamRoleArn": role_arn,
        "NodeFaultTolerance": 1, "ApplianceManagementStatus": "PENDING",
    }, f"GetAppliance returned {echoed!r}"
    net = got["NetworkConfiguration"]
    net_echo = {k: net.get(k) for k in ("SubnetGateway", "SubnetMask", "DnsServers", "NtpServers")}
    assert net_echo == {"SubnetGateway": _GATEWAY, "SubnetMask": _MASK, "DnsServers": _DNS,
                        "NtpServers": _NTP}, f"NetworkConfiguration read back as {net_echo!r}"
    assert got["Tags"].get("sim2real") == CHECK, f"tags read back as {got['Tags']!r}"

    listed = set()
    token = None
    while True:
        page = be.list_appliances(**({"NextToken": token} if token else {}))
        listed.update(a["ApplianceArn"] for a in page["Appliances"])
        token = page.get("NextToken")
        if not token:
            break
    assert arn in listed, f"ListAppliances does not list the new appliance among {len(listed)}"

    creds = be.get_activation_credentials(ApplianceArn=arn)
    assert isinstance(creds.get("ActivationToken"), str) and creds["ActivationToken"], (
        "GetActivationCredentials returned no ActivationToken"
    )
    assert creds["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"reissued token expires at {creds['ActivationTokenExpiresAt']!r}, before creation"
    )

    initial = _settings(be, arn)
    assert initial["EnableAutoUpgrade"] is False, f"a new appliance's upgrade settings: {initial!r}"

    window = {"EnableAutoUpgrade": True, "StartHourUtc": 22, "EndHourUtc": 4}
    be.put_agent_upgrade_settings(ApplianceArn=arn, **window)
    stored = _poll_settings(ctx, be, arn, window)
    assert stored == window, f"after setting a 22-4 window the settings read {stored!r}"

    code, msg = _error(lambda: be.put_agent_upgrade_settings(
        ApplianceArn=arn, EnableAutoUpgrade=True, StartHourUtc=5, EndHourUtc=5))
    assert code == "ValidationException", f"a 5-5 window was refused with {code!r}: {msg!r}"
    assert (msg.startswith("StartHourUtc and EndHourUtc must not be equal")
            and msg.endswith("(window duration would be zero)")), (
        f"a 5-5 window was refused with message {msg!r}"
    )
    after = _settings(be, arn)
    assert after == window, f"the refused window changed the settings to {after!r}"

    be.delete_appliance(ApplianceArn=arn)
    final = _wait_gone(ctx, be, arn)
    assert final == "DELETED", f"a deleted appliance reads {final!r}"
    tomb = be.get_appliance(ApplianceArn=arn)
    assert tomb.get("DeletedAt") and tomb["DeletedAt"] >= created["CreatedAt"], (
        f"a DELETED appliance carries DeletedAt {tomb.get('DeletedAt')!r}"
    )
    code, msg = _error(lambda: be.put_agent_upgrade_settings(ApplianceArn=arn, **window))
    appliance_id = arn.rsplit(":", 1)[1]
    assert code == "ConflictException", (
        f"setting a window on the deleted appliance was refused with {code!r}"
    )
    assert (msg.startswith("Cannot update agent upgrade settings for appliance ")
            and msg.endswith(": appliance is in state DELETED.")
            and appliance_id in msg), (
        f"the refusal on the deleted appliance does not name it and its DELETED state "
        f"({len(msg)} chars)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
