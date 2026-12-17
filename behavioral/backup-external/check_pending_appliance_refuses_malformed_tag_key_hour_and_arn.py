"""pending-appliance-refuses-malformed-tag-key-hour-and-arn."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-appliance-refuses-malformed-tag-key-hour-and-arn"
GROUP = "validation"
SERVICES = ["backup-external"]

_POLICY_NAME = "appliance-platform"
_ARN_RE = re.compile(
    r"arn:aws[a-z0-9-]{0,30}:backup-external:[a-z0-9-]{1,30}:[0-9]{12}:appliance:[a-zA-Z0-9-]{36}"
)
_ROLE_NOT_READY = {
    ("ValidationException",
     "Appliance IAM Role cannot be assumed by AWS Backup External. "
     "Update its trust policy and retry in a few seconds."),
    ("ValidationException",
     "Appliance IAM Role trust policy does not allow sts:TagSession. "
     "Add it and retry in a few seconds."),
    ("ValidationException",
     "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
     "Grant it and retry in a few seconds."),
}
_TAG_KEY_MSG = (
    "1 validation error detected: Value at 'tags' failed to satisfy constraint: Map keys must "
    "satisfy constraint: [Member must have length less than or equal to 128, Member must have "
    r"length greater than or equal to 1, Member must satisfy regular expression pattern: "
    r"[\p{L}\p{Z}\p{N}_.:/=+\-@]*]"
)
_RESOURCE_ARN_MSG = (
    "1 validation error detected: Value at 'resourceArn' failed to satisfy constraint: Member "
    "must satisfy regular expression pattern: arn:aws[a-z0-9-]{0,30}:backup-external:"
    "[a-z0-9-]{1,30}:[0-9]{12}:[a-zA-Z0-9-]{1,32}[:/][a-zA-Z0-9_.:/-]{1,128}"
)
_START_HOUR_MSG = (
    "1 validation error detected: Value at 'startHourUtc' failed to satisfy constraint: "
    "Member must have value less than or equal to 23"
)
_DELETED_CONFLICT_RE = re.compile(
    r"Cannot update agent upgrade settings for appliance ([a-zA-Z0-9-]{36}): "
    r"appliance is in state DELETED\."
)


def _network() -> dict:
    """Gateway, mask, DNS and NTP addresses inside the TEST-NET-1 documentation range."""
    net = ipaddress.IPv4Network((0xC0000200, 24))
    return {
        "SubnetGateway": str(net[1]),
        "SubnetMask": str(net.netmask),
        "DnsServers": [str(net[53])],
        "NtpServers": [str(net[123])],
    }


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    result.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _names_listed(bke, name: str) -> list[str]:
    """ARNs of every listed appliance called ``name``."""
    return [
        a["ApplianceArn"]
        for page in bke.get_paginator("list_appliances").paginate()
        for a in page["Appliances"]
        if a.get("ApplianceName") == name
    ]


def _delete_until_deleted(bke, arn: str, budget_s: float) -> None:
    """Delete the appliance and wait, within a setup budget, until it reads DELETED or not found."""
    try:
        bke.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = bke.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise TimeoutError(f"appliance still {status!r} when the {budget_s:.0f} s wait ran out")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PENDING appliance refuses a tag key outside its charset, a start hour of 24 and a
    malformed tag ARN, each beside its accepted neighbour, and keeps its state unchanged.
    Once deleted, it reads DELETED and refuses an upgrade-settings update with a conflict.
    """
    iam = ctx.client("iam")
    bke = ctx.client("backup-external")

    role = ctx.unique_name("sim2real-behav-bke-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:aws:backup-external:*:{ctx.account}:appliance:*"},
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role))
    platform = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "backup-external:AppliancePlatform",
                       "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME,
                        PolicyDocument=json.dumps(platform))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME))

    common = {
        "EnvironmentType": "EC2",
        "ApplianceIamRoleArn": role_arn,
        "NodeFaultTolerance": 1,
        "NetworkConfiguration": _network(),
    }
    good_tags = {"sim2real": CHECK, "team:a/b=c+d-e@f.g h": "x"}
    name = ctx.unique_name("sim2real-behav-bke-")

    # A new role's trust and inline policy take seconds to be seen; the service says so itself.
    created = None
    for attempt in range(8):
        try:
            created = bke.create_appliance(ApplianceName=name, Tags=good_tags, **common)
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if got not in _ROLE_NOT_READY or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    app = created["ApplianceArn"]
    ctx.on_cleanup(lambda: _delete_until_deleted(bke, app, max(ctx.time_left() - 5, 30)))

    assert _ARN_RE.fullmatch(app), f"ApplianceArn {app!r} does not match the appliance ARN form"
    assert app.split(":")[3:5] == [ctx.region, ctx.account], (
        f"ApplianceArn region/account segments are {app.split(':')[3:5]!r}"
    )
    assert created["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"token expiry {created['ActivationTokenExpiresAt']!r} is not after "
        f"creation {created['CreatedAt']!r}"
    )

    got = bke.get_appliance(ApplianceArn=app)
    # With no node deployed the appliance rests in PENDING.
    assert got["ApplianceManagementStatus"] == "PENDING", (
        f"a node-less appliance reads {got['ApplianceManagementStatus']!r}, expected 'PENDING'"
    )
    assert got["Tags"] == good_tags, f"GetAppliance tags are {got.get('Tags')!r}"
    assert got["NetworkConfiguration"] == _network(), (
        f"GetAppliance network configuration is {got['NetworkConfiguration']!r}"
    )

    # Tag key outside the key charset: the same request with one '#' in a key.
    bad_name = ctx.unique_name("sim2real-behav-bke-")
    refused = _refusal(lambda: bke.create_appliance(
        ApplianceName=bad_name, Tags={"sim2real": CHECK, "team#a": "x"}, **common))
    assert refused == ("ValidationException", _TAG_KEY_MSG), f"bad tag key gave {refused!r}"
    leaked = _names_listed(bke, bad_name)
    assert leaked == [], f"the refused create still listed {len(leaked)} appliance(s)"

    # Tag ARN grammar: the appliance's own ARN is read, the same ARN without its id is refused.
    listed = bke.list_tags(ResourceArn=app)["Tags"]
    assert listed == good_tags, f"ListTags on the appliance returned {listed!r}"
    bare = app.rsplit(":", 1)[0]
    refused = _refusal(lambda: bke.list_tags(ResourceArn=bare))
    assert refused == ("ValidationException", _RESOURCE_ARN_MSG), (
        f"ListTags on an ARN with no resource id gave {refused!r}"
    )
    relisted = bke.list_tags(ResourceArn=app)["Tags"]
    assert relisted == good_tags, f"after the refused ListTags the appliance's tags are {relisted!r}"

    # StartHourUtc range: 24 is refused and stores nothing, 23 is stored.
    before = bke.get_agent_upgrade_settings(ApplianceArn=app)
    before.pop("ResponseMetadata", None)
    refused = _refusal(lambda: bke.put_agent_upgrade_settings(
        ApplianceArn=app, EnableAutoUpgrade=True, StartHourUtc=24, EndHourUtc=2))
    assert refused == ("ValidationException", _START_HOUR_MSG), f"StartHourUtc=24 gave {refused!r}"
    after = bke.get_agent_upgrade_settings(ApplianceArn=app)
    after.pop("ResponseMetadata", None)
    assert after == before, f"a refused update changed the settings from {before!r} to {after!r}"
    bke.put_agent_upgrade_settings(
        ApplianceArn=app, EnableAutoUpgrade=True, StartHourUtc=23, EndHourUtc=2)
    stored = bke.get_agent_upgrade_settings(ApplianceArn=app)
    stored.pop("ResponseMetadata", None)
    assert stored == {"EnableAutoUpgrade": True, "StartHourUtc": 23, "EndHourUtc": 2}, (
        f"after StartHourUtc=23 the settings read {stored!r}"
    )

    # Deleted, the appliance stays readable as DELETED and refuses a settings update.
    _delete_until_deleted(bke, app, max(ctx.time_left() - 60, 30))
    final = bke.get_appliance(ApplianceArn=app)["ApplianceManagementStatus"]
    assert final == "DELETED", f"after deletion the appliance reads {final!r}"
    appliance_id = app.rsplit(":", 1)[1]
    code, message = _refusal(lambda: bke.put_agent_upgrade_settings(
        ApplianceArn=app, EnableAutoUpgrade=False))
    assert code == "ConflictException", f"updating a deleted appliance gave {code!r}: {message!r}"
    matched = _DELETED_CONFLICT_RE.fullmatch(message)
    assert matched, f"the deleted-appliance refusal message {message!r} does not match its template"
    assert matched.group(1) == appliance_id, (
        f"the refusal names appliance {matched.group(1)!r}, not the deleted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
