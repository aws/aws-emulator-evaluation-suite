"""appliance-tag-map-past-its-bounds-rejected."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "appliance-tag-map-past-its-bounds-rejected"
GROUP = "tagging"
SERVICES = ["backup-external", "iam"]

# A documentation range (RFC 5737): the appliance never activates, so nothing dials these.
_CIDR = "192.0.2.0/24"
# The map member admits 200 entries, but an appliance holds at most 50 user tags.
_MAP_LIMIT = 200
_TAG_LIMIT = 50
_VALUE_LIMIT = 256


def _network() -> dict:
    net = ipaddress.ip_network(_CIDR)
    hosts = list(net.hosts())
    return {
        "SubnetGateway": str(hosts[0]),
        "SubnetMask": str(net.netmask),
        "DnsServers": [str(hosts[1])],
        "NtpServers": [str(hosts[2])],
    }


def _tag_map(scenario: str, count: int, value_len: int) -> dict:
    """``count`` tags, the ``sim2real`` one among them; one value is ``value_len`` characters."""
    out = {"sim2real": scenario, "wide": "w" * value_len}
    i = 0
    while len(out) < count:
        out[f"k{i:03d}"] = f"v{i:03d}"
        i += 1
    return out


def _create_role(ctx, iam, name: str) -> str:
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
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    # CreateAppliance requires the role to hold the appliance platform action; the appliance
    # also publishes its metrics to CloudWatch through it.
    iam.put_role_policy(
        RoleName=name, PolicyName="appliance",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["backup-external:AppliancePlatform", "cloudwatch:PutMetricData"],
                "Resource": "*",
            }],
        }),
    )
    return arn


def _delete_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName="appliance")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _status(be, arn: str) -> str | None:
    """The appliance's management status, or None once it is not found."""
    try:
        return be.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _delete_appliance(be, arn: str, budget_s: float = 240.0) -> None:
    """Delete the appliance and wait until it reads DELETED or not found; raise if it never does."""
    status = _status(be, arn)
    if status not in (None, "DELETED", "DELETING"):
        try:
            be.delete_appliance(ApplianceArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(be, arn)
        if status in (None, "DELETED"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"appliance still {status!r} after {budget_s}s of waiting for deletion")
        time.sleep(2)


def _poll_tags(be, arn: str, wanted: dict, budget_s: float = 30.0) -> dict:
    """ListTags until it returns ``wanted`` or the budget ends; the last read is returned."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = be.list_tags(ResourceArn=arn)["Tags"]
        if listed == wanted or time.monotonic() > deadline:
            return listed
        time.sleep(2)


def _names(be) -> set[str]:
    out: set[str] = set()
    token = None
    for _ in range(50):
        kwargs = {"NextToken": token} if token else {}
        page = be.list_appliances(**kwargs)
        out |= {a["ApplianceName"] for a in page.get("Appliances", [])}
        token = page.get("NextToken")
        if not token:
            return out
    raise AssertionError("ListAppliances kept returning a NextToken after 50 pages")


def _refusal(call, arn: str) -> tuple[str, str]:
    """The code and message of a call expected to fail, with the appliance ARN and id masked."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        message = err.get("Message", "").replace(arn, "<arn>").replace(arn.rsplit(":", 1)[1], "<id>")
        return err["Code"], message
    raise AssertionError("the call on the deleted appliance was accepted")


def _create(be, name: str, role_arn: str, tag_map: dict):
    return be.create_appliance(
        ApplianceName=name, EnvironmentType="EC2", ApplianceIamRoleArn=role_arn,
        NodeFaultTolerance=1, NetworkConfiguration=_network(), Tags=tag_map,
    )


def _refused(ctx, be, name: str, role_arn: str, tag_map: dict) -> tuple[str, str]:
    """Send a create expected to be refused; if it is accepted, its appliance is still deleted."""
    try:
        made = _create(be, name, role_arn, tag_map)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    arn = made["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _delete_appliance(be, a))
    raise AssertionError(f"CreateAppliance with {len(tag_map)} tags was accepted: {arn!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateAppliance refuses 201 tags, 51 tags and a 257-character value and creates nothing;
    exactly 50 tags with a 256-character value make a PENDING appliance that lists them all,
    and once deleted that appliance reads DELETED and refuses an update.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_BKE_CreateAppliance.html
    """
    be = ctx.client("backup-external")
    iam = ctx.client("iam")
    role_arn = _create_role(ctx, iam, ctx.unique_name("sim2real-bke-role-"))

    name = ctx.unique_name("sim2real-bke-ok-")
    wanted = _tag_map(CHECK, _TAG_LIMIT, _VALUE_LIMIT)
    made = None
    for attempt in range(10):
        try:
            made = _create(be, name, role_arn, wanted)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role and its policy just created take a few seconds to be seen; nothing else is retried.
            if err["Code"] != "ValidationException" or "IAM Role" not in err.get("Message", ""):
                raise
            if attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 3))
    arn = made["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _delete_appliance(be, a))
    pattern = rf"arn:aws[a-z0-9-]{{0,30}}:backup-external:{re.escape(ctx.region)}:{ctx.account}:appliance:[a-zA-Z0-9-]{{36}}"
    assert re.fullmatch(pattern, arn), f"ApplianceArn has an unexpected shape ({len(arn)} chars)"
    # For an EC2 appliance the Image member is the AMI ID to launch; only its shape is graded.
    image = made.get("Image")
    assert isinstance(image, str) and re.fullmatch(r"ami-[0-9a-f]{8}(?:[0-9a-f]{9})?", image), (
        f"Image for an EC2 appliance is not an AMI ID ({type(image).__name__}, "
        f"{len(image) if isinstance(image, str) else 0} chars)"
    )
    expires = made["ActivationTokenExpiresAt"]
    assert isinstance(expires, datetime.datetime) and expires > made["CreatedAt"], (
        f"ActivationTokenExpiresAt {expires!r} is not after CreatedAt {made['CreatedAt']!r}"
    )

    # Each refusal below breaks one bound of a request the role and network already pass.
    over_map = ctx.unique_name("sim2real-bke-map-")
    got = _refused(ctx, be, over_map, role_arn, _tag_map(CHECK, _MAP_LIMIT + 1, 1))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'tags' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAP_LIMIT}"
    )), f"{_MAP_LIMIT + 1} tags: got {got!r}"

    over_count = ctx.unique_name("sim2real-bke-cnt-")
    got = _refused(ctx, be, over_count, role_arn, _tag_map(CHECK, _TAG_LIMIT + 1, 1))
    assert got == ("ValidationException", (
        f"The resultant tag set must not have more than {_TAG_LIMIT} user tags."
    )), f"{_TAG_LIMIT + 1} tags: got {got!r}"

    over_value = ctx.unique_name("sim2real-bke-val-")
    got = _refused(ctx, be, over_value, role_arn, _tag_map(CHECK, _TAG_LIMIT, _VALUE_LIMIT + 1))
    assert got == ("ValidationException", (
        "1 validation error detected: Value at 'tags' failed to satisfy constraint: "
        f"Map value must satisfy constraint: [Member must have length less than or equal to "
        f"{_VALUE_LIMIT}, Member must have length greater than or equal to 0, "
        r"Member must satisfy regular expression pattern: [\p{L}\p{Z}\p{N}_.:/=+\-@]*]"
    )), f"a {_VALUE_LIMIT + 1}-character value: got {got!r}"

    listed = _poll_tags(be, arn, wanted)
    assert listed == wanted, (
        f"ListTags returned {len(listed)} tags, expected {len(wanted)}; "
        f"missing {sorted(set(wanted) - set(listed))!r}, extra {sorted(set(listed) - set(wanted))!r}, "
        f"wide value length {len(listed.get('wide', ''))}"
    )
    got = be.get_appliance(ApplianceArn=arn)
    assert got["ApplianceManagementStatus"] == "PENDING", (
        f"a new appliance with no nodes reads {got['ApplianceManagementStatus']!r}, expected 'PENDING'"
    )
    assert got["ApplianceName"] == name and got["EnvironmentType"] == "EC2", (
        f"GetAppliance returned name/env {(got['ApplianceName'], got['EnvironmentType'])!r}"
    )

    names = _names(be)
    assert name in names, "the accepted appliance is missing from ListAppliances"
    leaked = sorted(n for n in (over_map, over_count, over_value) if n in names)
    assert leaked == [], f"a refused create still left an appliance: {leaked!r}"

    _delete_appliance(be, arn)
    # A deleted appliance keeps a record that reads DELETED, and that record refuses an update.
    gone = be.get_appliance(ApplianceArn=arn)
    assert gone["ApplianceManagementStatus"] == "DELETED", (
        f"a deleted appliance reads {gone['ApplianceManagementStatus']!r}, expected 'DELETED'"
    )
    deleted_at = gone.get("DeletedAt")
    assert isinstance(deleted_at, datetime.datetime) and deleted_at >= gone["CreatedAt"], (
        f"DeletedAt {deleted_at!r} is not at or after CreatedAt {gone['CreatedAt']!r}"
    )
    got = _refusal(lambda: be.update_appliance(ApplianceArn=arn, ApplianceName=f"{name}-renamed"), arn)
    assert got == ("ConflictException", (
        "Cannot update appliance <id>: appliance is in state DELETED; must be AVAILABLE."
    )), f"UpdateAppliance on the deleted appliance: got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
