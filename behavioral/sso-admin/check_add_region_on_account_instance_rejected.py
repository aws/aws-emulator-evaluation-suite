"""add-region-on-account-instance-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-region-on-account-instance-rejected"
GROUP = "region-replication"
SERVICES = ["sso-admin"]

_ARN_SHAPE = re.compile(r"^arn:aws(-[a-z]{1,5}){0,3}:sso:::instance/(sso)?ins-[a-zA-Z0-9-.]{16}$")
# Matches the RegionName pattern but names no Region AWS operates, so no replication can start.
_UNKNOWN_REGION = "zz-nowhere-9"
_ACCOUNT_INSTANCE_REFUSAL = "This operation is not supported for account instances of IAM Identity Center."


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "resource:account-singleton:identity-center-instance",
)
def run(ctx) -> None:
    """AddRegion on an account instance of IAM Identity Center is refused with a
    ValidationException, and the instance keeps exactly its primary Region, still ACTIVE.

    Reference: https://docs.aws.amazon.com/singlesignon/latest/APIReference/API_AddRegion.html
    Reference: https://docs.aws.amazon.com/singlesignon/latest/userguide/multi-region-iam-identity-center.html
    """
    sso = ctx.client("sso-admin")

    created = sso.create_instance(
        Name=ctx.unique_name("sim2real-idc-add-"),
        ClientToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    instance_arn = created["InstanceArn"]
    ctx.on_cleanup(lambda arn=instance_arn: _remove_instance(ctx, sso, arn))
    assert _ARN_SHAPE.match(instance_arn), f"CreateInstance returned an ARN of unexpected shape: {instance_arn!r}"

    _await_active(ctx, sso, instance_arn)

    # Control: the instance serves Region reads and holds only its primary Region.
    before = _regions(sso, instance_arn)
    assert [r["RegionName"] for r in before] == [ctx.region], f"regions before the refused call: {before!r}"
    assert before[0].get("IsPrimaryRegion") is True, f"the only Region is not marked primary: {before[0]!r}"
    primary = sso.describe_region(InstanceArn=instance_arn, RegionName=ctx.region)
    assert primary.get("Status") == "ACTIVE", f"DescribeRegion of the primary Region: {primary!r}"

    code, message = _refusal(lambda: sso.add_region(InstanceArn=instance_arn, RegionName=_UNKNOWN_REGION))
    assert code == "ValidationException", f"AddRegion answered {code!r}: {message!r}"
    assert message == _ACCOUNT_INSTANCE_REFUSAL, f"AddRegion refusal message: {message!r}"

    # The refusal left no Region record behind, and the instance itself is unchanged.
    after = _regions(sso, instance_arn)
    assert [r["RegionName"] for r in after] == [ctx.region], f"regions after the refused AddRegion: {after!r}"
    instance = sso.describe_instance(InstanceArn=instance_arn)
    assert instance.get("Status") == "ACTIVE", f"instance status after the refused AddRegion: {instance.get('Status')!r}"
    assert instance.get("PrimaryRegion") == ctx.region, f"primary Region now {instance.get('PrimaryRegion')!r}"


def _regions(sso, instance_arn):
    found = []
    for page in sso.get_paginator("list_regions").paginate(InstanceArn=instance_arn):
        found.extend(page.get("Regions", []))
    return found


def _refusal(call):
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _await_active(ctx, sso, instance_arn):
    deadline = time.monotonic() + max(30.0, min(240.0, (ctx.time_left() or 240.0) - 90.0))
    status = None
    while time.monotonic() < deadline:
        status = sso.describe_instance(InstanceArn=instance_arn).get("Status")
        if status == "ACTIVE":
            return
        if status in ("CREATE_FAILED", "DELETE_IN_PROGRESS"):
            raise AssertionError(f"the new instance reached {status!r} instead of ACTIVE")
        time.sleep(2)
    raise AssertionError(f"the new instance did not become ACTIVE; last status {status!r}")


def _remove_instance(ctx, sso, instance_arn):
    """Delete the instance and wait until ListInstances no longer returns it."""
    try:
        sso.delete_instance(InstanceArn=instance_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + max(20.0, (ctx.time_left() or 120.0) - 5.0)
    listed = None
    while time.monotonic() < deadline:
        listed = [
            i.get("Status")
            for page in sso.get_paginator("list_instances").paginate()
            for i in page.get("Instances", [])
            if i.get("InstanceArn") == instance_arn
        ]
        if not listed:
            return
        time.sleep(2)
    raise AssertionError(f"the instance still lists after its delete, status {listed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
